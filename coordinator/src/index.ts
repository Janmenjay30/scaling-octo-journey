import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { WebSocketServer, WebSocket } from 'ws';
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
  type AuthenticatorTransport,
} from '@simplewebauthn/server';

interface HostInfo {
  hostId: string;
  name: string;
  totalBytes: number;
  usedBytes: number;
  online: boolean;
  tokenHash?: string;
  ownerUserId?: string;
  ownerUsername?: string;
  ownerVaultId?: string;
  lastVerifiedAt?: number;
  ws: WebSocket | null;
}

interface StoredPasskey {
  id: string;
  publicKeyB64: string;
  counter: number;
  transports?: AuthenticatorTransport[];
}

interface UserAccount {
  userId: string;
  username: string;
  passkeys: StoredPasskey[];
  createdAt: number;
}

interface ClientInfo {
  clientId: string;
  ws: WebSocket;
}

interface StorageRequest {
  requestId: string;
  clientId: string;
  fileId: string;
  fileName: string;
  mimeType: string;
  totalBytes: number;
  totalChunks: number;
  status: 'open' | 'matched' | 'stored';
  hostId?: string;
  targetHostId?: string;
  createdAt: number;
}

interface EncryptedVault {
  vaultId: string;
  saltB64: string;
  ivB64: string;
  ciphertextB64: string;
  updatedAt: number;
}

interface PendingChallenge {
  clientId: string;
  fileId: string;
  hostId: string;
  startedAt: number;
}

const PORT = Number(process.env.PORT ?? 8080);
const STATIC_DIR = process.env.STATIC_DIR || path.resolve(import.meta.dirname, '../../web/dist');
const STATE_FILE = process.env.STATE_FILE || path.resolve(process.cwd(), 'coordinator-state.json');

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

const hosts = new Map<string, HostInfo>();
const clients = new Map<string, ClientInfo>();
const requests = new Map<string, StorageRequest>();
const fileToHost = new Map<string, string>();
const vaults = new Map<string, EncryptedVault>();
const users = new Map<string, UserAccount>();
const authChallenges = new Map<string, { challenge: string; userId?: string; username?: string; createdAt: number }>();
const pendingChallenges = new Map<string, PendingChallenge>();
const socketToPeer = new Map<WebSocket, { role: 'host' | 'client'; id: string }>();

let sessionSecret = process.env.SESSION_SECRET || randomBytes(32).toString('hex');

function signSessionToken(payload: { userId: string; username: string }): string {
  const data = Buffer.from(
    JSON.stringify({ ...payload, iat: Date.now() }),
    'utf8',
  ).toString('base64url');
  const sig = createHmac('sha256', sessionSecret).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifySessionToken(token?: string | null): { userId: string; username: string } | null {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expected = createHmac('sha256', sessionSecret).update(data).digest('base64url');
  if (sig.length !== expected.length) return null;
  if (!timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    return JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

function sha256Hex(input: string): string {
  return createHash('sha256').update(input).digest('hex');
}

function loadState(): void {
  try {
    if (!fs.existsSync(STATE_FILE)) return;
    const raw = JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
    if (Array.isArray(raw.hosts)) {
      for (const h of raw.hosts) {
        hosts.set(h.hostId, { ...h, online: false, ws: null });
      }
    }
    if (Array.isArray(raw.requests)) {
      for (const r of raw.requests) {
        requests.set(r.requestId, r);
      }
    }
    if (Array.isArray(raw.fileToHost)) {
      for (const [k, v] of raw.fileToHost) {
        fileToHost.set(k, v);
      }
    }
    if (Array.isArray(raw.vaults)) {
      for (const v of raw.vaults) {
        vaults.set(v.vaultId, v);
      }
    }
    if (Array.isArray(raw.users)) {
      for (const u of raw.users) {
        users.set(u.userId, u);
      }
    }
    if (typeof raw.sessionSecret === 'string' && raw.sessionSecret.length >= 32) {
      sessionSecret = raw.sessionSecret;
    }
    console.log(`[state] Loaded ${hosts.size} hosts, ${requests.size} requests, ${vaults.size} vaults, ${users.size} users`);
  } catch (err) {
    console.error('[state] Failed to load state:', err);
  }
}

function saveState(): void {
  try {
    const snapshot = {
      hosts: Array.from(hosts.values()).map(({ ws: _ws, ...rest }) => ({
        ...rest,
        online: false,
      })),
      requests: Array.from(requests.values()),
      fileToHost: Array.from(fileToHost.entries()),
      vaults: Array.from(vaults.values()),
      users: Array.from(users.values()),
      sessionSecret,
    };
    fs.writeFileSync(STATE_FILE, JSON.stringify(snapshot, null, 2));
  } catch (err) {
    console.error('[state] Failed to save state:', err);
  }
}

loadState();

function send(ws: WebSocket | null | undefined, msg: unknown): void {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(msg));
  }
}

function publicState() {
  return {
    type: 'state_update',
    hosts: Array.from(hosts.values()).map(({ ws: _ws, tokenHash: _th, ...rest }) => rest),
    requests: Array.from(requests.values()),
  };
}

function broadcastState(): void {
  const payload = JSON.stringify(publicState());
  for (const c of clients.values()) {
    if (c.ws.readyState === WebSocket.OPEN) c.ws.send(payload);
  }
  for (const h of hosts.values()) {
    if (h.ws && h.ws.readyState === WebSocket.OPEN) h.ws.send(payload);
  }
}

function findPeerSocket(peerId: string): WebSocket | null {
  const client = clients.get(peerId);
  if (client) return client.ws;
  const host = hosts.get(peerId);
  if (host?.ws) return host.ws;
  return null;
}

function findFileMeta(fileId: string) {
  for (const req of requests.values()) {
    if (req.fileId === fileId) {
      const hostId = req.hostId || fileToHost.get(fileId);
      const host = hostId ? hosts.get(hostId) : undefined;
      return {
        fileId: req.fileId,
        fileName: req.fileName,
        mimeType: req.mimeType,
        totalBytes: req.totalBytes,
        totalChunks: req.totalChunks,
        status: req.status,
        hostId: hostId || '',
        hostName: host?.name || hostId || 'Unknown Host',
        hostOnline: Boolean(host?.online),
      };
    }
  }
  return null;
}

function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
      if (body.length > 1024 * 1024) reject(new Error('Body too large'));
    });
    req.on('end', () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function getRpConfig(req: http.IncomingMessage) {
  const hostHeader = req.headers.host || 'localhost:8080';
  const rpID = hostHeader.split(':')[0];
  const originHeader = req.headers.origin;
  const proto = req.headers['x-forwarded-proto'] === 'https' || !rpID.includes('localhost') ? 'https' : 'http';
  const expectedOrigin = originHeader || `${proto}://${hostHeader}`;
  return { rpID, rpName: 'OctoVault', expectedOrigin };
}

const server = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  const urlPath = (req.url || '/').split('?')[0];

  if (urlPath === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        ok: true,
        onlineHosts: Array.from(hosts.values()).filter((h) => h.online).length,
        connectedClients: clients.size,
        vaults: vaults.size,
        users: users.size,
      }),
    );
    return;
  }

  if (urlPath === '/api/auth/me' && req.method === 'GET') {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    const session = verifySessionToken(token);
    if (!session) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Unauthorized' }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ user: session }));
    return;
  }

  if (urlPath === '/api/auth/register/options' && req.method === 'POST') {
    try {
      const body = await readJsonBody(req);
      const username = String(body.username || '').trim();
      if (!username) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Username is required' }));
        return;
      }
      const existing = Array.from(users.values()).find(
        (u) => u.username.toLowerCase() === username.toLowerCase(),
      );
      if (existing) {
        res.writeHead(409, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Username already registered. Use Sign In with Device.' }));
        return;
      }
      const userId = `usr_${randomUUID().slice(0, 10)}`;
      const { rpID, rpName } = getRpConfig(req);
      const options = await generateRegistrationOptions({
        rpName,
        rpID,
        userName: username,
        attestationType: 'none',
        authenticatorSelection: {
          residentKey: 'required',
          userVerification: 'preferred',
        },
      });
      const challengeId = randomUUID();
      authChallenges.set(challengeId, {
        challenge: options.challenge,
        userId,
        username,
        createdAt: Date.now(),
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ challengeId, options }));
    } catch (err) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: (err as Error).message }));
    }
    return;
  }

  if (urlPath === '/api/auth/register/verify' && req.method === 'POST') {
    try {
      const body = await readJsonBody(req);
      const challengeId = String(body.challengeId || '');
      const pending = authChallenges.get(challengeId);
      if (!pending || !pending.userId || !pending.username) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Invalid or expired registration challenge' }));
        return;
      }
      authChallenges.delete(challengeId);
      const { rpID, expectedOrigin } = getRpConfig(req);
      const verification = await verifyRegistrationResponse({
        response: body.response as Parameters<typeof verifyRegistrationResponse>[0]['response'],
        expectedChallenge: pending.challenge,
        expectedOrigin,
        expectedRPID: rpID,
      });
      if (!verification.verified || !verification.registrationInfo) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Passkey verification failed' }));
        return;
      }
      const { credential } = verification.registrationInfo;
      const newUser: UserAccount = {
        userId: pending.userId,
        username: pending.username,
        passkeys: [
          {
            id: credential.id,
            publicKeyB64: Buffer.from(credential.publicKey).toString('base64'),
            counter: credential.counter,
            transports: credential.transports as AuthenticatorTransport[] | undefined,
          },
        ],
        createdAt: Date.now(),
      };
      users.set(newUser.userId, newUser);
      saveState();
      const token = signSessionToken({ userId: newUser.userId, username: newUser.username });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          verified: true,
          token,
          user: { userId: newUser.userId, username: newUser.username },
        }),
      );
    } catch (err) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: (err as Error).message }));
    }
    return;
  }

  if (urlPath === '/api/auth/login/options' && req.method === 'POST') {
    try {
      const body = await readJsonBody(req);
      const username = typeof body.username === 'string' ? body.username.trim() : '';
      const user = username
        ? Array.from(users.values()).find(
            (u) => u.username.toLowerCase() === username.toLowerCase(),
          )
        : undefined;
      if (username && !user) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'User not found' }));
        return;
      }
      const { rpID } = getRpConfig(req);
      const options = await generateAuthenticationOptions({
        rpID,
        userVerification: 'preferred',
        allowCredentials: user
          ? user.passkeys.map((p) => ({ id: p.id, transports: p.transports }))
          : undefined,
      });
      const challengeId = randomUUID();
      authChallenges.set(challengeId, {
        challenge: options.challenge,
        userId: user?.userId,
        createdAt: Date.now(),
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ challengeId, options }));
    } catch (err) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: (err as Error).message }));
    }
    return;
  }

  if (urlPath === '/api/auth/login/verify' && req.method === 'POST') {
    try {
      const body = await readJsonBody(req);
      const challengeId = String(body.challengeId || '');
      const pending = authChallenges.get(challengeId);
      if (!pending) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Invalid or expired login challenge' }));
        return;
      }
      authChallenges.delete(challengeId);
      const response = body.response as Parameters<typeof verifyAuthenticationResponse>[0]['response'];
      let matchedUser: UserAccount | undefined;
      let matchedPasskey: StoredPasskey | undefined;
      for (const u of users.values()) {
        const pk = u.passkeys.find((p) => p.id === response.id);
        if (pk) {
          matchedUser = u;
          matchedPasskey = pk;
          break;
        }
      }
      if (!matchedUser || !matchedPasskey) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Passkey not recognized on this server' }));
        return;
      }
      const { rpID, expectedOrigin } = getRpConfig(req);
      const verification = await verifyAuthenticationResponse({
        response,
        expectedChallenge: pending.challenge,
        expectedOrigin,
        expectedRPID: rpID,
        credential: {
          id: matchedPasskey.id,
          publicKey: new Uint8Array(Buffer.from(matchedPasskey.publicKeyB64, 'base64')),
          counter: matchedPasskey.counter,
          transports: matchedPasskey.transports,
        },
      });
      if (!verification.verified) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Device signature verification failed' }));
        return;
      }
      matchedPasskey.counter = verification.authenticationInfo.newCounter;
      saveState();
      const token = signSessionToken({ userId: matchedUser.userId, username: matchedUser.username });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          verified: true,
          token,
          user: { userId: matchedUser.userId, username: matchedUser.username },
        }),
      );
    } catch (err) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: (err as Error).message }));
    }
    return;
  }

  if (urlPath.startsWith('/api/files/')) {
    const fileId = decodeURIComponent(urlPath.slice('/api/files/'.length));
    const meta = findFileMeta(fileId);
    if (!meta) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'File not found' }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(meta));
    return;
  }

  if (fs.existsSync(STATIC_DIR)) {
    const safePath = path.normalize(urlPath).replace(/^(\.\.[/\\])+/, '');
    let filePath = path.join(STATIC_DIR, safePath === '/' ? 'index.html' : safePath);
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      filePath = path.join(STATIC_DIR, 'index.html');
    }
    if (fs.existsSync(filePath)) {
      const ext = path.extname(filePath);
      res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
      fs.createReadStream(filePath).pipe(res);
      return;
    }
  }

  res.writeHead(404);
  res.end('Not found');
});

const wss = new WebSocketServer({ server, maxPayload: 1024 * 1024 });

wss.on('connection', (ws) => {
  ws.on('message', (raw) => {
    let msg: Record<string, unknown>;
    try {
      msg = JSON.parse(raw.toString());
    } catch {
      send(ws, { type: 'error', message: 'Invalid JSON' });
      return;
    }

    const type = msg.type as string;

    switch (type) {
      case 'register_host': {
        const hostId = (msg.hostId as string) || `host_${randomUUID().slice(0, 8)}`;
        const name = (msg.name as string) || 'Unnamed Host';
        const totalBytes = Number(msg.totalBytes) || 0;
        const usedBytes = Number(msg.usedBytes) || 0;
        const token = typeof msg.token === 'string' && msg.token.length > 0 ? msg.token : undefined;
        const authToken = typeof msg.authToken === 'string' ? msg.authToken : undefined;
        const session = verifySessionToken(authToken);
        const ownerVaultId =
          typeof msg.ownerVaultId === 'string' && msg.ownerVaultId.length > 0
            ? msg.ownerVaultId
            : undefined;
        const tokenHash = token ? sha256Hex(token) : undefined;

        const existing = hosts.get(hostId);
        if (existing?.ownerUserId && (!session || session.userId !== existing.ownerUserId)) {
          send(ws, {
            type: 'error',
            message: `Host "${hostId}" is bound to another device passkey account. Sign in with that passkey.`,
          });
          ws.close();
          return;
        }
        if (existing?.tokenHash && existing.tokenHash !== tokenHash) {
          send(ws, {
            type: 'error',
            message: `Authentication failed for hostId "${hostId}": invalid --token`,
          });
          ws.close();
          return;
        }

        hosts.set(hostId, {
          hostId,
          name,
          totalBytes,
          usedBytes,
          online: true,
          tokenHash: tokenHash || existing?.tokenHash,
          ownerUserId: session?.userId ?? existing?.ownerUserId,
          ownerUsername: session?.username ?? existing?.ownerUsername,
          ownerVaultId: ownerVaultId ?? existing?.ownerVaultId,
          lastVerifiedAt: existing?.lastVerifiedAt,
          ws,
        });
        socketToPeer.set(ws, { role: 'host', id: hostId });

        send(ws, { type: 'registered_host', hostId, authenticated: Boolean(tokenHash || existing?.tokenHash) });
        saveState();
        broadcastState();
        console.log(`[host+] ${name} (${hostId}) online`);
        break;
      }

      case 'register_client': {
        const clientId = (msg.clientId as string) || `client_${randomUUID().slice(0, 8)}`;
        clients.set(clientId, { clientId, ws });
        socketToPeer.set(ws, { role: 'client', id: clientId });

        send(ws, { type: 'registered_client', clientId });
        send(ws, publicState());
        console.log(`[client+] ${clientId} connected`);
        break;
      }

      case 'create_request': {
        const peer = socketToPeer.get(ws);
        if (!peer || peer.role !== 'client') return;

        const requestId = `req_${randomUUID().slice(0, 8)}`;
        const fileId = (msg.fileId as string) || `file_${randomUUID().slice(0, 10)}`;
        const targetHostId =
          typeof msg.targetHostId === 'string' && msg.targetHostId.length > 0
            ? msg.targetHostId
            : undefined;
        const reqItem: StorageRequest = {
          requestId,
          clientId: peer.id,
          fileId,
          fileName: String(msg.fileName ?? 'untitled.bin'),
          mimeType: String(msg.mimeType ?? 'application/octet-stream'),
          totalBytes: Number(msg.totalBytes) || 0,
          totalChunks: Number(msg.totalChunks) || 1,
          status: 'open',
          targetHostId,
          createdAt: Date.now(),
        };
        requests.set(requestId, reqItem);
        send(ws, { type: 'request_created', request: reqItem });
        saveState();
        broadcastState();
        console.log(`[req+] ${reqItem.fileName} (${reqItem.totalBytes} B) from ${peer.id}`);
        break;
      }

      case 'accept_request': {
        const peer = socketToPeer.get(ws);
        if (!peer || peer.role !== 'host') return;

        const requestId = String(msg.requestId ?? '');
        const reqItem = requests.get(requestId);
        const host = hosts.get(peer.id);
        if (!reqItem || reqItem.status !== 'open' || !host) {
          send(ws, { type: 'error', message: 'Request unavailable' });
          return;
        }
        if (reqItem.targetHostId && reqItem.targetHostId !== peer.id) {
          send(ws, { type: 'error', message: 'Request targeted to a different host' });
          return;
        }
        if (host.totalBytes - host.usedBytes < reqItem.totalBytes) {
          send(ws, { type: 'error', message: 'Insufficient host storage quota' });
          return;
        }

        reqItem.status = 'matched';
        reqItem.hostId = peer.id;
        fileToHost.set(reqItem.fileId, peer.id);

        const clientSock = clients.get(reqItem.clientId)?.ws;
        send(clientSock, {
          type: 'request_matched',
          request: reqItem,
          hostId: peer.id,
          hostName: host.name,
        });
        send(ws, { type: 'request_accepted', request: reqItem });
        saveState();
        broadcastState();
        console.log(`[match] ${reqItem.fileId} -> ${host.name} (${peer.id})`);
        break;
      }

      case 'mark_stored': {
        const fileId = String(msg.fileId ?? '');
        const storedBytes = Number(msg.storedBytes) || 0;
        for (const reqItem of requests.values()) {
          if (reqItem.fileId === fileId) {
            reqItem.status = 'stored';
            if (reqItem.hostId) {
              const host = hosts.get(reqItem.hostId);
              if (host) host.usedBytes += storedBytes || reqItem.totalBytes;
            }
          }
        }
        saveState();
        broadcastState();
        break;
      }

      case 'mark_deleted': {
        const fileId = String(msg.fileId ?? '');
        for (const [reqId, reqItem] of requests.entries()) {
          if (reqItem.fileId === fileId) {
            if (reqItem.hostId) {
              const host = hosts.get(reqItem.hostId);
              if (host) {
                host.usedBytes = Math.max(0, host.usedBytes - reqItem.totalBytes);
              }
            }
            requests.delete(reqId);
          }
        }
        fileToHost.delete(fileId);
        saveState();
        broadcastState();
        console.log(`[del] ${fileId} deleted after transfer`);
        break;
      }

      case 'request_retrieval': {
        const peer = socketToPeer.get(ws);
        if (!peer || peer.role !== 'client') return;

        const fileId = String(msg.fileId ?? '');
        const hostId = (msg.hostId as string) || fileToHost.get(fileId);
        if (!hostId) {
          send(ws, { type: 'error', message: 'No host registered for this file' });
          return;
        }
        const host = hosts.get(hostId);
        if (!host || !host.online) {
          send(ws, { type: 'error', message: 'Assigned host is currently offline' });
          return;
        }
        send(ws, { type: 'retrieval_ready', fileId, hostId, hostName: host.name });
        break;
      }

      case 'save_vault': {
        const vaultId = String(msg.vaultId ?? '').trim();
        if (!vaultId) {
          send(ws, { type: 'error', message: 'vaultId is required' });
          return;
        }
        vaults.set(vaultId, {
          vaultId,
          saltB64: String(msg.saltB64 ?? ''),
          ivB64: String(msg.ivB64 ?? ''),
          ciphertextB64: String(msg.ciphertextB64 ?? ''),
          updatedAt: Date.now(),
        });
        saveState();
        send(ws, { type: 'vault_saved', vaultId });
        console.log(`[vault] Saved encrypted vault "${vaultId}"`);
        break;
      }

      case 'load_vault': {
        const vaultId = String(msg.vaultId ?? '').trim();
        const vault = vaults.get(vaultId) || null;
        send(ws, { type: 'vault_data', vaultId, vault });
        break;
      }

      case 'verify_storage': {
        const peer = socketToPeer.get(ws);
        if (!peer || peer.role !== 'client') return;
        const fileId = String(msg.fileId ?? '');
        const hostId = (msg.hostId as string) || fileToHost.get(fileId);
        const host = hostId ? hosts.get(hostId) : undefined;
        if (!host || !host.online || !host.ws) {
          send(ws, { type: 'error', message: 'Host is offline; cannot verify storage' });
          return;
        }
        const challengeId = `pos_${randomUUID().slice(0, 8)}`;
        const nonce = randomBytes(16).toString('hex');
        pendingChallenges.set(challengeId, {
          clientId: peer.id,
          fileId,
          hostId: host.hostId,
          startedAt: Date.now(),
        });
        send(host.ws, {
          type: 'pos_challenge',
          challengeId,
          fileId,
          chunkIndex: 0,
          nonce,
        });
        break;
      }

      case 'pos_response': {
        const challengeId = String(msg.challengeId ?? '');
        const pending = pendingChallenges.get(challengeId);
        if (!pending) return;
        pendingChallenges.delete(challengeId);

        const host = hosts.get(pending.hostId);
        if (host && msg.ok) {
          host.lastVerifiedAt = Date.now();
          saveState();
        }
        const clientSock = clients.get(pending.clientId)?.ws;
        send(clientSock, {
          type: 'pos_verified',
          fileId: pending.fileId,
          hostId: pending.hostId,
          ok: Boolean(msg.ok),
          proofHash: msg.proofHash,
          latencyMs: Date.now() - pending.startedAt,
          error: msg.error,
        });
        break;
      }

      case 'signal': {
        const peer = socketToPeer.get(ws);
        if (!peer) return;
        const targetId = String(msg.targetId ?? '');
        const targetWs = findPeerSocket(targetId);
        if (!targetWs) {
          send(ws, { type: 'error', message: `Target peer ${targetId} is offline` });
          return;
        }
        send(targetWs, {
          type: 'signal',
          fromId: peer.id,
          fileId: msg.fileId,
          payload: msg.payload,
        });
        break;
      }

      case 'relay': {
        const peer = socketToPeer.get(ws);
        if (!peer) return;
        const targetId = String(msg.targetId ?? '');
        const targetWs = findPeerSocket(targetId);
        if (!targetWs) {
          send(ws, { type: 'error', message: `Target peer ${targetId} is offline` });
          return;
        }
        send(targetWs, {
          type: 'relay',
          fromId: peer.id,
          fileId: msg.fileId,
          payload: msg.payload,
        });
        break;
      }

      default:
        send(ws, { type: 'error', message: `Unknown message type: ${type}` });
    }
  });

  ws.on('close', () => {
    const peer = socketToPeer.get(ws);
    if (!peer) return;
    socketToPeer.delete(ws);

    if (peer.role === 'host') {
      const host = hosts.get(peer.id);
      if (host) {
        host.online = false;
        host.ws = null;
      }
      console.log(`[host-] ${peer.id} offline`);
    } else {
      clients.delete(peer.id);
      console.log(`[client-] ${peer.id} disconnected`);
    }
    broadcastState();
  });
});

server.listen(PORT, () => {
  console.log(`Coordinator listening on http://localhost:${PORT} (ws://localhost:${PORT})`);
});
