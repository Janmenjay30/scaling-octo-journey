import { useEffect, useRef, useState } from 'react';
import { startAuthentication, startRegistration } from '@simplewebauthn/browser';
import {
  CHUNK_SIZE,
  decryptVault,
  encryptVault,
  exportKeyBase64,
  fromBase64Url,
  generateFileKey,
  importKeyBase64,
  toBase64Url,
} from './crypto';
import { retrieveEncryptedFile, sendEncryptedFile } from './webrtc';
import {
  HostedFileStat,
  OpenStorageRequest,
  startBrowserHost,
} from './browserHost';

interface HostInfo {
  hostId: string;
  name: string;
  totalBytes: number;
  usedBytes: number;
  online: boolean;
  lastVerifiedAt?: number;
}

interface StoredFileMeta {
  fileId: string;
  fileName: string;
  mimeType: string;
  totalBytes: number;
  totalChunks: number;
  hostId: string;
  hostName: string;
  keyBase64: string;
  createdAt: number;
}

interface SharedLinkState {
  fileId: string;
  keyBase64: string;
  meta: {
    fileName: string;
    mimeType: string;
    totalBytes: number;
    totalChunks: number;
    hostId: string;
    hostName: string;
    hostOnline: boolean;
  } | null;
  error?: string;
}

function getDefaultCoordinatorUrl(): string {
  if (import.meta.env.VITE_COORDINATOR_URL) return import.meta.env.VITE_COORDINATOR_URL;
  if (window.location.port === '5173') return 'ws://localhost:8080';
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${window.location.host}`;
}

function getApiBaseUrl(): string {
  if (window.location.port === '5173') return 'http://localhost:8080';
  return window.location.origin;
}

const COORDINATOR_URL = getDefaultCoordinatorUrl();
const STORAGE_KEY = 'octovault_files_v1';
const SESSION_KEY = 'octovault_session_v1';

interface AuthSession {
  token: string;
  user: { userId: string; username: string };
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function App() {
  const wsRef = useRef<WebSocket | null>(null);
  const [connected, setConnected] = useState(false);
  const [clientId, setClientId] = useState<string>('');
  const [hosts, setHosts] = useState<HostInfo[]>([]);
  const [targetHostId, setTargetHostId] = useState<string>('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [status, setStatus] = useState<string>('Idle');
  const [progress, setProgress] = useState<number>(0);
  const [busy, setBusy] = useState(false);
  const [storedFiles, setStoredFiles] = useState<StoredFileMeta[]>(() => {
    try {
      return JSON.parse(localStorage.getItem(STORAGE_KEY) || '[]');
    } catch {
      return [];
    }
  });
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [previewMime, setPreviewMime] = useState<string>('');
  const [previewName, setPreviewName] = useState<string>('');

  // Vault sync state
  const [vaultId, setVaultId] = useState<string>('');
  const [vaultPassphrase, setVaultPassphrase] = useState<string>('');
  const [vaultStatus, setVaultStatus] = useState<string>('');

  // Share link state (/f/<fileId>#<base64UrlKey>)
  const [sharedLink, setSharedLink] = useState<SharedLinkState | null>(null);

  // Role switcher: client vs host
  const [mode, setMode] = useState<'client' | 'host'>('client');
  const hostCtrlRef = useRef<{ acceptRequest: (id: string) => void; stop: () => void } | null>(null);
  const [hostRunning, setHostRunning] = useState(false);
  const [hostName, setHostName] = useState('My Browser Node');
  const [hostQuotaGb, setHostQuotaGb] = useState(2);
  const [hostToken, setHostToken] = useState('');
  const [hostAutoAccept, setHostAutoAccept] = useState(true);
  const [hostLogs, setHostLogs] = useState<string[]>([]);
  const [hostOpenReqs, setHostOpenReqs] = useState<OpenStorageRequest[]>([]);
  const [hostStats, setHostStats] = useState<{ usedBytes: number; files: HostedFileStat[] }>({
    usedBytes: 0,
    files: [],
  });

  // Device Passkey (WebAuthn) auth state
  const [session, setSession] = useState<AuthSession | null>(() => {
    try {
      return JSON.parse(localStorage.getItem(SESSION_KEY) || 'null');
    } catch {
      return null;
    }
  });
  const [authUsername, setAuthUsername] = useState('');
  const [authMsg, setAuthMsg] = useState('');
  const [authBusy, setAuthBusy] = useState(false);

  useEffect(() => {
    if (session) {
      localStorage.setItem(SESSION_KEY, JSON.stringify(session));
      if (!vaultId) setVaultId(session.user.username);
    } else {
      localStorage.removeItem(SESSION_KEY);
    }
  }, [session]);

  useEffect(() => {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(storedFiles));
  }, [storedFiles]);

  useEffect(() => {
    const match = window.location.pathname.match(/^\/f\/([^/]+)$/);
    if (match) {
      const fileId = decodeURIComponent(match[1]);
      const hashKey = window.location.hash.replace(/^#/, '');
      if (!hashKey) {
        setSharedLink({ fileId, keyBase64: '', meta: null, error: 'Missing decryption key in URL #fragment.' });
      } else {
        const keyBase64 = fromBase64Url(hashKey);
        setSharedLink({ fileId, keyBase64, meta: null });
        fetch(`${getApiBaseUrl()}/api/files/${encodeURIComponent(fileId)}`)
          .then((r) => (r.ok ? r.json() : Promise.reject(new Error('File not found on coordinator'))))
          .then((meta) => setSharedLink({ fileId, keyBase64, meta }))
          .catch((err) =>
            setSharedLink({ fileId, keyBase64, meta: null, error: (err as Error).message }),
          );
      }
    }
  }, []);

  useEffect(() => {
    const ws = new WebSocket(COORDINATOR_URL);
    wsRef.current = ws;

    ws.onopen = () => {
      setConnected(true);
      ws.send(JSON.stringify({ type: 'register_client' }));
    };

    ws.onclose = () => {
      setConnected(false);
    };

    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'registered_client') {
          setClientId(msg.clientId);
        } else if (msg.type === 'state_update') {
          setHosts(msg.hosts || []);
        } else if (msg.type === 'pos_verified') {
          if (msg.ok) {
            setStatus(
              `Proof-of-Storage verified on ${msg.hostId} in ${msg.latencyMs}ms (proof: ${String(
                msg.proofHash,
              ).slice(0, 16)}...)`,
            );
          } else {
            setStatus(`Proof-of-Storage FAILED: ${msg.error || 'unknown error'}`);
          }
        }
      } catch {
        // ignore non-json
      }
    };

    return () => ws.close();
  }, []);

  async function handleUpload() {
    const ws = wsRef.current;
    if (!ws || !selectedFile || !connected) return;

    setBusy(true);
    setProgress(0);
    setStatus('Generating AES-256-GCM key locally...');

    try {
      const key = await generateFileKey();
      const keyBase64 = await exportKeyBase64(key);
      const fileId = `file_${crypto.randomUUID().slice(0, 10)}`;
      const totalChunks = Math.max(1, Math.ceil(selectedFile.size / CHUNK_SIZE));

      setStatus('Posting storage request & waiting for a host to accept...');

      const matched = await new Promise<{ hostId: string; hostName: string }>((resolve, reject) => {
        const timer = setTimeout(() => {
          ws.removeEventListener('message', onMatch);
          reject(new Error('No host accepted the request in time'));
        }, 60000);

        const onMatch = (ev: MessageEvent) => {
          try {
            const msg = JSON.parse(ev.data);
            if (msg.type === 'request_matched' && msg.request?.fileId === fileId) {
              clearTimeout(timer);
              ws.removeEventListener('message', onMatch);
              resolve({ hostId: msg.hostId, hostName: msg.hostName });
            } else if (msg.type === 'error') {
              clearTimeout(timer);
              ws.removeEventListener('message', onMatch);
              reject(new Error(msg.message));
            }
          } catch {
            // ignore
          }
        };

        ws.addEventListener('message', onMatch);
        ws.send(
          JSON.stringify({
            type: 'create_request',
            fileId,
            fileName: selectedFile.name,
            mimeType: selectedFile.type || 'application/octet-stream',
            totalBytes: selectedFile.size,
            totalChunks,
            targetHostId: targetHostId || undefined,
          }),
        );
      });

      setStatus(`Matched with ${matched.hostName}. Encrypting & streaming...`);

      const storedBytes = await sendEncryptedFile({
        ws,
        hostId: matched.hostId,
        fileId,
        file: selectedFile,
        key,
        onProgress: setProgress,
      });

      ws.send(JSON.stringify({ type: 'mark_stored', fileId, storedBytes }));

      setStoredFiles((prev) => [
        {
          fileId,
          fileName: selectedFile.name,
          mimeType: selectedFile.type || 'application/octet-stream',
          totalBytes: selectedFile.size,
          totalChunks,
          hostId: matched.hostId,
          hostName: matched.hostName,
          keyBase64,
          createdAt: Date.now(),
        },
        ...prev,
      ]);

      setStatus(`Uploaded & encrypted "${selectedFile.name}" on ${matched.hostName}!`);
      setSelectedFile(null);
    } catch (err) {
      setStatus(`Error: ${(err as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  async function handleRetrieve(item: {
    fileId: string;
    fileName: string;
    mimeType: string;
    totalChunks: number;
    hostId: string;
    hostName: string;
    keyBase64: string;
  }) {
    const ws = wsRef.current;
    if (!ws || !connected) return;

    setBusy(true);
    setProgress(0);
    setStatus(`Checking if ${item.hostName} is online...`);

    try {
      const ready = await new Promise<{ hostId: string; hostName: string }>((resolve, reject) => {
        const timer = setTimeout(() => {
          ws.removeEventListener('message', onMsg);
          reject(new Error('Coordinator timed out'));
        }, 10000);

        const onMsg = (ev: MessageEvent) => {
          try {
            const msg = JSON.parse(ev.data);
            if (msg.type === 'retrieval_ready' && msg.fileId === item.fileId) {
              clearTimeout(timer);
              ws.removeEventListener('message', onMsg);
              resolve({ hostId: msg.hostId, hostName: msg.hostName });
            } else if (msg.type === 'error') {
              clearTimeout(timer);
              ws.removeEventListener('message', onMsg);
              reject(new Error(msg.message));
            }
          } catch {
            // ignore
          }
        };

        ws.addEventListener('message', onMsg);
        ws.send(
          JSON.stringify({
            type: 'request_retrieval',
            fileId: item.fileId,
            hostId: item.hostId,
          }),
        );
      });

      setStatus(`Streaming encrypted chunks from ${ready.hostName} & decrypting...`);
      const key = await importKeyBase64(item.keyBase64);
      const blob = await retrieveEncryptedFile({
        ws,
        hostId: ready.hostId,
        fileId: item.fileId,
        totalChunks: item.totalChunks,
        key,
        mimeType: item.mimeType,
        onProgress: setProgress,
      });

      if (previewUrl) URL.revokeObjectURL(previewUrl);
      const url = URL.createObjectURL(blob);
      setPreviewUrl(url);
      setPreviewMime(item.mimeType);
      setPreviewName(item.fileName);

      ws.send(JSON.stringify({ type: 'mark_deleted', fileId: item.fileId }));
      setStoredFiles((prev) => prev.filter((f) => f.fileId !== item.fileId));
      setStatus(`Decrypted "${item.fileName}" and deleted from host!`);
    } catch (err) {
      setStatus(`Error: ${(err as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  async function handleBackupVault() {
    const ws = wsRef.current;
    if (!ws || !connected || !vaultId.trim() || !vaultPassphrase) return;
    setVaultStatus('Deriving Master KEK (PBKDF2 600k) & encrypting vault...');
    try {
      const encrypted = await encryptVault(vaultPassphrase, storedFiles);
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => {
          ws.removeEventListener('message', onSaved);
          reject(new Error('Vault save timed out'));
        }, 10000);
        const onSaved = (ev: MessageEvent) => {
          const msg = JSON.parse(ev.data);
          if (msg.type === 'vault_saved' && msg.vaultId === vaultId.trim()) {
            clearTimeout(timer);
            ws.removeEventListener('message', onSaved);
            resolve();
          }
        };
        ws.addEventListener('message', onSaved);
        ws.send(JSON.stringify({ type: 'save_vault', vaultId: vaultId.trim(), ...encrypted }));
      });
      setVaultStatus(`Encrypted vault "${vaultId.trim()}" backed up (${storedFiles.length} files).`);
    } catch (err) {
      setVaultStatus(`Backup failed: ${(err as Error).message}`);
    }
  }

  async function handleRestoreVault() {
    const ws = wsRef.current;
    if (!ws || !connected || !vaultId.trim() || !vaultPassphrase) return;
    setVaultStatus('Fetching encrypted vault & decrypting locally...');
    try {
      const vault = await new Promise<{ saltB64: string; ivB64: string; ciphertextB64: string } | null>(
        (resolve, reject) => {
          const timer = setTimeout(() => {
            ws.removeEventListener('message', onData);
            reject(new Error('Vault load timed out'));
          }, 10000);
          const onData = (ev: MessageEvent) => {
            const msg = JSON.parse(ev.data);
            if (msg.type === 'vault_data' && msg.vaultId === vaultId.trim()) {
              clearTimeout(timer);
              ws.removeEventListener('message', onData);
              resolve(msg.vault);
            }
          };
          ws.addEventListener('message', onData);
          ws.send(JSON.stringify({ type: 'load_vault', vaultId: vaultId.trim() }));
        },
      );
      if (!vault) {
        setVaultStatus(`No vault found for "${vaultId.trim()}".`);
        return;
      }
      const restored = await decryptVault<StoredFileMeta[]>(vaultPassphrase, vault);
      setStoredFiles(restored);
      setVaultStatus(`Restored ${restored.length} encrypted file keys from "${vaultId.trim()}".`);
    } catch {
      setVaultStatus('Decryption failed: wrong passphrase or corrupted vault.');
    }
  }

  function handleVerifyPos(item: StoredFileMeta) {
    const ws = wsRef.current;
    if (!ws || !connected) return;
    setStatus(`Sending Proof-of-Storage challenge to ${item.hostName}...`);
    ws.send(JSON.stringify({ type: 'verify_storage', fileId: item.fileId, hostId: item.hostId }));
  }

  function copyShareLink(item: StoredFileMeta) {
    const url = `${window.location.origin}/f/${encodeURIComponent(item.fileId)}#${toBase64Url(
      item.keyBase64,
    )}`;
    navigator.clipboard.writeText(url);
    setStatus(`Copied zero-knowledge share link for "${item.fileName}" (key stays in #fragment).`);
  }

  async function handleStartHost() {
    if (hostRunning) return;
    const cleanName = hostName.trim() || 'Browser Host';
    const slug = cleanName.toLowerCase().replace(/[^a-z0-9]+/g, '-');
    const hostId = session ? `host_${session.user.username.toLowerCase()}_${slug}` : `host_${slug}`;
    const totalBytes = Math.max(1, hostQuotaGb) * 1024 * 1024 * 1024;
    setHostLogs((prev) => [`Starting "${cleanName}" (${hostQuotaGb} GB quota)...`, ...prev]);

    const ctrl = await startBrowserHost({
      coordinatorUrl: COORDINATOR_URL,
      hostId,
      name: session ? `${cleanName} (@${session.user.username})` : cleanName,
      totalBytes,
      autoAccept: hostAutoAccept,
      token: hostToken.trim() || undefined,
      authToken: session?.token,
      onLog: (line) => setHostLogs((prev) => [line, ...prev].slice(0, 50)),
      onRequests: setHostOpenReqs,
      onStats: setHostStats,
      onDisconnect: () => {
        setHostRunning(false);
        hostCtrlRef.current = null;
        setHostLogs((prev) => ['[host] Disconnected from coordinator', ...prev]);
      },
    });
    hostCtrlRef.current = ctrl;
    setHostRunning(true);
  }

  function handleStopHost() {
    hostCtrlRef.current?.stop();
    hostCtrlRef.current = null;
    setHostRunning(false);
  }

  async function handlePasskeyRegister() {
    const username = authUsername.trim();
    if (!username) {
      setAuthMsg('Enter a username to register your device passkey.');
      return;
    }
    setAuthBusy(true);
    setAuthMsg('Requesting device passkey prompt...');
    try {
      const optRes = await fetch(`${getApiBaseUrl()}/api/auth/register/options`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username }),
      });
      const optData = await optRes.json();
      if (!optRes.ok) throw new Error(optData.error || 'Failed to start registration');

      const attResp = await startRegistration({ optionsJSON: optData.options });

      const verRes = await fetch(`${getApiBaseUrl()}/api/auth/register/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ challengeId: optData.challengeId, response: attResp }),
      });
      const verData = await verRes.json();
      if (!verRes.ok || !verData.verified) {
        throw new Error(verData.error || 'Passkey verification failed');
      }
      setSession({ token: verData.token, user: verData.user });
      setAuthMsg(`Device passkey registered for @${verData.user.username}!`);
    } catch (err) {
      setAuthMsg(`Passkey error: ${(err as Error).message}`);
    } finally {
      setAuthBusy(false);
    }
  }

  async function handlePasskeyLogin() {
    setAuthBusy(true);
    setAuthMsg('Waiting for device passkey verification...');
    try {
      const optRes = await fetch(`${getApiBaseUrl()}/api/auth/login/options`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: authUsername.trim() || undefined }),
      });
      const optData = await optRes.json();
      if (!optRes.ok) throw new Error(optData.error || 'Failed to start login');

      const authResp = await startAuthentication({ optionsJSON: optData.options });

      const verRes = await fetch(`${getApiBaseUrl()}/api/auth/login/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ challengeId: optData.challengeId, response: authResp }),
      });
      const verData = await verRes.json();
      if (!verRes.ok || !verData.verified) {
        throw new Error(verData.error || 'Device login failed');
      }
      setSession({ token: verData.token, user: verData.user });
      setAuthMsg(`Signed in with device passkey as @${verData.user.username}!`);
    } catch (err) {
      setAuthMsg(`Sign-in error: ${(err as Error).message}`);
    } finally {
      setAuthBusy(false);
    }
  }

  const onlineHosts = hosts.filter((h) => h.online);

  return (
    <div className="container">
      <header className="header">
        <div>
          <h1>OctoVault</h1>
          <p className="subtitle">Personal Cloud Mesh & Zero-Knowledge P2P Storage</p>
        </div>
        <div className="actions" style={{ alignItems: 'center' }}>
          <div className={`badge ${connected ? 'badge-ok' : 'badge-err'}`}>
            {connected ? `Client (${clientId || '...'})` : 'Disconnected'}
          </div>
          {hostRunning && <div className="badge badge-ok">Host Online</div>}
        </div>
      </header>

      <section className="card" style={{ marginBottom: 20 }}>
        {session ? (
          <div className="preview-header">
            <div>
              <strong>Signed in with Device Passkey:</strong>{' '}
              <span className="mono">@{session.user.username}</span>{' '}
              <span className="muted">({session.user.userId})</span>
            </div>
            <button
              className="btn-secondary"
              onClick={() => {
                setSession(null);
                setAuthMsg('Signed out.');
              }}
            >
              Sign Out
            </button>
          </div>
        ) : (
          <div className="actions" style={{ alignItems: 'center' }}>
            <input
              className="input"
              style={{ maxWidth: 220 }}
              placeholder="Username (for new passkey)"
              value={authUsername}
              disabled={authBusy}
              onChange={(e) => setAuthUsername(e.target.value)}
            />
            <button className="btn" disabled={authBusy} onClick={handlePasskeyRegister}>
              Register Device (Passkey)
            </button>
            <button className="btn-secondary" disabled={authBusy} onClick={handlePasskeyLogin}>
              Sign In with Device
            </button>
            {authMsg && <span className="muted">{authMsg}</span>}
          </div>
        )}
      </section>

      <div className="tabs">
        <button
          className={`tab ${mode === 'client' ? 'tab-active' : ''}`}
          onClick={() => setMode('client')}
        >
          Use Storage (Client)
        </button>
        <button
          className={`tab ${mode === 'host' ? 'tab-active' : ''}`}
          onClick={() => setMode('host')}
        >
          Lend Storage (Host System)
        </button>
      </div>

      {mode === 'host' ? (
        <div className="grid">
          <section className="card">
            <h2>Lend Storage From This Device</h2>
            <p className="muted">
              Register your laptop or phone as an encrypted storage node directly in the browser
              (stored in IndexedDB). You only ever hold unreadable AES-256-GCM chunks.
            </p>
            <div className="field">
              <label className="muted">Host Name</label>
              <input
                className="input"
                disabled={hostRunning}
                value={hostName}
                onChange={(e) => setHostName(e.target.value)}
              />
            </div>
            <div className="field">
              <label className="muted">Storage Quota to Lend (GB)</label>
              <input
                className="input"
                type="number"
                min={1}
                max={100}
                disabled={hostRunning}
                value={hostQuotaGb}
                onChange={(e) => setHostQuotaGb(Number(e.target.value) || 1)}
              />
            </div>
            <div className="field">
              <label className="muted">Host Secret Token (optional, prevents spoofing)</label>
              <input
                className="input"
                type="password"
                placeholder="Optional secret token"
                disabled={hostRunning}
                value={hostToken}
                onChange={(e) => setHostToken(e.target.value)}
              />
            </div>
            <label className="checkbox-row">
              <input
                type="checkbox"
                disabled={hostRunning}
                checked={hostAutoAccept}
                onChange={(e) => setHostAutoAccept(e.target.checked)}
              />
              <span className="muted">Auto-accept incoming storage requests</span>
            </label>
            <div style={{ marginTop: 12 }}>
              {hostRunning ? (
                <button className="btn-secondary" onClick={handleStopHost}>
                  Stop Lending Storage
                </button>
              ) : (
                <button className="btn" onClick={handleStartHost}>
                  Start Lending Storage
                </button>
              )}
            </div>
            <div className="status-box">
              <strong>Used:</strong> {formatBytes(hostStats.usedBytes)} /{' '}
              {formatBytes(hostQuotaGb * 1024 * 1024 * 1024)}
            </div>
            <p className="muted" style={{ marginTop: 12 }}>
              For 24/7 background disk hosting on a laptop/NAS, run the Rust CLI:{' '}
              <span className="mono">
                cargo run -- --name my-laptop --storage-gb 10 --coordinator {COORDINATOR_URL}
              </span>
            </p>
          </section>

          <section className="card">
            <h2>Open Storage Requests ({hostOpenReqs.length})</h2>
            {hostOpenReqs.length === 0 ? (
              <p className="muted">No open requests right now.</p>
            ) : (
              <ul className="list">
                {hostOpenReqs.map((r) => (
                  <li key={r.requestId} className="list-item">
                    <div>
                      <strong>{r.fileName}</strong> ({formatBytes(r.totalBytes)})
                    </div>
                    <button
                      className="btn"
                      disabled={!hostRunning}
                      onClick={() => hostCtrlRef.current?.acceptRequest(r.requestId)}
                    >
                      Accept
                    </button>
                  </li>
                ))}
              </ul>
            )}

            <hr className="divider" />
            <h2>Encrypted Blobs Stored Here ({hostStats.files.length})</h2>
            {hostStats.files.length === 0 ? (
              <p className="muted">No encrypted chunks stored on this device yet.</p>
            ) : (
              <ul className="list">
                {hostStats.files.map((f) => (
                  <li key={f.fileId} className="list-item">
                    <div>
                      <span className="mono">{f.fileId}</span>
                      <div className="muted">
                        {f.chunks} chunks • {formatBytes(f.bytes)} (encrypted)
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
            )}

            <hr className="divider" />
            <h2>Host Activity Log</h2>
            <div className="status-box" style={{ maxHeight: 160, overflowY: 'auto' }}>
              {hostLogs.length === 0 ? (
                <div className="muted">Waiting to start...</div>
              ) : (
                hostLogs.map((line, idx) => (
                  <div key={idx} className="mono">
                    {line}
                  </div>
                ))
              )}
            </div>
          </section>
        </div>
      ) : (
        <>

      {sharedLink && (
        <section className="card" style={{ marginBottom: 20, borderColor: '#2f81f7' }}>
          <div className="preview-header">
            <h2>Shared Zero-Knowledge File</h2>
            <a className="btn-secondary" href="/">
              Open Full App
            </a>
          </div>
          {sharedLink.error ? (
            <p className="warn">{sharedLink.error}</p>
          ) : !sharedLink.meta ? (
            <p className="muted">Loading file metadata...</p>
          ) : (
            <div>
              <p className="meta">
                <strong>{sharedLink.meta.fileName}</strong> ({formatBytes(sharedLink.meta.totalBytes)}) on{' '}
                <strong>{sharedLink.meta.hostName}</strong>
              </p>
              <button
                className="btn"
                disabled={busy || !connected || !sharedLink.meta.hostOnline}
                onClick={() =>
                  handleRetrieve({
                    fileId: sharedLink.fileId,
                    fileName: sharedLink.meta!.fileName,
                    mimeType: sharedLink.meta!.mimeType,
                    totalChunks: sharedLink.meta!.totalChunks,
                    hostId: sharedLink.meta!.hostId,
                    hostName: sharedLink.meta!.hostName,
                    keyBase64: sharedLink.keyBase64,
                  })
                }
              >
                {busy ? 'Decrypting...' : 'Decrypt & Play / Download'}
              </button>
            </div>
          )}
        </section>
      )}

      <div className="grid">
        <section className="card">
          <h2>1. Upload & Encrypt</h2>
          <p className="muted">
            Your file is encrypted in your browser with AES-256-GCM before leaving your device.
          </p>
          <div className="field">
            <label className="muted">Target Host</label>
            <select
              className="input"
              value={targetHostId}
              disabled={busy}
              onChange={(e) => setTargetHostId(e.target.value)}
            >
              <option value="">Any Online Host (Auto-match)</option>
              {onlineHosts.map((h) => (
                <option key={h.hostId} value={h.hostId}>
                  {h.name} ({formatBytes(Math.max(0, h.totalBytes - h.usedBytes))} free)
                </option>
              ))}
            </select>
          </div>
          <input
            type="file"
            disabled={busy}
            onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
          />
          {selectedFile && (
            <p className="meta">
              Selected: <strong>{selectedFile.name}</strong> ({formatBytes(selectedFile.size)})
            </p>
          )}
          <div style={{ marginTop: 12 }}>
            <button
              className="btn"
              disabled={!connected || !selectedFile || busy || onlineHosts.length === 0}
              onClick={handleUpload}
            >
              {busy ? 'Transferring...' : 'Request Storage & Encrypt Upload'}
            </button>
          </div>
          {onlineHosts.length === 0 && (
            <p className="warn">No online hosts available. Start the Rust host-agent first.</p>
          )}
          <div className="status-box">
            <div>{status}</div>
            {progress > 0 && (
              <progress value={progress} max={100} style={{ width: '100%', marginTop: 8 }} />
            )}
          </div>
        </section>

        <section className="card">
          <h2>Online Storage Hosts ({onlineHosts.length})</h2>
          {hosts.length === 0 ? (
            <p className="muted">No hosts registered yet.</p>
          ) : (
            <ul className="list">
              {hosts.map((h) => (
                <li key={h.hostId} className="list-item">
                  <div>
                    <strong>{h.name}</strong> <span className="mono">({h.hostId})</span>
                    <div className="muted">
                      Free: {formatBytes(Math.max(0, h.totalBytes - h.usedBytes))} /{' '}
                      {formatBytes(h.totalBytes)}
                    </div>
                  </div>
                  <span className={`badge ${h.online ? 'badge-ok' : 'badge-off'}`}>
                    {h.online ? 'Online' : 'Offline'}
                  </span>
                </li>
              ))}
            </ul>
          )}

          <hr className="divider" />
          <h2>Encrypted Key Vault Sync</h2>
          <p className="muted">
            Wrap your file keys locally with a passphrase (PBKDF2 + AES-256-GCM) to restore on any device.
          </p>
          <div className="vault-form">
            <input
              className="input"
              placeholder="Vault ID (e.g. my-vault)"
              value={vaultId}
              onChange={(e) => setVaultId(e.target.value)}
            />
            <input
              className="input"
              type="password"
              placeholder="Passphrase (never leaves browser)"
              value={vaultPassphrase}
              onChange={(e) => setVaultPassphrase(e.target.value)}
            />
            <div className="actions">
              <button
                className="btn-secondary"
                disabled={!connected || !vaultId.trim() || !vaultPassphrase}
                onClick={handleBackupVault}
              >
                Backup Vault
              </button>
              <button
                className="btn-secondary"
                disabled={!connected || !vaultId.trim() || !vaultPassphrase}
                onClick={handleRestoreVault}
              >
                Restore Vault
              </button>
            </div>
            {vaultStatus && <div className="muted">{vaultStatus}</div>}
          </div>
        </section>
      </div>

      <section className="card" style={{ marginTop: 20 }}>
        <h2>2. My Encrypted Files</h2>
        {storedFiles.length === 0 ? (
          <p className="muted">No files uploaded or restored in this browser yet.</p>
        ) : (
          <ul className="list">
            {storedFiles.map((f) => (
              <li key={f.fileId} className="list-item">
                <div>
                  <strong>{f.fileName}</strong> ({formatBytes(f.totalBytes)})
                  <div className="muted">
                    Host: {f.hostName} • File ID: <span className="mono">{f.fileId}</span>
                  </div>
                </div>
                <div className="actions">
                  <button className="btn-secondary" onClick={() => copyShareLink(f)}>
                    Copy Share Link
                  </button>
                  <button
                    className="btn-secondary"
                    disabled={!connected}
                    onClick={() => handleVerifyPos(f)}
                  >
                    Verify (PoS)
                  </button>
                  <button className="btn" disabled={busy || !connected} onClick={() => handleRetrieve(f)}>
                    Retrieve & Decrypt
                  </button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>

      {previewUrl && (
        <section className="card" style={{ marginTop: 20 }}>
          <div className="preview-header">
            <h2>Decrypted Preview: {previewName}</h2>
            <a className="btn" href={previewUrl} download={previewName}>
              Download File
            </a>
          </div>
          {previewMime.startsWith('video/') ? (
            <video src={previewUrl} controls style={{ width: '100%', maxHeight: 420, marginTop: 12 }} />
          ) : previewMime.startsWith('image/') ? (
            <img src={previewUrl} alt={previewName} style={{ maxWidth: '100%', marginTop: 12 }} />
          ) : (
            <p className="muted">File decrypted and ready to download above.</p>
          )}
        </section>
      )}
        </>
      )}
    </div>
  );
}
