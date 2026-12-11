import {
  deleteHostFile,
  getHostChunk,
  getHostFileChunks,
  getHostStorageStats,
  saveHostChunk,
} from './hostStore';

export interface OpenStorageRequest {
  requestId: string;
  fileId: string;
  fileName: string;
  totalBytes: number;
  status: string;
  targetHostId?: string;
}

export interface HostedFileStat {
  fileId: string;
  chunks: number;
  bytes: number;
}

const RTC_CONFIG: RTCConfiguration = {
  iceServers: [{ urls: 'stun:stun.l.google.com:19302' }],
};

function uint8ToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToArrayBuffer(b64: string): ArrayBuffer {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function startBrowserHost(params: {
  coordinatorUrl: string;
  hostId: string;
  name: string;
  totalBytes: number;
  autoAccept: boolean;
  token?: string;
  authToken?: string;
  onLog: (line: string) => void;
  onRequests: (reqs: OpenStorageRequest[]) => void;
  onStats: (stats: { usedBytes: number; files: HostedFileStat[] }) => void;
  onDisconnect: () => void;
}): Promise<{
  acceptRequest: (requestId: string) => void;
  stop: () => void;
}> {
  const {
    coordinatorUrl,
    hostId,
    name,
    totalBytes,
    autoAccept,
    token,
    authToken,
    onLog,
    onRequests,
    onStats,
    onDisconnect,
  } = params;

  const initialStats = await getHostStorageStats();
  onStats(initialStats);
  let currentUsedBytes = initialStats.usedBytes;

  const ws = new WebSocket(coordinatorUrl);
  const peers = new Map<string, RTCPeerConnection>();
  const relayBytes = new Map<string, number>();
  let relayQueue = Promise.resolve();

  const refreshStats = async () => {
    const s = await getHostStorageStats();
    currentUsedBytes = s.usedBytes;
    onStats(s);
    return s;
  };

  ws.onopen = () => {
    ws.send(
      JSON.stringify({
        type: 'register_host',
        hostId,
        name,
        totalBytes,
        usedBytes: initialStats.usedBytes,
        token: token || undefined,
        authToken: authToken || undefined,
      }),
    );
  };

  ws.onclose = () => {
    for (const pc of peers.values()) pc.close();
    peers.clear();
    onDisconnect();
  };

  ws.onmessage = async (ev) => {
    let val: Record<string, unknown>;
    try {
      val = JSON.parse(ev.data);
    } catch {
      return;
    }

    const type = String(val.type || '');

    if (type === 'registered_host') {
      onLog(`[host] Registered online as "${val.hostId}"`);
      return;
    }

    if (type === 'error') {
      onLog(`[error] ${val.message}`);
      return;
    }

    if (type === 'state_update') {
      const reqs = (val.requests as OpenStorageRequest[]) || [];
      onRequests(reqs.filter((r) => r.status === 'open'));

      if (autoAccept) {
        const stats = await getHostStorageStats();
        const free = Math.max(0, totalBytes - stats.usedBytes);
        for (const req of reqs) {
          const targetedOk = !req.targetHostId || req.targetHostId === hostId;
          if (req.status === 'open' && targetedOk && req.totalBytes <= free) {
            onLog(`[match] Auto-accepting ${req.fileName} (${req.totalBytes} B)`);
            ws.send(JSON.stringify({ type: 'accept_request', requestId: req.requestId }));
            break;
          }
        }
      }
      return;
    }

    if (type === 'signal') {
      const fromId = String(val.fromId || '');
      const fileId = String(val.fileId || '');
      const payload = val.payload as {
        kind?: string;
        sdp?: string;
        candidate?: RTCIceCandidateInit;
      };
      const key = `${fromId}:${fileId}`;

      if (payload?.kind === 'offer' && payload.sdp) {
        onLog(`[rtc] Received offer for ${fileId}`);
        const pc = new RTCPeerConnection(RTC_CONFIG);

        pc.onicecandidate = (iceEv) => {
          if (iceEv.candidate) {
            ws.send(
              JSON.stringify({
                type: 'signal',
                targetId: fromId,
                fileId,
                payload: { kind: 'ice', candidate: iceEv.candidate.toJSON() },
              }),
            );
          }
        };

        pc.ondatachannel = (dcEv) => {
          const dc = dcEv.channel;
          dc.binaryType = 'arraybuffer';
          let activeFileId = '';
          let storedBytes = 0;
          let dcQueue = Promise.resolve();

          dc.onmessage = (msgEv) => {
            dcQueue = dcQueue.then(async () => {
              if (typeof msgEv.data === 'string') {
                const cmd = JSON.parse(msgEv.data);
                const fid = String(cmd.fileId || '');
                if (cmd.action === 'put_file') {
                  activeFileId = fid;
                  storedBytes = 0;
                  onLog(`[rtc-recv] Starting upload ${fid}`);
                } else if (cmd.action === 'put_done') {
                  onLog(`[rtc-recv] Finished ${fid} (${storedBytes} B)`);
                  await refreshStats();
                  dc.send(JSON.stringify({ action: 'ack', fileId: fid, storedBytes }));
                } else if (cmd.action === 'get_file') {
                  onLog(`[rtc-send] Serving ${fid}`);
                  const chunks = await getHostFileChunks(fid);
                  if (chunks.length === 0) {
                    dc.send(JSON.stringify({ action: 'error', message: 'File not found on browser host' }));
                    return;
                  }
                  for (const chunk of chunks) {
                    if (dc.bufferedAmount > 512 * 1024) {
                      await new Promise<void>((res) => {
                        dc.bufferedAmountLowThreshold = 128 * 1024;
                        dc.onbufferedamountlow = () => {
                          dc.onbufferedamountlow = null;
                          res();
                        };
                      });
                    }
                    dc.send(chunk);
                  }
                  dc.send(JSON.stringify({ action: 'get_done', fileId: fid }));
                  await deleteHostFile(fid);
                  await refreshStats();
                  onLog(`[rtc-send] Completed & deleted ${fid} from host`);
                }
              } else if (msgEv.data instanceof ArrayBuffer && activeFileId) {
                const buf = msgEv.data;
                if (buf.byteLength < 4) return;
                if (currentUsedBytes + buf.byteLength > totalBytes) {
                  dc.send(JSON.stringify({ action: 'error', message: 'Host storage quota exceeded' }));
                  return;
                }
                const chunkIdx = new DataView(buf).getUint32(0, false);
                await saveHostChunk(activeFileId, chunkIdx, buf);
                currentUsedBytes += buf.byteLength;
                storedBytes += buf.byteLength;
              }
            });
          };
        };

        await pc.setRemoteDescription({ type: 'offer', sdp: payload.sdp });
        const answer = await pc.createAnswer();
        await pc.setLocalDescription(answer);
        ws.send(
          JSON.stringify({
            type: 'signal',
            targetId: fromId,
            fileId,
            payload: { kind: 'answer', sdp: answer.sdp },
          }),
        );
        peers.set(key, pc);
      } else if (payload?.kind === 'ice' && payload.candidate) {
        const pc = peers.get(key);
        if (pc) await pc.addIceCandidate(payload.candidate);
      }
      return;
    }

    if (type === 'relay') {
      const fromId = String(val.fromId || '');
      const fileId = String(val.fileId || '');
      const payload = val.payload as { action?: string; data?: string };
      if (!payload) return;

      relayQueue = relayQueue.then(async () => {
        if (payload.action === 'put_file') {
          relayBytes.set(fileId, 0);
          onLog(`[relay-recv] Starting upload ${fileId}`);
        } else if (payload.action === 'put_chunk' && payload.data) {
          const buf = base64ToArrayBuffer(payload.data);
          if (currentUsedBytes + buf.byteLength > totalBytes) {
            ws.send(
              JSON.stringify({
                type: 'relay',
                targetId: fromId,
                fileId,
                payload: { action: 'error', message: 'Host storage quota exceeded' },
              }),
            );
            return;
          }
          if (buf.byteLength >= 4) {
            const chunkIdx = new DataView(buf).getUint32(0, false);
            await saveHostChunk(fileId, chunkIdx, buf);
            currentUsedBytes += buf.byteLength;
            relayBytes.set(fileId, (relayBytes.get(fileId) || 0) + buf.byteLength);
          }
        } else if (payload.action === 'put_done') {
          const bytes = relayBytes.get(fileId) || 0;
          relayBytes.delete(fileId);
          onLog(`[relay-recv] Finished ${fileId} (${bytes} B)`);
          await refreshStats();
          ws.send(
            JSON.stringify({
              type: 'relay',
              targetId: fromId,
              fileId,
              payload: { action: 'ack', fileId, storedBytes: bytes },
            }),
          );
        } else if (payload.action === 'get_file') {
          onLog(`[relay-send] Serving ${fileId}`);
          const chunks = await getHostFileChunks(fileId);
          if (chunks.length === 0) {
            ws.send(
              JSON.stringify({
                type: 'relay',
                targetId: fromId,
                fileId,
                payload: { action: 'error', message: 'File not found on browser host' },
              }),
            );
            return;
          }
          for (const chunk of chunks) {
            ws.send(
              JSON.stringify({
                type: 'relay',
                targetId: fromId,
                fileId,
                payload: { action: 'chunk', data: uint8ToBase64(new Uint8Array(chunk)) },
              }),
            );
          }
          ws.send(
            JSON.stringify({
              type: 'relay',
              targetId: fromId,
              fileId,
              payload: { action: 'get_done', fileId },
            }),
          );
          await deleteHostFile(fileId);
          await refreshStats();
          onLog(`[relay-send] Completed & deleted ${fileId} from host`);
        }
      });
      return;
    }

    if (type === 'pos_challenge') {
      const challengeId = String(val.challengeId || '');
      const fileId = String(val.fileId || '');
      const chunkIdx = Number(val.chunkIndex || 0);
      const nonce = String(val.nonce || '');
      const chunk = await getHostChunk(fileId, chunkIdx);
      if (!chunk) {
        ws.send(
          JSON.stringify({
            type: 'pos_response',
            challengeId,
            ok: false,
            error: 'Chunk not found in IndexedDB',
          }),
        );
        return;
      }
      const nonceBytes = new TextEncoder().encode(nonce);
      const combined = new Uint8Array(chunk.byteLength + nonceBytes.byteLength);
      combined.set(new Uint8Array(chunk), 0);
      combined.set(nonceBytes, chunk.byteLength);
      const digest = await crypto.subtle.digest('SHA-256', combined);
      const proofHash = toHex(digest);
      onLog(`[pos] Verified ${fileId} chunk ${chunkIdx}`);
      ws.send(
        JSON.stringify({
          type: 'pos_response',
          challengeId,
          ok: true,
          proofHash,
        }),
      );
    }
  };

  return {
    acceptRequest: (requestId: string) => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'accept_request', requestId }));
      }
    },
    stop: () => {
      ws.close();
    },
  };
}
