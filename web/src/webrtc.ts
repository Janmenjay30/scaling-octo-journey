import { CHUNK_SIZE, decryptChunk, encryptChunk } from './crypto';

export interface SignalMessage {
  type: 'signal';
  fromId: string;
  fileId: string;
  payload: {
    kind: 'offer' | 'answer' | 'ice';
    sdp?: string;
    candidate?: RTCIceCandidateInit;
  };
}

const RTC_CONFIG: RTCConfiguration = {
  iceServers: [{ urls: 'stun:stun.l.google.com:19302' }],
};

function createPeerWithSignaling(
  ws: WebSocket,
  hostId: string,
  fileId: string,
): {
  pc: RTCPeerConnection;
  dc: RTCDataChannel;
  cleanup: () => void;
} {
  const pc = new RTCPeerConnection(RTC_CONFIG);
  const dc = pc.createDataChannel('storage', { ordered: true });
  dc.binaryType = 'arraybuffer';

  pc.onicecandidate = (ev) => {
    if (ev.candidate) {
      ws.send(
        JSON.stringify({
          type: 'signal',
          targetId: hostId,
          fileId,
          payload: { kind: 'ice', candidate: ev.candidate.toJSON() },
        }),
      );
    }
  };

  const onMessage = async (ev: MessageEvent) => {
    let msg: SignalMessage;
    try {
      msg = JSON.parse(ev.data);
    } catch {
      return;
    }
    if (msg.type !== 'signal' || msg.fromId !== hostId || msg.fileId !== fileId) return;

    if (msg.payload.kind === 'answer' && msg.payload.sdp) {
      await pc.setRemoteDescription({ type: 'answer', sdp: msg.payload.sdp });
    } else if (msg.payload.kind === 'ice' && msg.payload.candidate) {
      await pc.addIceCandidate(msg.payload.candidate);
    }
  };

  ws.addEventListener('message', onMessage);

  const cleanup = () => {
    ws.removeEventListener('message', onMessage);
    dc.close();
    pc.close();
  };

  return { pc, dc, cleanup };
}

async function negotiateAndOpenChannel(
  ws: WebSocket,
  hostId: string,
  fileId: string,
): Promise<{ pc: RTCPeerConnection; dc: RTCDataChannel; cleanup: () => void }> {
  const { pc, dc, cleanup } = createPeerWithSignaling(ws, hostId, fileId);

  const openPromise = new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('WebRTC connection timed out')), 8000);
    dc.onopen = () => {
      clearTimeout(timer);
      resolve();
    };
    dc.onerror = () => {
      clearTimeout(timer);
      reject(new Error('WebRTC DataChannel error'));
    };
  });

  try {
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);

    ws.send(
      JSON.stringify({
        type: 'signal',
        targetId: hostId,
        fileId,
        payload: { kind: 'offer', sdp: offer.sdp },
      }),
    );

    await openPromise;
    return { pc, dc, cleanup };
  } catch (err) {
    cleanup();
    throw err;
  }
}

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

function waitForDrain(dc: RTCDataChannel): Promise<void> {
  if (dc.bufferedAmount < 512 * 1024) return Promise.resolve();
  return new Promise((resolve) => {
    dc.bufferedAmountLowThreshold = 128 * 1024;
    dc.onbufferedamountlow = () => {
      dc.onbufferedamountlow = null;
      resolve();
    };
  });
}

export async function sendEncryptedFile(params: {
  ws: WebSocket;
  hostId: string;
  fileId: string;
  file: File;
  key: CryptoKey;
  onProgress: (pct: number) => void;
}): Promise<number> {
  const { ws, hostId, fileId, file, key, onProgress } = params;
  const totalChunks = Math.max(1, Math.ceil(file.size / CHUNK_SIZE));

  let channel: { dc: RTCDataChannel; cleanup: () => void } | null = null;
  try {
    channel = await negotiateAndOpenChannel(ws, hostId, fileId);
  } catch {
    return sendEncryptedFileViaRelay({ ws, hostId, fileId, file, key, totalChunks, onProgress });
  }

  const { dc, cleanup } = channel;

  try {
    let timer: ReturnType<typeof setTimeout> | null = null;
    const ackPromise = new Promise<number>((resolve, reject) => {
      dc.onmessage = (ev) => {
        if (typeof ev.data === 'string') {
          const msg = JSON.parse(ev.data);
          if (msg.action === 'ack' && msg.fileId === fileId) {
            if (timer) clearTimeout(timer);
            resolve(Number(msg.storedBytes) || file.size);
          } else if (msg.action === 'error') {
            if (timer) clearTimeout(timer);
            reject(new Error(msg.message || 'Host storage error'));
          }
        }
      };
      (dc as unknown as { _rejectAck?: (err: Error) => void })._rejectAck = reject;
    });

    dc.send(JSON.stringify({ action: 'put_file', fileId, totalChunks }));

    for (let i = 0; i < totalChunks; i++) {
      const start = i * CHUNK_SIZE;
      const end = Math.min(file.size, start + CHUNK_SIZE);
      const plainBuf = await file.slice(start, end).arrayBuffer();
      const frame = await encryptChunk(key, fileId, i, plainBuf);
      await waitForDrain(dc);
      dc.send(frame);
      onProgress(Math.round(((i + 1) / totalChunks) * 100));
    }

    dc.send(JSON.stringify({ action: 'put_done', fileId }));
    timer = setTimeout(() => {
      (dc as unknown as { _rejectAck?: (err: Error) => void })._rejectAck?.(
        new Error('Host ack timed out'),
      );
    }, 60000);
    const storedBytes = await ackPromise;
    return storedBytes;
  } finally {
    cleanup();
  }
}

async function sendEncryptedFileViaRelay(params: {
  ws: WebSocket;
  hostId: string;
  fileId: string;
  file: File;
  key: CryptoKey;
  totalChunks: number;
  onProgress: (pct: number) => void;
}): Promise<number> {
  const { ws, hostId, fileId, file, key, totalChunks, onProgress } = params;

  let timer: ReturnType<typeof setTimeout> | null = null;
  let rejectAck: ((err: Error) => void) | null = null;

  const ackPromise = new Promise<number>((resolve, reject) => {
    rejectAck = reject;
    const onMsg = (ev: MessageEvent) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'relay' && msg.fileId === fileId) {
          if (msg.payload?.action === 'ack') {
            if (timer) clearTimeout(timer);
            ws.removeEventListener('message', onMsg);
            resolve(Number(msg.payload.storedBytes) || file.size);
          } else if (msg.payload?.action === 'error') {
            if (timer) clearTimeout(timer);
            ws.removeEventListener('message', onMsg);
            reject(new Error(msg.payload.message || 'Host relay error'));
          }
        }
      } catch {
        // ignore
      }
    };
    ws.addEventListener('message', onMsg);
  });

  ws.send(
    JSON.stringify({
      type: 'relay',
      targetId: hostId,
      fileId,
      payload: { action: 'put_file', fileId, totalChunks },
    }),
  );

  for (let i = 0; i < totalChunks; i++) {
    const start = i * CHUNK_SIZE;
    const end = Math.min(file.size, start + CHUNK_SIZE);
    const plainBuf = await file.slice(start, end).arrayBuffer();
    const frame = await encryptChunk(key, fileId, i, plainBuf);
    ws.send(
      JSON.stringify({
        type: 'relay',
        targetId: hostId,
        fileId,
        payload: { action: 'put_chunk', data: uint8ToBase64(frame) },
      }),
    );
    onProgress(Math.round(((i + 1) / totalChunks) * 100));
  }

  ws.send(
    JSON.stringify({
      type: 'relay',
      targetId: hostId,
      fileId,
      payload: { action: 'put_done', fileId },
    }),
  );

  timer = setTimeout(() => {
    rejectAck?.(new Error('Host relay ack timed out'));
  }, 60000);

  return ackPromise;
}

export async function retrieveEncryptedFile(params: {
  ws: WebSocket;
  hostId: string;
  fileId: string;
  totalChunks: number;
  key: CryptoKey;
  mimeType: string;
  onProgress: (pct: number) => void;
}): Promise<Blob> {
  const { ws, hostId, fileId, totalChunks, key, mimeType, onProgress } = params;

  let channel: { dc: RTCDataChannel; cleanup: () => void } | null = null;
  try {
    channel = await negotiateAndOpenChannel(ws, hostId, fileId);
  } catch {
    return retrieveEncryptedFileViaRelay({
      ws,
      hostId,
      fileId,
      totalChunks,
      key,
      mimeType,
      onProgress,
    });
  }

  const { dc, cleanup } = channel;

  try {
    const decryptedChunks: Uint8Array<ArrayBuffer>[] = new Array(totalChunks);
    let receivedCount = 0;

    const donePromise = new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Retrieval timed out')), 60000);
      let queue = Promise.resolve();

      dc.onmessage = (ev) => {
        if (typeof ev.data === 'string') {
          const msg = JSON.parse(ev.data);
          if (msg.action === 'get_done' && msg.fileId === fileId) {
            queue.then(() => {
              clearTimeout(timer);
              resolve();
            });
          } else if (msg.action === 'error') {
            clearTimeout(timer);
            reject(new Error(msg.message || 'Host retrieval error'));
          }
          return;
        }

        if (ev.data instanceof ArrayBuffer) {
          const buf = ev.data;
          queue = queue
            .then(async () => {
              const { chunkIndex, data } = await decryptChunk(key, fileId, buf);
              decryptedChunks[chunkIndex] = new Uint8Array(data);
              receivedCount++;
              onProgress(Math.round((receivedCount / totalChunks) * 100));
            })
            .catch((err) => {
              clearTimeout(timer);
              reject(err);
            });
        }
      };
    });

    dc.send(JSON.stringify({ action: 'get_file', fileId }));
    await donePromise;

    for (let i = 0; i < totalChunks; i++) {
      if (!decryptedChunks[i]) {
        throw new Error(`Missing chunk ${i} during retrieval`);
      }
    }

    return new Blob(decryptedChunks, { type: mimeType || 'application/octet-stream' });
  } finally {
    cleanup();
  }
}

async function retrieveEncryptedFileViaRelay(params: {
  ws: WebSocket;
  hostId: string;
  fileId: string;
  totalChunks: number;
  key: CryptoKey;
  mimeType: string;
  onProgress: (pct: number) => void;
}): Promise<Blob> {
  const { ws, hostId, fileId, totalChunks, key, mimeType, onProgress } = params;
  const decryptedChunks: Uint8Array<ArrayBuffer>[] = new Array(totalChunks);
  let receivedCount = 0;

  const donePromise = new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      ws.removeEventListener('message', onMsg);
      reject(new Error('Relay retrieval timed out'));
    }, 60000);
    let queue = Promise.resolve();

    const onMsg = (ev: MessageEvent) => {
      let msg: { type?: string; fileId?: string; payload?: { action?: string; data?: string; message?: string } };
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      if (msg.type !== 'relay' || msg.fileId !== fileId || !msg.payload) return;

      if (msg.payload.action === 'chunk' && msg.payload.data) {
        const buf = base64ToArrayBuffer(msg.payload.data);
        queue = queue
          .then(async () => {
            const { chunkIndex, data } = await decryptChunk(key, fileId, buf);
            decryptedChunks[chunkIndex] = new Uint8Array(data);
            receivedCount++;
            onProgress(Math.round((receivedCount / totalChunks) * 100));
          })
          .catch((err) => {
            clearTimeout(timer);
            ws.removeEventListener('message', onMsg);
            reject(err);
          });
      } else if (msg.payload.action === 'get_done') {
        queue.then(() => {
          clearTimeout(timer);
          ws.removeEventListener('message', onMsg);
          resolve();
        });
      } else if (msg.payload.action === 'error') {
        clearTimeout(timer);
        ws.removeEventListener('message', onMsg);
        reject(new Error(msg.payload.message || 'Host relay retrieval error'));
      }
    };

    ws.addEventListener('message', onMsg);
  });

  ws.send(
    JSON.stringify({
      type: 'relay',
      targetId: hostId,
      fileId,
      payload: { action: 'get_file', fileId },
    }),
  );

  await donePromise;
  for (let i = 0; i < totalChunks; i++) {
    if (!decryptedChunks[i]) throw new Error(`Missing chunk ${i} during relay retrieval`);
  }
  return new Blob(decryptedChunks, { type: mimeType || 'application/octet-stream' });
}
