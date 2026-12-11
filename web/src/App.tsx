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

interface AuthSession {
  token: string;
  user: { userId: string; username: string };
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
const THEME_KEY = 'octovault_theme_v1';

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
  const [dragOver, setDragOver] = useState(false);
  const [status, setStatus] = useState<string>('Ready for encrypted transfer');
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

  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === 'light' || saved === 'dark') return saved;
    return window.matchMedia?.('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  });

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem(THEME_KEY, theme);
  }, [theme]);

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
              `Proof-of-Storage verified on ${msg.hostId} in ${msg.latencyMs}ms (${String(
                msg.proofHash,
              ).slice(0, 14)}…)`,
            );
          } else {
            setStatus(`Proof-of-Storage failed: ${msg.error || 'unknown error'}`);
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
    setStatus('Generating AES-256-GCM key locally…');

    try {
      const key = await generateFileKey();
      const keyBase64 = await exportKeyBase64(key);
      const fileId = `file_${crypto.randomUUID().slice(0, 10)}`;
      const totalChunks = Math.max(1, Math.ceil(selectedFile.size / CHUNK_SIZE));

      setStatus('Requesting storage slot from mesh…');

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

      setStatus(`Matched with ${matched.hostName}. Encrypting & streaming…`);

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

      setStatus(`Encrypted & stored "${selectedFile.name}" on ${matched.hostName}`);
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
    setStatus(`Connecting to ${item.hostName}…`);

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

      setStatus(`Streaming encrypted chunks from ${ready.hostName}…`);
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
      setStatus(`Decrypted "${item.fileName}" and removed from host`);
    } catch (err) {
      setStatus(`Error: ${(err as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  async function handleBackupVault() {
    const ws = wsRef.current;
    if (!ws || !connected || !vaultId.trim() || !vaultPassphrase) return;
    setVaultStatus('Deriving Master KEK (PBKDF2) & encrypting…');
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
      setVaultStatus(`Backed up ${storedFiles.length} file key(s) to "${vaultId.trim()}".`);
    } catch (err) {
      setVaultStatus(`Backup failed: ${(err as Error).message}`);
    }
  }

  async function handleRestoreVault() {
    const ws = wsRef.current;
    if (!ws || !connected || !vaultId.trim() || !vaultPassphrase) return;
    setVaultStatus('Fetching & decrypting vault locally…');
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
      setVaultStatus(`Restored ${restored.length} file key(s) from "${vaultId.trim()}".`);
    } catch {
      setVaultStatus('Decryption failed: wrong passphrase or corrupted vault.');
    }
  }

  function handleVerifyPos(item: StoredFileMeta) {
    const ws = wsRef.current;
    if (!ws || !connected) return;
    setStatus(`Challenging ${item.hostName} for Proof-of-Storage…`);
    ws.send(JSON.stringify({ type: 'verify_storage', fileId: item.fileId, hostId: item.hostId }));
  }

  function copyShareLink(item: StoredFileMeta) {
    const url = `${window.location.origin}/f/${encodeURIComponent(item.fileId)}#${toBase64Url(
      item.keyBase64,
    )}`;
    navigator.clipboard.writeText(url);
    setStatus(`Copied zero-knowledge share link for "${item.fileName}"`);
  }

  async function handleStartHost() {
    if (hostRunning) return;
    const cleanName = hostName.trim() || 'Browser Host';
    const slug = cleanName.toLowerCase().replace(/[^a-z0-9]+/g, '-');
    const hostId = session ? `host_${session.user.username.toLowerCase()}_${slug}` : `host_${slug}`;
    const totalBytes = Math.max(1, hostQuotaGb) * 1024 * 1024 * 1024;
    setHostLogs((prev) => [`Starting "${cleanName}" (${hostQuotaGb} GB quota)…`, ...prev]);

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
      setAuthMsg('Enter a username first.');
      return;
    }
    setAuthBusy(true);
    setAuthMsg('Waiting for device passkey…');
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
      setAuthMsg('');
    } catch (err) {
      setAuthMsg((err as Error).message);
    } finally {
      setAuthBusy(false);
    }
  }

  async function handlePasskeyLogin() {
    setAuthBusy(true);
    setAuthMsg('Waiting for device passkey…');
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
      setAuthMsg('');
    } catch (err) {
      setAuthMsg((err as Error).message);
    } finally {
      setAuthBusy(false);
    }
  }

  const onlineHosts = hosts.filter((h) => h.online);
  const hostQuotaBytes = Math.max(1, hostQuotaGb) * 1024 * 1024 * 1024;
  const hostUsagePct = Math.min(100, Math.round((hostStats.usedBytes / hostQuotaBytes) * 100));

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-inner">
          <a className="brand" href="/">
            <span className="brand-mark" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
                <rect x="3" y="11" width="18" height="10" rx="2" />
                <path d="M7 11V7a5 5 0 0 1 10 0v4" />
              </svg>
            </span>
            <span className="brand-name">OctoVault</span>
          </a>

          <div className="segmented" role="tablist">
            <button
              className={`segmented-btn ${mode === 'client' ? 'active' : ''}`}
              onClick={() => setMode('client')}
            >
              Client
            </button>
            <button
              className={`segmented-btn ${mode === 'host' ? 'active' : ''}`}
              onClick={() => setMode('host')}
            >
              Host Node
            </button>
          </div>

          <div className="status-pills">
            <span className="pill">
              <span className={`dot ${connected ? 'dot-live' : 'dot-err'}`} />
              {connected ? (clientId ? clientId : 'Connected') : 'Offline'}
            </span>
            {hostRunning && (
              <span className="pill">
                <span className="dot dot-live" />
                Host Active
              </span>
            )}
            <button
              className="icon-btn"
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
              onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
            >
              {theme === 'dark' ? (
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <circle cx="12" cy="12" r="4" />
                  <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" />
                </svg>
              ) : (
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
                </svg>
              )}
            </button>
          </div>
        </div>
      </header>

      <main className="main">
        {/* Device Passkey Account Bar */}
        <section className="auth-bar">
          {session ? (
            <>
              <div className="auth-bar-left">
                <span className="dot dot-live" />
                <span>
                  Device Passkey: <strong>@{session.user.username}</strong>
                </span>
                <span className="mono">{session.user.userId}</span>
              </div>
              <button
                className="btn-ghost"
                onClick={() => {
                  setSession(null);
                  setAuthMsg('');
                }}
              >
                Sign out
              </button>
            </>
          ) : (
            <>
              <div className="auth-bar-left">
                <span className="label" style={{ color: 'var(--text)' }}>
                  Device Passkey
                </span>
                <span className="row-sub" style={{ margin: 0 }}>
                  Bind your host & vault to this device (Touch ID / Face ID / PIN)
                </span>
              </div>
              <div className="auth-bar-right">
                <input
                  className="input"
                  style={{ width: 170 }}
                  placeholder="Username"
                  value={authUsername}
                  disabled={authBusy}
                  onChange={(e) => setAuthUsername(e.target.value)}
                />
                <button className="btn-primary" disabled={authBusy} onClick={handlePasskeyRegister}>
                  Register Device
                </button>
                <button className="btn-ghost" disabled={authBusy} onClick={handlePasskeyLogin}>
                  Sign In
                </button>
                {authMsg && <span className="row-sub">{authMsg}</span>}
              </div>
            </>
          )}
        </section>

        {/* Shared Link Card */}
        {sharedLink && (
          <section className="card" style={{ marginBottom: 20 }}>
            <div className="card-header">
              <h2 className="card-title">Shared Encrypted File</h2>
              <a className="btn-ghost" href="/">
                Close
              </a>
            </div>
            {sharedLink.error ? (
              <p className="warn-text">{sharedLink.error}</p>
            ) : !sharedLink.meta ? (
              <p className="card-desc">Resolving file metadata…</p>
            ) : (
              <div className="row-item">
                <div className="row-meta">
                  <div className="row-title">{sharedLink.meta.fileName}</div>
                  <div className="row-sub">
                    {formatBytes(sharedLink.meta.totalBytes)} · Host: {sharedLink.meta.hostName}
                  </div>
                </div>
                <button
                  className="btn-primary"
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
                  {busy ? 'Decrypting…' : 'Decrypt & Download'}
                </button>
              </div>
            )}
          </section>
        )}

        {mode === 'host' ? (
          <div className="workspace">
            <div className="stack">
              <section className="card">
                <div className="card-header">
                  <h2 className="card-title">Browser Storage Node</h2>
                  <span className="pill">
                    <span className={`dot ${hostRunning ? 'dot-live' : ''}`} />
                    {hostRunning ? 'Online' : 'Stopped'}
                  </span>
                </div>
                <p className="card-desc">
                  Lend spare disk space directly from this browser via IndexedDB. Stored chunks are
                  AES-256-GCM encrypted and unreadable by this device.
                </p>
                <div className="field">
                  <label className="label">Node Name</label>
                  <input
                    className="input"
                    disabled={hostRunning}
                    value={hostName}
                    onChange={(e) => setHostName(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label className="label">Storage Quota (GB)</label>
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
                  <label className="label">Optional Host Secret Token</label>
                  <input
                    className="input"
                    type="password"
                    placeholder="Prevents hostId spoofing"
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
                  Auto-accept incoming storage requests
                </label>

                <div className="actions">
                  {hostRunning ? (
                    <button className="btn-ghost" onClick={handleStopHost}>
                      Stop Node
                    </button>
                  ) : (
                    <button className="btn-primary" onClick={handleStartHost}>
                      Start Lending Storage
                    </button>
                  )}
                </div>

                <div className="status-banner">
                  <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                    <span>Allocated Usage</span>
                    <span className="mono">
                      {formatBytes(hostStats.usedBytes)} / {formatBytes(hostQuotaBytes)}
                    </span>
                  </div>
                  <div className="progress-track">
                    <div className="progress-fill" style={{ width: `${hostUsagePct}%` }} />
                  </div>
                </div>
              </section>

              <section className="card">
                <div className="card-header">
                  <h2 className="card-title">Encrypted Blobs on This Device</h2>
                  <span className="mono">{hostStats.files.length} files</span>
                </div>
                {hostStats.files.length === 0 ? (
                  <div className="empty-state">No encrypted blobs stored on this device.</div>
                ) : (
                  <ul className="list">
                    {hostStats.files.map((f) => (
                      <li key={f.fileId} className="row-item">
                        <div className="row-meta">
                          <div className="mono">{f.fileId}</div>
                          <div className="row-sub">
                            {f.chunks} chunks · {formatBytes(f.bytes)}
                          </div>
                        </div>
                        <span className="pill">Encrypted</span>
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            </div>

            <div className="stack">
              <section className="card">
                <div className="card-header">
                  <h2 className="card-title">Open Requests</h2>
                  <span className="mono">{hostOpenReqs.length}</span>
                </div>
                {hostOpenReqs.length === 0 ? (
                  <div className="empty-state">No pending storage requests.</div>
                ) : (
                  <ul className="list">
                    {hostOpenReqs.map((r) => (
                      <li key={r.requestId} className="row-item">
                        <div className="row-meta">
                          <div className="row-title">{r.fileName}</div>
                          <div className="row-sub">{formatBytes(r.totalBytes)}</div>
                        </div>
                        <button
                          className="btn-primary"
                          disabled={!hostRunning}
                          onClick={() => hostCtrlRef.current?.acceptRequest(r.requestId)}
                        >
                          Accept
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </section>

              <section className="card">
                <div className="card-header">
                  <h2 className="card-title">Node Activity</h2>
                </div>
                <div className="log-box">
                  {hostLogs.length === 0 ? (
                    <span className="row-sub">Waiting to start…</span>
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
          </div>
        ) : (
          <div className="workspace">
            <div className="stack">
              <section className="card">
                <div className="card-header">
                  <h2 className="card-title">Encrypt & Transfer</h2>
                  <span className="mono">AES-256-GCM · 32 KB chunks</span>
                </div>

                <div
                  className={`dropzone ${dragOver ? 'drag-over' : ''}`}
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDragOver(true);
                  }}
                  onDragLeave={() => setDragOver(false)}
                  onDrop={(e) => {
                    e.preventDefault();
                    setDragOver(false);
                    const file = e.dataTransfer.files?.[0];
                    if (file && !busy) setSelectedFile(file);
                  }}
                >
                  <input
                    type="file"
                    disabled={busy}
                    onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
                  />
                  <div className="dropzone-icon" aria-hidden="true">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                      <polyline points="17 8 12 3 7 8" />
                      <line x1="12" y1="3" x2="12" y2="15" />
                    </svg>
                  </div>
                  <div className="dropzone-title">Drop a file here, or click to browse</div>
                  <div className="dropzone-sub">
                    Encrypted in your browser before leaving your device
                  </div>
                </div>

                {selectedFile && (
                  <div className="selected-file-bar">
                    <div className="row-meta">
                      <div className="row-title">{selectedFile.name}</div>
                      <div className="row-sub">{formatBytes(selectedFile.size)}</div>
                    </div>
                    <button className="btn-ghost" disabled={busy} onClick={() => setSelectedFile(null)}>
                      Clear
                    </button>
                  </div>
                )}

                <div className="field" style={{ marginTop: 14 }}>
                  <label className="label">Destination Host</label>
                  <select
                    className="select"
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

                <button
                  className="btn-primary"
                  style={{ width: '100%' }}
                  disabled={!connected || !selectedFile || busy || onlineHosts.length === 0}
                  onClick={handleUpload}
                >
                  {busy ? 'Transferring…' : 'Encrypt & Upload'}
                </button>

                {onlineHosts.length === 0 && (
                  <div className="warn-text">
                    No online hosts. Switch to Host Node or run the Rust host-agent.
                  </div>
                )}

                <div className="status-banner">
                  <div>{status}</div>
                  {progress > 0 && (
                    <div className="progress-track">
                      <div className="progress-fill" style={{ width: `${progress}%` }} />
                    </div>
                  )}
                </div>
              </section>

              <section className="card">
                <div className="card-header">
                  <h2 className="card-title">My Encrypted Files</h2>
                  <span className="mono">{storedFiles.length}</span>
                </div>
                {storedFiles.length === 0 ? (
                  <div className="empty-state">
                    No active files in this browser. Upload a file or restore your encrypted vault.
                  </div>
                ) : (
                  <ul className="list">
                    {storedFiles.map((f) => (
                      <li key={f.fileId} className="row-item">
                        <div className="row-meta">
                          <div className="row-title">{f.fileName}</div>
                          <div className="row-sub">
                            {formatBytes(f.totalBytes)} · {f.hostName} ·{' '}
                            <span className="mono">{f.fileId}</span>
                          </div>
                        </div>
                        <div className="actions">
                          <button className="btn-ghost" onClick={() => copyShareLink(f)}>
                            Share Link
                          </button>
                          <button
                            className="btn-ghost"
                            disabled={!connected}
                            onClick={() => handleVerifyPos(f)}
                          >
                            Verify PoS
                          </button>
                          <button
                            className="btn-primary"
                            disabled={busy || !connected}
                            onClick={() => handleRetrieve(f)}
                          >
                            Retrieve
                          </button>
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </section>

              {previewUrl && (
                <section className="card">
                  <div className="card-header">
                    <h2 className="card-title">{previewName}</h2>
                    <a className="btn-primary" href={previewUrl} download={previewName}>
                      Download
                    </a>
                  </div>
                  {previewMime.startsWith('video/') ? (
                    <video src={previewUrl} controls className="preview-media" />
                  ) : previewMime.startsWith('image/') ? (
                    <img src={previewUrl} alt={previewName} className="preview-media" />
                  ) : (
                    <p className="card-desc">File decrypted and ready to download.</p>
                  )}
                </section>
              )}
            </div>

            <div className="stack">
              <section className="card">
                <div className="card-header">
                  <h2 className="card-title">Mesh Nodes</h2>
                  <span className="mono">{onlineHosts.length} online</span>
                </div>
                {hosts.length === 0 ? (
                  <div className="empty-state">No storage hosts registered yet.</div>
                ) : (
                  <ul className="list">
                    {hosts.map((h) => {
                      const pct = h.totalBytes
                        ? Math.min(100, Math.round((h.usedBytes / h.totalBytes) * 100))
                        : 0;
                      return (
                        <li key={h.hostId} className="row-item" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                            <div className="row-meta">
                              <div className="row-title">{h.name}</div>
                              <div className="mono">{h.hostId}</div>
                            </div>
                            <span className="pill">
                              <span className={`dot ${h.online ? 'dot-live' : ''}`} />
                              {h.online ? 'Online' : 'Offline'}
                            </span>
                          </div>
                          <div className="row-sub" style={{ display: 'flex', justifyContent: 'space-between' }}>
                            <span>Free: {formatBytes(Math.max(0, h.totalBytes - h.usedBytes))}</span>
                            <span>{formatBytes(h.totalBytes)} total</span>
                          </div>
                          <div className="progress-track" style={{ marginTop: 4 }}>
                            <div className="progress-fill" style={{ width: `${pct}%` }} />
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </section>

              <section className="card">
                <div className="card-header">
                  <h2 className="card-title">Encrypted Key Vault</h2>
                </div>
                <p className="card-desc">
                  Wrap your file keys locally with PBKDF2 + AES-256-GCM to sync across devices.
                </p>
                <div className="field">
                  <label className="label">Vault ID</label>
                  <input
                    className="input"
                    placeholder="e.g. my-vault"
                    value={vaultId}
                    onChange={(e) => setVaultId(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label className="label">Master Passphrase</label>
                  <input
                    className="input"
                    type="password"
                    placeholder="Never leaves your browser"
                    value={vaultPassphrase}
                    onChange={(e) => setVaultPassphrase(e.target.value)}
                  />
                </div>
                <div className="actions">
                  <button
                    className="btn-ghost"
                    style={{ flex: 1 }}
                    disabled={!connected || !vaultId.trim() || !vaultPassphrase}
                    onClick={handleBackupVault}
                  >
                    Backup Vault
                  </button>
                  <button
                    className="btn-ghost"
                    style={{ flex: 1 }}
                    disabled={!connected || !vaultId.trim() || !vaultPassphrase}
                    onClick={handleRestoreVault}
                  >
                    Restore Vault
                  </button>
                </div>
                {vaultStatus && <div className="status-banner">{vaultStatus}</div>}
              </section>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
