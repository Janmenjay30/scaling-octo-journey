# OctoVault (`scaling-octo-journey`) — Architecture & Implementation Guide

OctoVault is an open-source **1-to-1 zero-knowledge peer-to-peer encrypted storage MVP**. Anyone with spare disk space can run a **Rust Host Agent** to lend storage, while clients encrypt files (such as videos) directly in their browser using **AES-256-GCM** and transfer them over **WebRTC DataChannels** (with an automatic zero-knowledge WebSocket relay fallback for strict mobile/CGNAT networks).

---

## 1. System Architecture

```text
┌─────────────────────────┐    WSS (Signaling + Relay)    ┌─────────────────────────┐
│       Web Client        │◄─────────────────────────────►│       Coordinator       │
│  React + TypeScript     │                               │  Node.js + TypeScript   │
│                         │                               │  (Google Cloud Run)     │
│ • WebCrypto AES-256-GCM │                               │                         │
│ • 32 KB Chunking        │                               │ • Serves web/dist       │
│ • WebRTC DataChannel    │                               │ • Host & request state  │
│ • Relay fallback        │                               │ • SDP / ICE signaling   │
│ • Video/image preview   │                               │ • Encrypted relay       │
└────────────┬────────────┘                               └────────────┬────────────┘
             │                                                         │
             │         WebRTC DataChannel (Direct P2P)                 │ WSS
             │         (Falls back to Coordinator Relay if blocked)    │
             └───────────────────────────┬─────────────────────────────┘
                                         ▼
                           ┌───────────────────────────┐
                           │     Rust Host Agent       │
                           │  (tokio + webrtc + clap)  │
                           │                           │
                           │ • Registers disk quota    │
                           │ • Auto-accepts requests   │
                           │ • Stores <chunk>.enc      │
                           │ • Serves chunks on demand │
                           └───────────────────────────┘
```

### Trust & Zero-Knowledge Model
- **Client-side encryption only:** The `AES-256-GCM` key is generated in the browser via `crypto.subtle.generateKey` and stored only in the client's `localStorage` (with a **Copy Key** option). Neither the Coordinator nor the Host ever receives the encryption key or plaintext bytes.
- **Tamper & reorder protection:** Each 32 KB plaintext chunk is encrypted with a fresh 12-byte random IV and authenticated with Additional Authenticated Data (`AAD`) set to `${fileId}:${chunkIndex}`. Modifying, truncating, or reordering any `.enc` chunk causes `crypto.subtle.decrypt` to fail.
- **Coordinator blindness:** In both direct WebRTC mode and relay fallback mode, the Coordinator only ever sees opaque encrypted frames and metadata (`fileName`, `mimeType`, `totalBytes`, `totalChunks`).

---

## 2. Repository Structure

| Path | Purpose |
| :--- | :--- |
| [README.md](README.md) | Quick-start commands and high-level overview |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Detailed technical documentation (this file) |
| [Dockerfile](Dockerfile) | Multi-stage Node 22 container build for Cloud Run (`web` + `coordinator`) |
| [.dockerignore](.dockerignore) | Excludes `node_modules`, `dist`, `target`, `host-data`, and `.git` |
| [coordinator/src/index.ts](coordinator/src/index.ts) | HTTP static server + WebSocket signaling, matchmaking, and relay |
| [web/src/App.tsx](web/src/App.tsx) | React UI for uploading, host monitoring, file list, and media playback |
| [web/src/crypto.ts](web/src/crypto.ts) | Browser `WebCrypto` AES-256-GCM key management and chunk framing |
| [web/src/webrtc.ts](web/src/webrtc.ts) | WebRTC `RTCDataChannel` transfer + 8s timeout relay fallback |
| [host-agent/src/main.rs](host-agent/src/main.rs) | Rust CLI daemon for lending local disk storage over WebRTC & WSS |
| [host-agent/Cargo.toml](host-agent/Cargo.toml) | Rust dependencies (`webrtc`, `tokio`, `tokio-tungstenite` with `rustls`, `clap`) |

---

## 3. Component Deep Dive

### A. Encryption & Chunk Frame Format (`web/src/crypto.ts`)
Files are sliced into `CHUNK_SIZE = 32 * 1024` (32 KB) plaintext chunks so that:
1. Large videos don't exhaust browser memory during a single `WebCrypto` call.
2. Each encrypted frame (~32.03 KB) fits comfortably inside a single WebRTC `RTCDataChannel` SCTP message and WebSocket relay frame.

Each encrypted chunk has the following binary layout:

```text
┌──────────────────────┬────────────────────┬────────────────────────────────────┐
│  chunkIndex (4 B)    │     IV (12 B)      │   AES-256-GCM Ciphertext + Tag     │
│  Big-Endian u32      │  crypto.getRandom  │   (plaintext.length + 16 B tag)    │
└──────────────────────┴────────────────────┴────────────────────────────────────┘
```
- **AAD:** UTF-8 bytes of `"${fileId}:${chunkIndex}"`.
- **Key storage:** Exported as raw 256-bit Base64 and persisted in `localStorage` under `octovault_files_v1`.

### B. Coordinator Server (`coordinator/src/index.ts`)
- **HTTP Server:**
  - `GET /health` returns `{ ok: true, onlineHosts, connectedClients }`.
  - Serves the built Vite frontend from `STATIC_DIR` (`/app/web/dist` in Docker) with SPA fallback to `index.html`.
- **WebSocket Server (`maxPayload: 1 MB`):**
  - `register_host` / `register_client`: Tracks online hosts (`hostId`, `name`, `totalBytes`, `usedBytes`, `online`) and clients.
  - `create_request`: Client posts `{ fileId, fileName, mimeType, totalBytes, totalChunks }`.
  - `accept_request`: Host claims an `open` request if `totalBytes - usedBytes >= req.totalBytes`, emitting `request_matched` to the client.
  - `mark_stored`: Marks the request `stored` and updates the host's `usedBytes`.
  - `request_retrieval`: Verifies the assigned host is `online` and replies with `retrieval_ready`.
  - `signal`: Relays WebRTC SDP `offer`, `answer`, and `ice` candidates between client and host.
  - `relay`: Relays encrypted chunk payloads when direct WebRTC P2P is blocked by NAT.
  - Broadcasts `state_update` whenever hosts connect/disconnect or requests change state.

### C. Web Client (`web/src/App.tsx`, `web/src/webrtc.ts`)
- **Auto-detected Coordinator URL:** Connects to `ws://localhost:8080` during Vite dev (`port === '5173'`) or `wss://<current-host>` in production.
- **Upload Flow (`sendEncryptedFile`):**
  1. Generates an `AES-256-GCM` key and `fileId` locally.
  2. Sends `create_request` and waits for `request_matched`.
  3. Attempts a direct WebRTC connection (`stun:stun.l.google.com:19302`) with an **8-second timeout**.
  4. If `RTCDataChannel` opens, streams binary encrypted frames (`put_file` → binary chunks → `put_done` → waits for `ack`).
  5. If WebRTC times out (e.g., symmetric NAT / mobile CGNAT), automatically falls back to `sendEncryptedFileViaRelay` (`put_file` → Base64 `put_chunk` → `put_done` → `ack`).
  6. Sends `mark_stored` and saves the file manifest + Base64 key to `localStorage`.
- **Retrieval & Playback Flow (`retrieveEncryptedFile`):**
  1. Sends `request_retrieval` to confirm the host is online.
  2. Requests `get_file` over WebRTC (or `retrieveEncryptedFileViaRelay` on timeout).
  3. Decrypts and verifies every chunk via `decryptChunk`, assembles a `Blob` with the original `mimeType`, and renders an inline `<video controls>` player, `<img>` preview, or download link.

### D. Rust Host Agent (`host-agent/src/main.rs`)
- **CLI Flags (`clap`):**
  - `--name` (default: `rust-host`): Display name and `host_<name>` ID.
  - `--storage-gb` (default: `10`): Maximum disk quota to lend.
  - `--data-dir` (default: `./host-data`): Local directory where `<fileId>/<chunkIndex:08>.enc` files are stored.
  - `--coordinator` (default: `ws://localhost:8080`): Coordinator `ws://` or `wss://` URL (uses `tokio-tungstenite` with `rustls-tls-webpki-roots`).
  - `--auto-accept` (default: `true`): Automatically accepts open requests that fit within remaining quota.
- **Dual Transport Handling:**
  - Handles incoming WebRTC `offer` + `ice` signals via `webrtc` crate (`RTCPeerConnection` + `on_data_channel`) and writes/reads `.enc` chunk files.
  - Handles `relay` messages (`put_file`, `put_chunk`, `put_done`, `get_file`) identically for NAT-restricted clients.

---

## 4. Google Cloud Deployment

Deployed as a single containerized service on **Google Cloud Run**:
- **Service:** `octovault` (`us-central1`, project `project-370dbfa3-3534-423f-bdb`)
- **Live URL:** `https://octovault-1034814084188.us-central1.run.app`
- **Cloud Run Settings:**
  - `--min-instances 1 --max-instances 1`: Keeps in-memory host/request state consistent across WebSocket connections.
  - `--timeout 3600`: Allows long-lived WebSocket connections (up to 1 hour).
  - `--allow-unauthenticated`: Publicly accessible for clients and remote host agents.

### Running Locally or Connecting a Host
- **Connect Rust Host Agent to Cloud Run:**
  ```bash
  cd host-agent
  cargo run -- --name my-laptop --storage-gb 10 --coordinator wss://octovault-1034814084188.us-central1.run.app
  ```
- **Local Development:**
  ```bash
  # Terminal 1: Coordinator
  cd coordinator && npm run dev

  # Terminal 2: Web Client
  cd web && npm run dev

  # Terminal 3: Rust Host Agent
  cd host-agent && cargo run -- --name local-host --storage-gb 10
  ```

---

## 5. Planned Next Steps (Beyond 1-to-1 MVP)
1. **Multi-host Chunking & Redundancy:** Split files across multiple hosts using 3x replication or Reed-Solomon erasure coding so a single host going offline doesn't block retrieval.
2. **Proof of Storage:** Periodic cryptographic challenge-response checks from the Coordinator to verify hosts still retain `.enc` chunks.
3. **Persistent Coordinator State:** Move host/request/manifest metadata from in-memory `Map`s to Firestore or Postgres/Redis so the Coordinator can scale horizontally.
4. **Authentication & Cross-Device Key Recovery:** User accounts + passphrase-derived keys (Argon2/PBKDF2) so clients can retrieve files from a different device without manually copying Base64 keys.
