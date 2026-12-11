# scaling-octo-journey

Open-source peer-to-peer encrypted storage marketplace MVP.

Anyone with spare disk space can run the **Rust Host Agent** to lend storage, and clients can encrypt files (e.g. videos) in the browser using **AES-256-GCM** and stream them directly to a host over **WebRTC DataChannels**—without the host or coordinator ever seeing the plaintext or encryption keys.

## Architecture (1-to-1 MVP)

```
┌──────────────────┐         WebSocket (Signaling)         ┌──────────────────┐
│   Web Client     │◄───────────────────────────────────────►│   Coordinator    │
│  (React + Vite)  │                                         │  (Node.js + TS)  │
│                  │                                         │                  │
│ • WebCrypto      │                                         │ • Host registry  │
│   AES-256-GCM    │         WebRTC DataChannel (P2P)        │ • Storage offers │
│ • Chunking       │◄═══════════════════════════════════════►│ • SDP/ICE relay  │
│ • Video playback │      Encrypted Chunks (Zero-Knowledge)  │ • Zero file data │
└──────────────────┘                                         └────────▲─────────┘
                                                                      │
                                                           WebSocket  │
                                                          (Signaling) │
                                                                      │
                                                             ┌────────▼─────────┐
                                                             │  Rust Host Agent │
                                                             │   (CLI Daemon)   │
                                                             │                  │
                                                             │ • Disk quota mgmt│
                                                             │ • Encrypted blobs│
                                                             │ • WebRTC peer    │
                                                             └──────────────────┘
```

## Quick Start

### 1. Coordinator (`coordinator/`)
```bash
cd coordinator
npm install
npm run dev
```
Runs on `http://localhost:8080` (HTTP + WebSocket).

### 2. Web Client (`web/`)
```bash
cd web
npm install
npm run dev
```
Runs on `http://localhost:5173`.

### 3. Rust Host Agent (`host-agent/`)
Requires Rust (`rustup` / `cargo`).
```bash
cd host-agent
cargo run -- --name my-laptop --storage-gb 10 --data-dir ./host-data --coordinator ws://localhost:8080
```
