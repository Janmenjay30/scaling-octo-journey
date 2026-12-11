use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use bytes::Bytes;
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::fs;
use tokio::sync::{mpsc, Mutex};
use tokio_tungstenite::{connect_async, tungstenite::Message};
use webrtc::api::interceptor_registry::register_default_interceptors;
use webrtc::api::media_engine::MediaEngine;
use webrtc::api::APIBuilder;
use webrtc::data_channel::data_channel_message::DataChannelMessage;
use webrtc::data_channel::RTCDataChannel;
use webrtc::ice_transport::ice_candidate::RTCIceCandidateInit;
use webrtc::ice_transport::ice_server::RTCIceServer;
use webrtc::interceptor::registry::Registry;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::peer_connection::RTCPeerConnection;

#[derive(Parser, Debug)]
#[command(name = "host-agent", about = "OctoVault Rust P2P Storage Host Agent")]
struct Args {
    /// Display name for this host node
    #[arg(long, default_value = "rust-host")]
    name: String,

    /// Maximum storage to lend (in GB)
    #[arg(long, default_value_t = 10)]
    storage_gb: u64,

    /// Directory to store encrypted chunks
    #[arg(long, default_value = "./host-data")]
    data_dir: PathBuf,

    /// Coordinator WebSocket URL
    #[arg(long, default_value = "ws://localhost:8080")]
    coordinator: String,

    /// Automatically accept open storage requests that fit in available quota
    #[arg(long, default_value_t = true)]
    auto_accept: bool,

    /// Optional secret token to authenticate and lock this hostId on the coordinator
    #[arg(long)]
    token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StorageRequest {
    request_id: String,
    file_name: String,
    total_bytes: u64,
    status: String,
    target_host_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SignalPayload {
    kind: String,
    sdp: Option<String>,
    candidate: Option<RTCIceCandidateInit>,
}

async fn dir_size_bytes(dir: &Path) -> Result<u64> {
    if !dir.exists() {
        return Ok(0);
    }
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(path) = stack.pop() {
        let mut entries = fs::read_dir(&path).await?;
        while let Some(entry) = entries.next_entry().await? {
            let meta = entry.metadata().await?;
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                total += meta.len();
            }
        }
    }
    Ok(total)
}

async fn create_peer_connection(
    ws_tx: mpsc::UnboundedSender<String>,
    remote_id: String,
    file_id: String,
    data_dir: PathBuf,
) -> Result<Arc<RTCPeerConnection>> {
    let mut m = MediaEngine::default();
    m.register_default_codecs()?;
    let mut registry = Registry::new();
    registry = register_default_interceptors(registry, &mut m)?;

    let api = APIBuilder::new()
        .with_media_engine(m)
        .with_interceptor_registry(registry)
        .build();

    let config = RTCConfiguration {
        ice_servers: vec![RTCIceServer {
            urls: vec!["stun:stun.l.google.com:19302".to_string()],
            ..Default::default()
        }],
        ..Default::default()
    };

    let pc = Arc::new(api.new_peer_connection(config).await?);

    let ws_tx_ice = ws_tx.clone();
    let remote_id_ice = remote_id.clone();
    let file_id_ice = file_id.clone();
    pc.on_ice_candidate(Box::new(move |candidate| {
        let ws_tx = ws_tx_ice.clone();
        let remote_id = remote_id_ice.clone();
        let file_id = file_id_ice.clone();
        Box::pin(async move {
            if let Some(c) = candidate {
                if let Ok(init) = c.to_json() {
                    let msg = json!({
                        "type": "signal",
                        "targetId": remote_id,
                        "fileId": file_id,
                        "payload": {
                            "kind": "ice",
                            "candidate": init
                        }
                    });
                    let _ = ws_tx.send(msg.to_string());
                }
            }
        })
    }));

    pc.on_data_channel(Box::new(move |dc: Arc<RTCDataChannel>| {
        let data_dir = data_dir.clone();
        Box::pin(async move {
            let active_file_id: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
            let stored_bytes: Arc<Mutex<u64>> = Arc::new(Mutex::new(0));

            let dc_msg = dc.clone();
            dc.on_message(Box::new(move |msg: DataChannelMessage| {
                let dc = dc_msg.clone();
                let data_dir = data_dir.clone();
                let active_file_id = active_file_id.clone();
                let stored_bytes = stored_bytes.clone();

                Box::pin(async move {
                    if msg.is_string {
                        let text = String::from_utf8_lossy(&msg.data);
                        let Ok(cmd) = serde_json::from_str::<Value>(&text) else {
                            return;
                        };
                        let action = cmd["action"].as_str().unwrap_or("");
                        let fid = cmd["fileId"].as_str().unwrap_or("").to_string();

                        match action {
                            "put_file" => {
                                let file_dir = data_dir.join(&fid);
                                if let Err(e) = fs::create_dir_all(&file_dir).await {
                                    let _ = dc
                                        .send_text(
                                            json!({ "action": "error", "message": e.to_string() })
                                                .to_string(),
                                        )
                                        .await;
                                    return;
                                }
                                *active_file_id.lock().await = Some(fid.clone());
                                *stored_bytes.lock().await = 0;
                                println!("[recv] Starting encrypted upload for {fid}");
                            }
                            "put_done" => {
                                let bytes = *stored_bytes.lock().await;
                                println!("[recv] Finished {fid} ({bytes} encrypted bytes)");
                                let _ = dc
                                    .send_text(
                                        json!({
                                            "action": "ack",
                                            "fileId": fid,
                                            "storedBytes": bytes
                                        })
                                        .to_string(),
                                    )
                                    .await;
                            }
                            "get_file" => {
                                println!("[send] Serving encrypted chunks for {fid}");
                                let file_dir = data_dir.join(&fid);
                                if let Err(e) = stream_chunks_back(&dc, &file_dir, &fid).await {
                                    let _ = dc
                                        .send_text(
                                            json!({ "action": "error", "message": e.to_string() })
                                                .to_string(),
                                        )
                                        .await;
                                }
                            }
                            _ => {}
                        }
                    } else if let Some(fid) = active_file_id.lock().await.clone() {
                        if msg.data.len() < 4 {
                            return;
                        }
                        let chunk_idx = u32::from_be_bytes([
                            msg.data[0],
                            msg.data[1],
                            msg.data[2],
                            msg.data[3],
                        ]);
                        let chunk_path = data_dir.join(&fid).join(format!("{chunk_idx:08}.enc"));
                        if let Err(e) = fs::write(&chunk_path, &msg.data).await {
                            eprintln!("Failed writing chunk {chunk_idx}: {e}");
                            return;
                        }
                        *stored_bytes.lock().await += msg.data.len() as u64;
                    }
                })
            }));
        })
    }));

    Ok(pc)
}

async fn stream_chunks_back(
    dc: &Arc<RTCDataChannel>,
    file_dir: &Path,
    file_id: &str,
) -> Result<()> {
    let mut entries = fs::read_dir(file_dir)
        .await
        .with_context(|| format!("File {file_id} not found on host"))?;
    let mut paths = Vec::new();
    while let Some(entry) = entries.next_entry().await? {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) == Some("enc") {
            paths.push(p);
        }
    }
    paths.sort();

    for path in paths {
        let data = fs::read(&path).await?;
        dc.send(&Bytes::from(data)).await?;
    }

    dc.send_text(json!({ "action": "get_done", "fileId": file_id }).to_string())
        .await?;
    let _ = fs::remove_dir_all(file_dir).await;
    println!("[send] Completed retrieval & deleted {file_id} from host");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    fs::create_dir_all(&args.data_dir).await?;

    let total_bytes = args.storage_gb * 1024 * 1024 * 1024;
    let used_bytes = dir_size_bytes(&args.data_dir).await?;

    println!(
        "Starting host '{}' ({} GB quota, {} bytes used) -> {}",
        args.name, args.storage_gb, used_bytes, args.coordinator
    );

    let (ws_stream, _) = connect_async(&args.coordinator)
        .await
        .context("Failed to connect to coordinator")?;
    let (mut ws_sink, mut ws_read) = ws_stream.split();

    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if ws_sink.send(Message::Text(msg)).await.is_err() {
                break;
            }
        }
    });

    let host_id = format!("host_{}", args.name.to_lowercase().replace(' ', "-"));
    tx.send(
        json!({
            "type": "register_host",
            "hostId": host_id,
            "name": args.name,
            "totalBytes": total_bytes,
            "usedBytes": used_bytes,
            "token": args.token
        })
        .to_string(),
    )?;

    let peers: Arc<Mutex<HashMap<String, Arc<RTCPeerConnection>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut relay_bytes: HashMap<String, u64> = HashMap::new();

    while let Some(msg) = ws_read.next().await {
        let Ok(Message::Text(text)) = msg else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<Value>(&text) else {
            continue;
        };

        match val["type"].as_str().unwrap_or("") {
            "registered_host" => {
                println!("[coord] Registered as {}", val["hostId"]);
            }
            "state_update" => {
                if !args.auto_accept {
                    continue;
                }
                if let Ok(reqs) =
                    serde_json::from_value::<Vec<StorageRequest>>(val["requests"].clone())
                {
                    let current_used = dir_size_bytes(&args.data_dir).await.unwrap_or(0);
                    let free = total_bytes.saturating_sub(current_used);
                    for req in reqs {
                        let targeted_ok = req
                            .target_host_id
                            .as_deref()
                            .map(|t| t == host_id)
                            .unwrap_or(true);
                        if req.status == "open" && targeted_ok && req.total_bytes <= free {
                            println!(
                                "[match] Auto-accepting {} ({} bytes)",
                                req.file_name, req.total_bytes
                            );
                            let _ = tx.send(
                                json!({
                                    "type": "accept_request",
                                    "requestId": req.request_id
                                })
                                .to_string(),
                            );
                            break;
                        }
                    }
                }
            }
            "signal" => {
                let from_id = val["fromId"].as_str().unwrap_or("").to_string();
                let file_id = val["fileId"].as_str().unwrap_or("").to_string();
                let Ok(payload) = serde_json::from_value::<SignalPayload>(val["payload"].clone())
                else {
                    continue;
                };
                let key = format!("{from_id}:{file_id}");

                match payload.kind.as_str() {
                    "offer" => {
                        let Some(sdp) = payload.sdp else { continue };
                        println!("[rtc] Received offer for {file_id} from {from_id}");
                        let pc = create_peer_connection(
                            tx.clone(),
                            from_id.clone(),
                            file_id.clone(),
                            args.data_dir.clone(),
                        )
                        .await?;
                        pc.set_remote_description(RTCSessionDescription::offer(sdp)?)
                            .await?;
                        let answer = pc.create_answer(None).await?;
                        pc.set_local_description(answer.clone()).await?;

                        let _ = tx.send(
                            json!({
                                "type": "signal",
                                "targetId": from_id,
                                "fileId": file_id,
                                "payload": {
                                    "kind": "answer",
                                    "sdp": answer.sdp
                                }
                            })
                            .to_string(),
                        );
                        peers.lock().await.insert(key, pc);
                    }
                    "ice" => {
                        if let Some(cand) = payload.candidate {
                            if let Some(pc) = peers.lock().await.get(&key) {
                                let _ = pc.add_ice_candidate(cand).await;
                            }
                        }
                    }
                    _ => {}
                }
            }
            "relay" => {
                let from_id = val["fromId"].as_str().unwrap_or("").to_string();
                let file_id = val["fileId"].as_str().unwrap_or("").to_string();
                let payload = &val["payload"];
                match payload["action"].as_str().unwrap_or("") {
                    "put_file" => {
                        let file_dir = args.data_dir.join(&file_id);
                        if let Err(e) = fs::create_dir_all(&file_dir).await {
                            let _ = tx.send(
                                json!({
                                    "type": "relay",
                                    "targetId": from_id,
                                    "fileId": file_id,
                                    "payload": { "action": "error", "message": e.to_string() }
                                })
                                .to_string(),
                            );
                            continue;
                        }
                        relay_bytes.insert(file_id.clone(), 0);
                        println!("[relay-recv] Starting encrypted upload for {file_id}");
                    }
                    "put_chunk" => {
                        if let Some(b64) = payload["data"].as_str() {
                            if let Ok(bytes) = B64.decode(b64) {
                                let current_used = dir_size_bytes(&args.data_dir).await.unwrap_or(0);
                                if current_used + (bytes.len() as u64) > total_bytes {
                                    let _ = tx.send(
                                        json!({
                                            "type": "relay",
                                            "targetId": from_id,
                                            "fileId": file_id,
                                            "payload": { "action": "error", "message": "Host storage quota exceeded" }
                                        })
                                        .to_string(),
                                    );
                                    continue;
                                }
                                if bytes.len() >= 4 {
                                    let chunk_idx = u32::from_be_bytes([
                                        bytes[0], bytes[1], bytes[2], bytes[3],
                                    ]);
                                    let chunk_path =
                                        args.data_dir.join(&file_id).join(format!("{chunk_idx:08}.enc"));
                                    if fs::write(&chunk_path, &bytes).await.is_ok() {
                                        *relay_bytes.entry(file_id.clone()).or_insert(0) +=
                                            bytes.len() as u64;
                                    }
                                }
                            }
                        }
                    }
                    "put_done" => {
                        let bytes = relay_bytes.remove(&file_id).unwrap_or(0);
                        println!("[relay-recv] Finished {file_id} ({bytes} encrypted bytes)");
                        let _ = tx.send(
                            json!({
                                "type": "relay",
                                "targetId": from_id,
                                "fileId": file_id,
                                "payload": {
                                    "action": "ack",
                                    "fileId": file_id,
                                    "storedBytes": bytes
                                }
                            })
                            .to_string(),
                        );
                    }
                    "get_file" => {
                        println!("[relay-send] Serving encrypted chunks for {file_id}");
                        let tx_clone = tx.clone();
                        let data_dir = args.data_dir.clone();
                        let fid = file_id.clone();
                        let target = from_id.clone();
                        tokio::spawn(async move {
                            let file_dir = data_dir.join(&fid);
                            let Ok(mut entries) = fs::read_dir(&file_dir).await else {
                                let _ = tx_clone.send(
                                    json!({
                                        "type": "relay",
                                        "targetId": target,
                                        "fileId": fid,
                                        "payload": { "action": "error", "message": "File not found on host" }
                                    })
                                    .to_string(),
                                );
                                return;
                            };
                            let mut paths = Vec::new();
                            while let Ok(Some(entry)) = entries.next_entry().await {
                                let p = entry.path();
                                if p.extension().and_then(|s| s.to_str()) == Some("enc") {
                                    paths.push(p);
                                }
                            }
                            paths.sort();
                            for path in paths {
                                if let Ok(data) = fs::read(&path).await {
                                    let _ = tx_clone.send(
                                        json!({
                                            "type": "relay",
                                            "targetId": target,
                                            "fileId": fid,
                                            "payload": {
                                                "action": "chunk",
                                                "data": B64.encode(&data)
                                            }
                                        })
                                        .to_string(),
                                    );
                                }
                            }
                            let _ = tx_clone.send(
                                json!({
                                    "type": "relay",
                                    "targetId": target,
                                    "fileId": fid,
                                    "payload": { "action": "get_done", "fileId": fid }
                                })
                                .to_string(),
                            );
                            let _ = fs::remove_dir_all(&file_dir).await;
                            println!("[relay-send] Completed retrieval & deleted {fid} from host");
                        });
                    }
                    _ => {}
                }
            }
            "pos_challenge" => {
                let challenge_id = val["challengeId"].as_str().unwrap_or("").to_string();
                let file_id = val["fileId"].as_str().unwrap_or("").to_string();
                let chunk_idx = val["chunkIndex"].as_u64().unwrap_or(0);
                let nonce = val["nonce"].as_str().unwrap_or("").to_string();
                let chunk_path = args
                    .data_dir
                    .join(&file_id)
                    .join(format!("{chunk_idx:08}.enc"));

                let resp = match fs::read(&chunk_path).await {
                    Ok(bytes) => {
                        let mut hasher = Sha256::new();
                        hasher.update(&bytes);
                        hasher.update(nonce.as_bytes());
                        let proof_hash = hex::encode(hasher.finalize());
                        println!("[pos] Verified {file_id} chunk {chunk_idx} -> {proof_hash}");
                        json!({
                            "type": "pos_response",
                            "challengeId": challenge_id,
                            "ok": true,
                            "proofHash": proof_hash
                        })
                    }
                    Err(e) => {
                        eprintln!("[pos] Failed challenge for {file_id}: {e}");
                        json!({
                            "type": "pos_response",
                            "challengeId": challenge_id,
                            "ok": false,
                            "error": e.to_string()
                        })
                    }
                };
                let _ = tx.send(resp.to_string());
            }
            "error" => {
                eprintln!("[coord error] {}", val["message"]);
            }
            _ => {}
        }
    }

    Ok(())
}
