#![forbid(unsafe_code)]

use super::MAX_RAFT_FRAME_BYTES;
use edl_raft::{NodeId, RaftNode, RaftRpc};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const RAFT_HMAC_TAG_LEN: usize = 32;

fn compute_frame_mac(key: &[u8], payload: &[u8]) -> Result<[u8; RAFT_HMAC_TAG_LEN], std::io::Error> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    mac.update(payload);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; RAFT_HMAC_TAG_LEN];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub(super) async fn write_raft_frame_async(
    stream: &mut tokio::net::TcpStream,
    payload: &[u8],
    mesh_key: Option<&[u8]>,
) -> Result<(), std::io::Error> {
    let len_bytes = (payload.len() as u32).to_be_bytes();
    stream.write_all(&len_bytes).await?;
    if let Some(key) = mesh_key {
        let tag = compute_frame_mac(key, payload)?;
        stream.write_all(&tag).await?;
    }
    stream.write_all(payload).await?;
    stream.flush().await
}

pub(super) async fn read_raft_frame_async(
    stream: &mut tokio::net::TcpStream,
    mesh_key: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, std::io::Error> {
    use subtle::ConstantTimeEq;
    let mut len_bytes = [0u8; 4];
    if stream.read_exact(&mut len_bytes).await.is_err() {
        return Ok(None);
    }
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len > MAX_RAFT_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Raft frame exceeds size cap",
        ));
    }
    let mut tag = [0u8; RAFT_HMAC_TAG_LEN];
    if mesh_key.is_some() {
        stream.read_exact(&mut tag).await?;
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    if let Some(key) = mesh_key {
        let expected = compute_frame_mac(key, &buf)?;
        if tag.ct_eq(&expected).unwrap_u8() != 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "RAFT_FRAME_HMAC_INVALID: rejected unauthenticated or tampered Raft frame",
            ));
        }
    }
    Ok(Some(buf))
}

/// Production TCP network transport driver for multi-node Raft clustering.
#[derive(Debug, Clone, Copy, Default)]
pub struct RaftTcpTransport;

impl RaftTcpTransport {
    /// Send a Raft RPC message to a remote peer over TCP and receive the reply.
    pub fn send_rpc(peer_addr: &str, rpc: &RaftRpc) -> Result<RaftRpc, std::io::Error> {
        let mut stream = TcpStream::connect(peer_addr)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut reader = stream.try_clone()?;
        Self::send_framed_rpc(&mut reader, &mut stream, rpc)
    }

    /// Framing transport: sends length-prefixed JSON RPC and reads length-prefixed reply.
    pub fn send_framed_rpc<R: Read, W: Write>(
        reader: &mut R,
        writer: &mut W,
        rpc: &RaftRpc,
    ) -> Result<RaftRpc, std::io::Error> {
        let payload = serde_json::to_vec(rpc)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        let len_bytes = (payload.len() as u32).to_be_bytes();
        writer.write_all(&len_bytes)?;
        writer.write_all(&payload)?;
        writer.flush()?;

        let mut resp_len_bytes = [0u8; 4];
        reader.read_exact(&mut resp_len_bytes)?;
        let resp_len = u32::from_be_bytes(resp_len_bytes) as usize;
        if resp_len > MAX_RAFT_FRAME_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Raft RPC frame exceeds size cap",
            ));
        }

        let mut resp_buf = vec![0u8; resp_len];
        reader.read_exact(&mut resp_buf)?;

        serde_json::from_slice(&resp_buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
    }

    /// Start a headless TCP listener dispatching incoming Raft RPCs to the local Raft state machine.
    pub fn start_server(
        bind_addr: &str,
        node: Arc<RwLock<RaftNode>>,
    ) -> Result<TcpListener, std::io::Error> {
        let listener = TcpListener::bind(bind_addr)?;
        let server_listener = listener.try_clone()?;

        thread::spawn(move || {
            for stream in server_listener.incoming().flatten() {
                let n = node.clone();
                thread::spawn(move || {
                    let _ = Self::handle_client(stream, n);
                });
            }
        });

        Ok(listener)
    }

    fn handle_client(
        mut stream: TcpStream,
        node: Arc<RwLock<RaftNode>>,
    ) -> Result<(), std::io::Error> {
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut reader = stream.try_clone()?;
        Self::handle_framed_rpc(&mut reader, &mut stream, &node)
    }

    /// Server-side framing: reads length-prefixed request, routes to RaftNode, and writes length-prefixed reply.
    pub fn handle_framed_rpc<R: Read, W: Write>(
        reader: &mut R,
        writer: &mut W,
        node: &Arc<RwLock<RaftNode>>,
    ) -> Result<(), std::io::Error> {
        let mut len_bytes = [0u8; 4];
        if reader.read_exact(&mut len_bytes).is_err() {
            return Ok(());
        }
        let len = u32::from_be_bytes(len_bytes) as usize;
        if len > MAX_RAFT_FRAME_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Inbound Raft frame exceeds size cap",
            ));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf)?;

        let rpc: RaftRpc = serde_json::from_slice(&buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;

        let reply = route_rpc(node, rpc)?;
        let reply_bytes = serde_json::to_vec(&reply)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        let reply_len = (reply_bytes.len() as u32).to_be_bytes();
        writer.write_all(&reply_len)?;
        writer.write_all(&reply_bytes)?;
        writer.flush()?;

        Ok(())
    }

    /// Broadcast heartbeat AppendEntries to all peer socket addresses.
    pub fn broadcast_heartbeats(
        node: &Arc<RwLock<RaftNode>>,
        peer_addrs: &HashMap<NodeId, String>,
    ) -> Vec<(NodeId, Result<RaftRpc, std::io::Error>)> {
        let requests: Vec<(NodeId, String, edl_raft::AppendEntriesArgs)> = {
            let Ok(n) = node.read() else {
                return Vec::new();
            };
            peer_addrs
                .iter()
                .map(|(peer, addr)| (peer.clone(), addr.clone(), n.create_append_entries_for_peer(peer)))
                .collect()
        };

        requests
            .into_iter()
            .map(|(peer, addr, args)| (peer, Self::send_rpc(&addr, &RaftRpc::AppendEntries(args))))
            .collect()
    }
}

pub(super) fn route_rpc(node: &Arc<RwLock<RaftNode>>, rpc: RaftRpc) -> Result<RaftRpc, std::io::Error> {
    let mut n = node
        .write()
        .map_err(|_| std::io::Error::other("Raft node lock poisoned"))?;
    Ok(match rpc {
        RaftRpc::RequestVote(args) => RaftRpc::RequestVoteReply(n.handle_request_vote(&args)),
        RaftRpc::AppendEntries(args) => {
            RaftRpc::AppendEntriesReply(n.handle_append_entries(&args))
        }
        RaftRpc::InstallSnapshot(args) => {
            RaftRpc::InstallSnapshotReply(n.handle_install_snapshot(&args))
        }
        other => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Unexpected inbound RPC variant: {:?}", other),
            ));
        }
    })
}

pub(super) async fn send_rpc_async(
    peer_addr: &str,
    rpc: &RaftRpc,
    timeout: Duration,
    mesh_key: Option<&[u8]>,
) -> Result<RaftRpc, std::io::Error> {
    let payload = serde_json::to_vec(rpc)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    tokio::time::timeout(timeout, async {
        let mut stream = tokio::net::TcpStream::connect(peer_addr).await?;
        write_raft_frame_async(&mut stream, &payload, mesh_key).await?;
        let resp_buf = read_raft_frame_async(&mut stream, mesh_key)
            .await?
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "Raft peer closed connection before replying",
                )
            })?;
        serde_json::from_slice(&resp_buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "Raft RPC timed out"))?
}

