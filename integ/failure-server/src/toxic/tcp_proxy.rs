//! In-process TCP chaos proxy.
//!
//! Accepts connections on `listen`, opens an upstream TCP connection to `upstream`, and copies
//! bytes bidirectionally. Each connection independently rolls the two `noxious` toxics that used
//! to live here, applied to the downstream (server -> client) direction:
//!
//! * Timeout ([`FaultConfig::timeout_probability`]) — no upstream data reaches the client, and the
//!   connection is closed after [`FaultConfig::timeout`].
//! * SlowClose ([`FaultConfig::slow_close_probability`]) — once the upstream closes, closing the
//!   client side is delayed by [`FaultConfig::slow_close_delay`].
//!
//! Like `noxious`, a response is never cut off part-way: a client either receives nothing or the
//! complete upstream stream. Only `tokio` is used, so the proxy runs on every platform.
use super::ToSocketAddrsExt;
use anyhow::{Context, Result};
use std::fmt::Debug;
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::Duration;
use tokio::io::{self, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

/// How long the accept loop pauses after a failed `accept()` before trying again.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

/// Fault-injection knobs for [`ToxicTcpProxy`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct FaultConfig {
    /// Probability that a connection gets the Timeout toxic.
    pub(crate) timeout_probability: f64,
    /// How long a timed-out connection stays open before it is closed.
    pub(crate) timeout: Duration,
    /// Probability that a connection gets the SlowClose toxic.
    pub(crate) slow_close_probability: f64,
    /// How long SlowClose delays closing the client side after the upstream closes.
    pub(crate) slow_close_delay: Duration,
}

/// A TCP proxy that introduces artificial faults on the downstream half of each connection.
#[derive(Debug)]
pub(crate) struct ToxicTcpProxy {
    listen: SocketAddr,
    upstream: SocketAddr,
    fault_config: FaultConfig,
    running_server: Option<JoinHandle<()>>,
}

impl ToxicTcpProxy {
    pub(crate) fn new<T1, T2>(listen: T1, upstream: T2, fault_config: FaultConfig) -> Result<Self>
    where
        T1: ToSocketAddrs + Debug,
        T2: ToSocketAddrs + Debug,
    {
        let listen = listen.parse_only_one_address()?;
        let upstream = upstream.parse_only_one_address()?;
        Ok(Self {
            listen,
            upstream,
            fault_config,
            running_server: None,
        })
    }

    /// Starts the proxy task. If already running, it is restarted.
    pub(crate) async fn start(&mut self) -> Result<()> {
        self.stop().await;

        let listener = TcpListener::bind(self.listen)
            .await
            .with_context(|| format!("Failed to bind toxic tcp proxy at {}", self.listen))?;
        let upstream = self.upstream;
        let fault_config = self.fault_config;

        self.running_server = Some(tokio::spawn(async move {
            run_proxy(listener, upstream, fault_config).await
        }));

        Ok(())
    }

    /// Stops the running proxy task, if any, and waits until its listener and all proxied
    /// connections have been closed.
    pub(crate) async fn stop(&mut self) {
        if let Some(handle) = self.running_server.take() {
            handle.abort();
            let _ = handle.await;
        }
    }
}

impl Drop for ToxicTcpProxy {
    fn drop(&mut self) {
        if let Some(handle) = self.running_server.take() {
            handle.abort();
        }
    }
}

/// Accept loop: for each inbound connection, spawn a task that proxies it to the upstream.
///
/// Connection tasks live in a [`JoinSet`] owned by this task, so aborting the accept loop also
/// closes every proxied connection.
async fn run_proxy(listener: TcpListener, upstream: SocketAddr, fault_config: FaultConfig) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((client, _peer)) => {
                    connections.spawn(async move {
                        if let Err(err) = handle_connection(client, upstream, fault_config).await {
                            eprintln!("toxic tcp proxy: connection ended: {err:#}");
                        }
                    });
                }
                // Errors such as ECONNABORTED or EMFILE are transient; keep serving. The pause
                // avoids a busy loop while file descriptors are exhausted.
                Err(err) => {
                    eprintln!("toxic tcp proxy: accept failed: {err}");
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                }
            },
            // Reap finished connections so the set doesn't grow without bound.
            Some(_) = connections.join_next() => {}
        }
    }
}

async fn handle_connection(
    client: TcpStream,
    upstream_addr: SocketAddr,
    fault_config: FaultConfig,
) -> Result<()> {
    if rand::random::<f64>() < fault_config.timeout_probability {
        // Hold the connection open without forwarding anything, then drop it.
        tokio::time::sleep(fault_config.timeout).await;
        return Ok(());
    }
    let slow_close = rand::random::<f64>() < fault_config.slow_close_probability;

    let upstream = TcpStream::connect(upstream_addr)
        .await
        .with_context(|| format!("toxic tcp proxy: failed to dial upstream {upstream_addr}"))?;

    let (mut client_read, mut client_write) = client.into_split();
    let (mut upstream_read, mut upstream_write) = upstream.into_split();

    let client_to_upstream = async {
        io::copy(&mut client_read, &mut upstream_write).await?;
        upstream_write.shutdown().await
    };
    let upstream_to_client = async {
        io::copy(&mut upstream_read, &mut client_write).await?;
        if slow_close {
            tokio::time::sleep(fault_config.slow_close_delay).await;
        }
        client_write.shutdown().await
    };

    tokio::try_join!(client_to_upstream, upstream_to_client)
        .context("toxic tcp proxy: copy failed")?;
    Ok(())
}
