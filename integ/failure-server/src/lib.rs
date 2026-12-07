//! This module sets up 2 HTTP servers.
//!   * `ToxicStaticHttpServer`: serves TUF repo files on port 10101, with occasional random 503s.
//!   * `ToxicTcpProxy`: proxies to the TUF repo on port 10102, with occasional toxic behavior.
//!
//! Both are entirely in-process — no external binaries are required.
use anyhow::Result;
use std::path::Path;
use std::thread::sleep;
use std::time::Duration;
use toxic::{FaultConfig, ToxicStaticHttpServer, ToxicTcpProxy};

mod toxic;

const STATIC_HTTP_SERVER_LISTEN: &str = "127.0.0.1:10101";
const TCP_PROXY_LISTEN: &str = "127.0.0.1:10102";

/// Fault-injection knobs for the TCP proxy, matching the previous `noxious` configuration
/// (`SlowClose { delay: 500 } @ 0.75` + `Timeout { timeout: 100 } @ 0.5`, both downstream).
const TCP_PROXY_FAULTS: FaultConfig = FaultConfig {
    timeout_probability: 0.5,
    timeout: Duration::from_millis(100),
    slow_close_probability: 0.75,
    slow_close_delay: Duration::from_millis(500),
};

pub struct IntegServers {
    toxic_tcp_proxy: ToxicTcpProxy,
    toxic_static_http_server: ToxicStaticHttpServer,
}

impl IntegServers {
    pub fn new<P: AsRef<Path>>(tuf_reference_repo: P) -> Result<Self> {
        let tuf_reference_repo = tuf_reference_repo.as_ref().to_owned();

        let toxic_tcp_proxy = ToxicTcpProxy::new(
            TCP_PROXY_LISTEN,
            STATIC_HTTP_SERVER_LISTEN,
            TCP_PROXY_FAULTS,
        )?;

        let toxic_static_http_server =
            ToxicStaticHttpServer::new(STATIC_HTTP_SERVER_LISTEN, tuf_reference_repo)?;

        Ok(Self {
            toxic_tcp_proxy,
            toxic_static_http_server,
        })
    }

    pub async fn run(&mut self) -> Result<()> {
        // Make sure we're starting from scratch
        self.teardown().await;

        self.toxic_static_http_server.start().await?;
        self.toxic_tcp_proxy.start().await?;
        sleep(Duration::from_secs(1)); // give the servers a chance to start

        println!("**********************************************************************");
        println!("the toxic tuf repo is available at {TCP_PROXY_LISTEN}");

        Ok(())
    }

    /// Stops both servers and waits until their ports and connections have been released.
    pub async fn teardown(&mut self) {
        self.toxic_tcp_proxy.stop().await;
        self.toxic_static_http_server.stop().await;
    }
}
