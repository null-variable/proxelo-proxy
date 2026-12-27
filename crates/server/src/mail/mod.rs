//! nginx mail: a POP3, IMAP and SMTP front that authenticates clients with
//! an auth_http server, then logs in to the backend it names for them and
//! relays the rest.

mod auth;
mod cmd;
mod conn;
mod parse;
mod proxy;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::sleep;

use crate::{Server, metrics};

impl Server {
    pub(crate) async fn accept_mail(
        self: Arc<Self>,
        addr: SocketAddr,
        listener: std::net::TcpListener,
    ) -> io::Result<()> {
        let listener = tokio::net::TcpListener::from_std(listener)?;
        loop {
            match listener.accept().await {
                Ok(_) if !self.admits() => metrics::connection_refused(),
                Ok((stream, peer)) => {
                    tokio::spawn(self.clone().mail_connection(addr, stream, peer));
                }
                // Out of descriptors or memory: back off instead of spinning.
                Err(_) => sleep(Duration::from_millis(10)).await,
            }
        }
    }

    async fn mail_connection(
        self: Arc<Self>,
        addr: SocketAddr,
        stream: TcpStream,
        peer: SocketAddr,
    ) {
        metrics::connection_opened();
        let _closed = crate::scopeguard(metrics::connection_closed);
        let _ = stream.set_nodelay(true);
        let Ok(local) = stream.local_addr() else {
            return;
        };
        let active = self.active();
        let Some(i) = active.rt.mails.iter().position(|m| m.addrs.contains(&addr)) else {
            return;
        };
        let m = &active.rt.mails[i];
        let mut stream = stream;
        let mut peer = peer;
        crate::set_keepalive(&stream, &m.socket);
        let mut pp = None;
        if m.accept_proxy_protocol {
            match crate::pp::read(&mut stream, m.timeout).await {
                Ok(h) => pp = h,
                Err(()) => return,
            }
            // nginx mail realip.
            if let Some(h) = &pp
                && m.real_ip_from.iter().any(|c| c.contains(peer.ip()))
            {
                peer = h.src;
            }
        }
        let tls = active.mail_tls[i].clone();
        conn::Session::new(m, tls, stream, peer, local, pp)
            .run()
            .await;
    }
}
