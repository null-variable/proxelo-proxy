//! nginx tunnel_pass: an HTTP/1.1 CONNECT is answered 200 once the
//! upstream connection is made, then bytes are relayed both ways until
//! either side ends. The connection is not reused.

use std::time::Instant;

use proxelo_snapshot::{Proxy, Route, TimeMetric};
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

use crate::Active;
use crate::conn::{Conn, KeepAlive};
use crate::proxy_status::Failure;
use crate::reply;
use crate::upstream::{Choice, ConnectError};

impl Conn {
    /// `Err` is the status to answer with: 500 for a bad target, 502 when
    /// it cannot be resolved or reached, 504 when connecting timed out.
    pub(crate) async fn tunnel(
        &mut self,
        active: &Active,
        p: &Proxy,
        route: &Route,
    ) -> Result<KeepAlive, u16> {
        // A target is host:port, as a stream's.
        let (upstream, ups) =
            crate::dynamic::upstream(active, &mut self.x, p.upstream, p.target.as_deref(), false)
                .await?;
        crate::proxy::balancing_key(&mut self.x, &active.rt.upstreams[upstream as usize]);
        let local = crate::edits::bind(&mut self.x, route.edits.as_deref());
        self.x.failure = None;
        let _admitted = ups.admit().map_err(|(status, why)| {
            self.x.failure = why;
            status
        })?;
        let mut choice = Choice::default();
        let (mut tries, first, mut status) = (0u32, Instant::now(), 502);
        let (mut up, mut picked) = loop {
            if p.tries != 0 && tries >= p.tries
                || tries > 0 && crate::upstream::next_expired(p.next_timeout, first)
            {
                return Err(status);
            }
            if tries > 0 {
                crate::upstream::retry(p, &ups, &mut choice, tries, self.x.started)
                    .await
                    .map_err(|e| self.x.no_retry(e, status))?;
            }
            let Some(mut picked) = ups.pick(&mut choice, &self.x.tmpl) else {
                self.x.failure.get_or_insert(Failure::NoTarget);
                return Err(status);
            };
            tries += 1;
            let i = picked.index;
            self.x.sent.upstream_addr = Some(ups.pools()[i].addr.clone());
            let Some(slot) = ups.reserve(i) else {
                self.x.failure = Some(Failure::Overflow);
                return Err(503);
            };
            let started = Instant::now();
            match ups
                .connect(
                    slot,
                    ups.client(&self.x),
                    p.connect_timeout,
                    local,
                    p.socket_keepalive,
                    p.socket,
                )
                .await
            {
                Ok(up) => {
                    self.x.sent.upstream_connect = Some(started.elapsed().as_secs_f64());
                    ups.succeeded(i);
                    ups.outcome(i, crate::upstream::Outcome::Connected);
                    picked.reached(TimeMetric::Connect);
                    break (up, picked);
                }
                Err(e) => {
                    ups.errored(i);
                    active.metrics.upstream_failure(upstream, i);
                    let next = match e {
                        ConnectError::TimedOut => {
                            self.x.failure = Some(Failure::ConnectTimeout);
                            status = 504;
                            p.next.timeout
                        }
                        ConnectError::Failed => {
                            self.x.failure = Some(Failure::Connect);
                            status = 502;
                            p.next.error
                        }
                    };
                    if !next {
                        return Err(status);
                    }
                }
            }
        };
        self.out.clear();
        reply::start(&mut self.out, self.x.server_tokens(), 200, b"");
        reply::connection(&mut self.out, false, &self.x.resp_extra, None);
        self.out.extend_from_slice(b"\r\n");
        self.x.sent.status = 200;
        self.x.sent.bytes = self.out.len() as u64;
        if self
            .client
            .send(&self.out, self.x.http.send_timeout)
            .await
            .is_err()
        {
            return Ok(false);
        }
        // What the client sent after the head goes first.
        let early = self.buf.filled().len();
        if early > 0 {
            if !matches!(
                timeout(p.send_timeout, up.write_all(self.buf.filled())).await,
                Ok(Ok(()))
            ) {
                return Ok(false);
            }
            self.buf.consume(early);
        }
        crate::log::upgraded(&mut self.x);
        let idle = crate::stream::Idle {
            client_read: None,
            upstream_read: p.read_timeout,
            client_send: self.x.http.send_timeout,
            upstream_send: p.send_timeout,
        };
        let rates = crate::stream::Rates::default();
        let work =
            crate::stream::relay(&mut self.client, up, idle, false, &rates, &mut picked, None);
        let (_, down) = crate::log::during(&mut self.x, work).await;
        self.x.sent.bytes += down;
        Ok(false)
    }
}
