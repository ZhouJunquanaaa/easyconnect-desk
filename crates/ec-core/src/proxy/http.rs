use crate::dialer::SplitDialer;
use crate::error::{Result, EcError};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::http1 as client_http1;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{debug, info, warn};

pub async fn serve_http_proxy(
    bind_addr: String,
    dialer: Arc<SplitDialer>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let listener = TcpListener::bind(&bind_addr)
        .await
        .map_err(|e| EcError::Proxy(format!("HTTP proxy bind {bind_addr}: {e}")))?;
    let actual_addr = listener.local_addr()?;
    info!(addr = %actual_addr, "HTTP proxy server listening on {actual_addr}");

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("HTTP proxy server stopped");
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let _ = stream.set_nodelay(true);
                        let dialer = dialer.clone();
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req| {
                                handle_http_request(req, dialer.clone())
                            });
                            if let Err(e) = server_http1::Builder::new()
                                .preserve_header_case(true)
                                .title_case_headers(true)
                                .serve_connection(io, svc)
                                .with_upgrades()
                                .await
                            {
                                debug!(%peer, error = %e, "HTTP proxy connection closed");
                            }
                        });
                    }
                    Err(e) => warn!(error = %e, "HTTP proxy accept error"),
                }
            }
        }
    }
    Ok(())
}

type BoxBody = http_body_util::combinators::BoxBody<Bytes, hyper::Error>;

async fn handle_http_request(
    req: Request<Incoming>,
    dialer: Arc<SplitDialer>,
) -> std::result::Result<Response<BoxBody>, hyper::Error> {
    if req.method() == Method::CONNECT {
        return Ok(handle_connect(req, dialer).await);
    }

    // Plain HTTP proxy forwarding
    let Some((host, port)) = extract_host_port(&req) else {
        return Ok(simple_error(StatusCode::BAD_REQUEST, "missing host in HTTP proxy request"));
    };

    let stream = match dialer.dial_tcp(&host, port).await {
        Ok(s) => s,
        Err(e) => {
            return Ok(simple_error(
                StatusCode::BAD_GATEWAY,
                &format!("dial {host}:{port} failed: {e}"),
            ));
        }
    };

    let io = TokioIo::new(stream);
    let (mut sender, conn) = match client_http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .handshake(io)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            return Ok(simple_error(
                StatusCode::BAD_GATEWAY,
                &format!("upstream HTTP handshake failed: {e}"),
            ));
        }
    };
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            debug!(error = %e, "upstream HTTP conn ended");
        }
    });

    // Convert absolute-form URI (http://host/path?q) to origin-form (/path?q)
    let (mut parts, body) = req.into_parts();
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    if let Ok(origin_uri) = path_and_query.parse::<Uri>() {
        parts.uri = origin_uri;
    }
    parts.headers.remove("proxy-connection");
    parts.headers.remove("proxy-authorization");
    let upstream_req = Request::from_parts(parts, body);

    match sender.send_request(upstream_req).await {
        Ok(resp) => Ok(resp.map(|b| b.boxed())),
        Err(e) => Ok(simple_error(
            StatusCode::BAD_GATEWAY,
            &format!("upstream HTTP request failed: {e}"),
        )),
    }
}

async fn handle_connect(req: Request<Incoming>, dialer: Arc<SplitDialer>) -> Response<BoxBody> {
    let Some((host, port)) = extract_connect_host_port(&req) else {
        return simple_error(StatusCode::BAD_REQUEST, "invalid CONNECT authority");
    };

    let mut target = match dialer.dial_tcp(&host, port).await {
        Ok(s) => s,
        Err(e) => {
            debug!(%host, port, error = %e, "HTTP CONNECT dial failed");
            return simple_error(StatusCode::BAD_GATEWAY, &format!("CONNECT failed: {e}"));
        }
    };

    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                let mut client = TokioIo::new(upgraded);
                let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
            }
            Err(e) => debug!(error = %e, "HTTP CONNECT upgrade failed"),
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(empty_body())
        .unwrap()
}

fn extract_connect_host_port(req: &Request<Incoming>) -> Option<(String, u16)> {
    let auth = req.uri().authority()?;
    let host = auth.host().to_string();
    let port = auth.port_u16().unwrap_or(443);
    Some((host, port))
}

fn extract_host_port(req: &Request<Incoming>) -> Option<(String, u16)> {
    if let Some(auth) = req.uri().authority() {
        let host = auth.host().to_string();
        let port = auth.port_u16().unwrap_or(80);
        return Some((host, port));
    }
    let host_hdr = req.headers().get(hyper::header::HOST)?.to_str().ok()?;
    if let Some((h, p)) = host_hdr.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return Some((h.to_string(), port));
        }
    }
    Some((host_hdr.to_string(), 80))
}

fn empty_body() -> BoxBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

fn simple_error(status: StatusCode, msg: &str) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .body(
            Full::new(Bytes::from(format!("{msg}\n")))
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
}
