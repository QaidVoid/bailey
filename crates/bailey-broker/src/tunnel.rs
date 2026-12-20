//! The CONNECT tunnel: the host-level ACL, the ClientHello check, the
//! checked dial, and TLS termination for intercepted hosts.
//!
//! Tunnelling stays host-level: a CONNECT is decided on its
//! authority alone, before anything is resolved. A host the intercept list
//! covers is terminated: the broker holds the run's CA,
//! answers the target's TLS with a leaf for the CONNECT name and `http/1.1`
//! alone, and opens the upstream TLS session itself with the host's roots,
//! also `http/1.1` alone, once the first request passes the ACL. Any other
//! host is spliced: the TLS session after the 200 is the client's own, end
//! to end, with the ClientHello relayed byte for byte after its server
//! name has been checked against the CONNECT target.

use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::audit::{AuditEntry, AuditLog};
use crate::request;
use crate::response;
use bailey::broker::BrokerConfig;
use bailey::policy::{Decision, HttpRequest, request_host};
use rustls::StreamOwned;
use rustls::client::ClientConnection;
use rustls::pki_types::ServerName;
use rustls::server::ServerConnection;

/// The request head is read before anything is decided, so it is bounded.
const MAX_HEAD: usize = 8 * 1024;

/// The first TLS record, the ClientHello, is bounded the same way. A real
/// one with a full modern cipher list sits well under 4 KiB.
const MAX_CLIENT_HELLO: usize = 16 * 1024;

/// How long a client may take between bytes while the broker is deciding.
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);

/// How long dialling the checked address may take.
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the upstream may sit between bytes once the exchange is under
/// way. Targets that answer late are ordinary here: a model call can think
/// for minutes and a long poll can stay quiet, so the response window is
/// deliberately generous while the dial and the handshake stay tight.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(300);

/// What a client that asked to be told is told before it sends its body.
const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

/// The authority a CONNECT named, with the default port applied.
struct ConnectRequest {
    host: String,
    port: u16,
}

/// A request the ACL allowed, held until an upstream answer gives it its
/// status, or the exchange aborts without one.
struct PendingRequest {
    method: String,
    path: String,
    rule: String,
}

/// Records an allowed request whose exchange ended without an upstream
/// answer, so the line carries no status.
fn record_pending(
    audit: &AuditLog,
    pending: &mut Option<PendingRequest>,
    host: &str,
    port: u16,
    intercepted: bool,
) {
    if let Some(request) = pending.take() {
        record_allowed(
            audit,
            &request.method,
            host,
            port,
            &request.path,
            &request.rule,
            intercepted,
            None,
        );
    }
}

/// Serve one client connection to the end of its tunnel.
///
/// Every branch that refuses closes the connection after its answer and
/// records the decision in the log; the counts ride the same records.
pub fn handle_connection(
    stream: TcpStream,
    config: &BrokerConfig,
    authority: &Option<crate::tls::CertificateAuthority>,
    audit: &AuditLog,
) {
    if let Err(error) = serve(stream, config, authority, audit) {
        // A client that vanishes mid-handshake is ordinary; report only
        // what a run could act on.
        if error.kind() != io::ErrorKind::UnexpectedEof
            && error.kind() != io::ErrorKind::ConnectionReset
            && error.kind() != io::ErrorKind::TimedOut
            && error.kind() != io::ErrorKind::WouldBlock
        {
            eprintln!("bailey-broker: connection: {error}");
        }
    }
}

fn serve(
    mut client: TcpStream,
    config: &BrokerConfig,
    authority: &Option<crate::tls::CertificateAuthority>,
    audit: &AuditLog,
) -> io::Result<()> {
    client.set_read_timeout(Some(HEAD_TIMEOUT))?;
    client.set_nodelay(true).ok();

    let head = match read_head(&mut client) {
        Ok(head) => head,
        // A client that sends no head at all gets no answer, whether it
        // hung up or only went quiet.
        Err(error)
            if error.kind() == io::ErrorKind::UnexpectedEof
                || error.kind() == io::ErrorKind::TimedOut
                || error.kind() == io::ErrorKind::WouldBlock =>
        {
            return Err(error);
        }
        // An oversized head is a refusal like any other.
        Err(error) => {
            write_answer(
                &mut client,
                "403 Forbidden",
                &format!("bailey: {error}\r\n"),
            )?;
            return Ok(());
        }
    };
    let request = match parse_connect(&head) {
        Ok(Some(request)) => request,
        // Any other request line: a cleartext proxy request in absolute
        // form, served with the same codec and rules.
        Ok(None) => return serve_cleartext(client, head, config, audit),
        Err(error) => {
            write_answer(
                &mut client,
                "403 Forbidden",
                &format!("bailey: {error}\r\n"),
            )?;
            return Ok(());
        }
    };
    let host = request.host.as_str();
    match config.http.decide_connect(host, request.port) {
        Decision::Denied(rule) => {
            let rule = rule_name("deny", config, &config.http.deny, rule);
            write_answer(
                &mut client,
                "403 Forbidden",
                &format!("bailey: CONNECT {host} denied by {rule}\r\n"),
            )?;
            record_refused(
                audit,
                "CONNECT",
                host,
                request.port,
                "",
                &format!("CONNECT {host} denied by {rule}"),
                &rule,
            );
            return Ok(());
        }
        Decision::Refused => {
            write_answer(
                &mut client,
                "403 Forbidden",
                &format!("bailey: CONNECT {host} denied: no rule allows it\r\n",),
            )?;
            record_refused(
                audit,
                "CONNECT",
                host,
                request.port,
                "",
                &format!("CONNECT {host} denied: no rule allows it"),
                "",
            );
            return Ok(());
        }
        Decision::Allowed(rule) => {
            let intercepted = authority.as_ref().is_some_and(|ca| ca.is_intercepted(host));
            record_allowed(
                audit,
                "CONNECT",
                host,
                request.port,
                "",
                &rule_name("allow", config, &config.http.allow, rule),
                intercepted,
                None,
            );
        }
    }

    // The tunnel is granted on the name. The ClientHello must agree with it
    // before anything is resolved: a target that fronted another host
    // through this one gets a closed connection, and costs the broker
    // neither a DNS query nor an upstream dial.
    write_answer(&mut client, "200 Connection established", "")?;
    let greeting = read_client_hello(&mut client);
    let refusal = match &greeting {
        Ok(hello) if names_authority(hello.server_name.as_deref(), host) => None,
        Ok(_) => Some("the ClientHello named another host".to_owned()),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => Some(error.to_string()),
        Err(_) => None,
    };
    if let Some(reason) = refusal {
        record_refused(audit, "CONNECT", host, request.port, "", &reason, "");
        return Ok(());
    }
    let hello = greeting?.records;

    // An intercepted host is terminated, not spliced: the broker holds the
    // run's CA, answers the target's TLS itself, and opens the upstream TLS
    // session once the first request passes the ACL. The
    // upstream is not even resolved until then.
    if let Some(ca) = authority.as_ref().filter(|ca| ca.is_intercepted(host)) {
        return terminate(client, hello, config, ca, host, request.port, audit);
    }

    // One resolution, after the ACL and the SNI agree. The addresses it
    // returns are filtered, and the first survivor is dialled; the name is
    // never resolved again. The client was answered already, so a host that
    // cannot be reached ends the tunnel.
    let Ok(mut upstream) = dial(host, request.port) else {
        return Ok(());
    };
    upstream.set_read_timeout(None).ok();
    client.set_read_timeout(None).ok();

    // The ClientHello was buffered, not interpreted beyond its server name:
    // it goes upstream byte for byte, and the tunnel is the client's and
    // the upstream's from here.
    upstream.write_all(&hello)?;
    upstream.flush()?;

    relay(client, upstream);
    Ok(())
}

/// Terminate an intercepted tunnel: answer the target's TLS with a leaf for
/// the CONNECT name, decide the first request, and open the upstream TLS
/// session with the host's roots.
///
/// Both legs speak `http/1.1` alone, by ALPN. A target whose ClientHello
/// named another host never reaches this function: the SNI check above ends
/// the connection first. Anything that goes wrong inside the target's
/// handshake closes the connection like a splice-path refusal does.
fn terminate(
    client: TcpStream,
    hello: Vec<u8>,
    config: &BrokerConfig,
    ca: &crate::tls::CertificateAuthority,
    host: &str,
    port: u16,
    audit: &AuditLog,
) -> io::Result<()> {
    let server_config = ca
        .server_config(host)
        .map_err(|error| io::Error::other(format!("the leaf for `{host}`: {error}")))?;
    let mut conn = ServerConnection::new(server_config)
        .map_err(|error| io::Error::other(format!("the target's TLS: {error}")))?;
    // The ClientHello left the socket before the SNI check; the session
    // takes it as its first record.
    let mut hello = &hello[..];
    while !hello.is_empty() {
        if conn.read_tls(&mut hello).is_err() || conn.process_new_packets().is_err() {
            return Ok(());
        }
    }
    let mut client_tls = StreamOwned::new(conn, client);

    // Requests are served one at a time on this TLS session. Each gets its
    // own upstream session, resolved and dialled only after the request
    // passed; the response is read with its own state
    // machine, and the connection carries another request only when that
    // response was framed and neither side asked to close.
    loop {
        let mut head = match request::read_request(&mut client_tls, request::Form::Origin) {
            Ok(head) => head,
            // The target is done, or has simply gone quiet on a keep-alive
            // connection; neither is a request to refuse, so the
            // connection ends without an answer.
            Err(request::RequestError::Eof) => break,
            Err(request::RequestError::TimedOut) => break,
            Err(error) => {
                let reason = format!("{error}");
                write_answer(&mut client_tls, "403 Forbidden", &format!("{reason}\r\n"))?;
                record_refused(audit, "", host, port, "", &reason, "");
                break;
            }
        };
        if let Err(error) = head.check_host(host, port, 443) {
            let reason = format!("{error}");
            write_answer(&mut client_tls, "403 Forbidden", &format!("{reason}\r\n"))?;
            record_refused(
                audit,
                &head.method,
                host,
                port,
                head.acl_path(),
                &reason,
                "",
            );
            break;
        }
        let acl_request = HttpRequest {
            host,
            port,
            method: &head.method,
            path: head.acl_path(),
        };
        let mut pending;
        match config.http.decide(&acl_request) {
            Decision::Denied(rule) => {
                let rule = rule_name("deny", config, &config.http.deny, rule);
                let reason = format!("{} {} denied by {rule}", head.method, head.acl_path());
                write_answer(
                    &mut client_tls,
                    "403 Forbidden",
                    &format!("bailey: {reason}\r\n"),
                )?;
                record_refused(
                    audit,
                    &head.method,
                    host,
                    port,
                    head.acl_path(),
                    &reason,
                    &rule,
                );
                break;
            }
            Decision::Refused => {
                let reason = format!(
                    "{} {} denied: no rule allows it",
                    head.method,
                    head.acl_path()
                );
                write_answer(
                    &mut client_tls,
                    "403 Forbidden",
                    &format!("bailey: {reason}\r\n"),
                )?;
                record_refused(
                    audit,
                    &head.method,
                    host,
                    port,
                    head.acl_path(),
                    &reason,
                    "",
                );
                break;
            }
            Decision::Allowed(rule) => {
                pending = Some(PendingRequest {
                    method: head.method.clone(),
                    path: head.acl_path().to_string(),
                    rule: rule_name("allow", config, &config.http.allow, rule),
                });
            }
        }
        // A non-canonical path is refused: there is one form to reason
        // about, and what reaches the upstream is what the rule matched.
        if !bailey::policy::is_canonical_path(head.acl_path()) {
            let reason = format!("the path {} is not canonical", head.acl_path());
            write_answer(
                &mut client_tls,
                "403 Forbidden",
                &format!("bailey: {reason}\r\n"),
            )?;
            record_refused(
                audit,
                &head.method,
                host,
                port,
                head.acl_path(),
                &reason,
                "",
            );
            break;
        }

        // The credential rides only a passed request on an intercepted
        // host, upstream over TLS, and replaces every header of the same
        // name the target sent.
        if let Some(credential) = config.credential_for(host) {
            let (name, value) = attached_header(credential);
            head.attach_header(name, &value);
        }

        // The dial happens per request, after the request passed.
        let opened = dial(host, port).and_then(|upstream| {
            open_tls(host, upstream)
                .map_err(|error| Unreachable::new("the TLS session with", host, &error))
        });
        let mut upstream_tls = match opened {
            Ok(upstream) => upstream,
            Err(unreachable) => {
                record_pending(audit, &mut pending, host, port, true);
                unreachable.answer(&mut client_tls)?;
                break;
            }
        };
        if head.take_expectation() {
            client_tls.write_all(CONTINUE)?;
            client_tls.flush()?;
        }

        // The serialised head, then the body under its own framing: a
        // chunked body is re-encoded without its extensions, a length body
        // copied for exactly its length. A body that ends early aborts the
        // connection: neither side sees a complete exchange.
        let forwarded = head.serialise(host, port, 443);
        upstream_tls.write_all(&forwarded)?;
        if request::relay_body(&mut client_tls, &mut upstream_tls, head.body).is_err() {
            record_pending(audit, &mut pending, host, port, true);
            abort(&mut client_tls, &mut upstream_tls);
            return Ok(());
        }

        // The response, one interim at a time until the final one, relayed
        // under its own state machine.
        let keep_alive;
        loop {
            match response::read_step(&mut upstream_tls, &head.method) {
                Ok(response::Step::Interim(raw)) => {
                    if client_tls.write_all(&raw).is_err() {
                        record_pending(audit, &mut pending, host, port, true);
                        abort(&mut client_tls, &mut upstream_tls);
                        return Ok(());
                    }
                }
                Ok(response::Step::Final(answer)) => {
                    if let Some(request) = pending.take() {
                        record_allowed(
                            audit,
                            &request.method,
                            host,
                            port,
                            &request.path,
                            &request.rule,
                            true,
                            Some(answer.status),
                        );
                    }
                    if client_tls.write_all(&answer.serialise()).is_err() {
                        abort(&mut client_tls, &mut upstream_tls);
                        return Ok(());
                    }
                    if response::relay_body(&mut upstream_tls, &mut client_tls, answer.body)
                        .is_err()
                    {
                        // A truncation is passed on as an aborted
                        // connection: no final chunk, no close notice. A
                        // TCP end without a close notice is one: rustls
                        // reports it instead of a clean end.
                        abort(&mut client_tls, &mut upstream_tls);
                        return Ok(());
                    }
                    keep_alive = answer.keep_alive(head.client_close);
                    break;
                }
                // An ambiguous or unreadable response closes both sides.
                Err(_) => {
                    record_pending(audit, &mut pending, host, port, true);
                    abort(&mut client_tls, &mut upstream_tls);
                    return Ok(());
                }
            }
        }
        // The upstream session ends with the response; a fresh one serves
        // the next request.
        drop(upstream_tls);
        if !keep_alive {
            break;
        }
    }
    // A clean end for the target: a close notice, then the connection.
    client_tls.conn.send_close_notify();
    let _ = io::Write::flush(&mut client_tls);
    Ok(())
}

/// Serve one cleartext proxy connection: absolute-form requests under the
/// same codec and rules as a tunnel, one checked authority
/// taken from the request-target, `Host` agreement, and forwarding in
/// origin form with a `Host` the broker writes.
///
/// Requests are served one at a time on this connection. Each gets its own
/// upstream connection, resolved and dialled only after the request
/// passed; the response is read with its own state machine, and the
/// connection carries another request only when that response was framed
/// and neither side asked to close.
fn serve_cleartext(
    mut client: TcpStream,
    first_head: String,
    config: &BrokerConfig,
    audit: &AuditLog,
) -> io::Result<()> {
    let mut first_head = Some(first_head);
    loop {
        let head = match first_head.take() {
            Some(head) => request::parse_checked(&head, request::Form::Absolute),
            None => request::read_request(&mut client, request::Form::Absolute),
        };
        let mut head = match head {
            Ok(head) => head,
            // The client is done, or idling past the head timeout on a
            // keep-alive connection; neither is a request to refuse.
            Err(request::RequestError::Eof) => break,
            Err(request::RequestError::TimedOut) => break,
            Err(error) => {
                let reason = format!("{error}");
                write_answer(&mut client, "403 Forbidden", &format!("{reason}\r\n"))?;
                record_refused(audit, "", "", 0, "", &reason, "");
                break;
            }
        };
        let Some((raw_host, port)) = head.authority.clone() else {
            let reason = "the request-target has no authority";
            record_refused(audit, &head.method, "", 0, head.acl_path(), reason, "");
            break;
        };
        let host = match request_host(&raw_host) {
            Some(host) => host,
            None => {
                let reason = "the request's authority is not a servable name";
                write_answer(&mut client, "403 Forbidden", &format!("{reason}\r\n"))?;
                record_refused(
                    audit,
                    &head.method,
                    &raw_host,
                    port,
                    head.acl_path(),
                    reason,
                    "",
                );
                break;
            }
        };
        if let Err(error) = head.check_host(&host, port, 80) {
            let reason = format!("{error}");
            write_answer(&mut client, "403 Forbidden", &format!("{reason}\r\n"))?;
            record_refused(
                audit,
                &head.method,
                &host,
                port,
                head.acl_path(),
                &reason,
                "",
            );
            break;
        }
        let acl_request = HttpRequest {
            host: &host,
            port,
            method: &head.method,
            path: head.acl_path(),
        };
        let mut pending;
        match config.http.decide(&acl_request) {
            Decision::Denied(rule) => {
                let rule = rule_name("deny", config, &config.http.deny, rule);
                let reason = format!("{} {} denied by {rule}", head.method, head.acl_path());
                write_answer(
                    &mut client,
                    "403 Forbidden",
                    &format!("bailey: {reason}\r\n"),
                )?;
                record_refused(
                    audit,
                    &head.method,
                    &host,
                    port,
                    head.acl_path(),
                    &reason,
                    &rule,
                );
                break;
            }
            Decision::Refused => {
                let reason = format!(
                    "{} {} denied: no rule allows it",
                    head.method,
                    head.acl_path()
                );
                write_answer(
                    &mut client,
                    "403 Forbidden",
                    &format!("bailey: {reason}\r\n"),
                )?;
                record_refused(
                    audit,
                    &head.method,
                    &host,
                    port,
                    head.acl_path(),
                    &reason,
                    "",
                );
                break;
            }
            Decision::Allowed(rule) => {
                pending = Some(PendingRequest {
                    method: head.method.clone(),
                    path: head.acl_path().to_string(),
                    rule: rule_name("allow", config, &config.http.allow, rule),
                });
            }
        }
        // A non-canonical path is refused: there is one form to reason
        // about, and what reaches the upstream is what the rule matched.
        if !bailey::policy::is_canonical_path(head.acl_path()) {
            let reason = format!("the path {} is not canonical", head.acl_path());
            write_answer(
                &mut client,
                "403 Forbidden",
                &format!("bailey: {reason}\r\n"),
            )?;
            record_refused(
                audit,
                &head.method,
                &host,
                port,
                head.acl_path(),
                &reason,
                "",
            );
            break;
        }

        // A cleartext request to a host with a credential is refused: the
        // value never rides an unencrypted leg.
        if config.credential_for(&host).is_some() {
            let reason = format!(
                "{} {} refused: a credential is bound to {host}, \
                 which is served over TLS only",
                head.method,
                head.acl_path()
            );
            write_answer(
                &mut client,
                "403 Forbidden",
                &format!("bailey: {reason}\r\n"),
            )?;
            record_refused(
                audit,
                &head.method,
                &host,
                port,
                head.acl_path(),
                &reason,
                "",
            );
            break;
        }

        // The upstream connection, resolved and dialled only after the
        // request passed.
        let mut upstream = match dial(&host, port) {
            Ok(upstream) => upstream,
            Err(unreachable) => {
                record_pending(audit, &mut pending, &host, port, false);
                unreachable.answer(&mut client)?;
                break;
            }
        };
        if head.take_expectation() {
            client.write_all(CONTINUE)?;
        }
        upstream.set_write_timeout(Some(DIAL_TIMEOUT))?;
        upstream.set_read_timeout(Some(RESPONSE_TIMEOUT))?;

        // The origin-form head with the broker's `Host`, then the body
        // under its own framing. A body that ends early aborts the
        // connection: neither side sees a complete exchange.
        let forwarded = head.serialise(&host, port, 80);
        upstream.write_all(&forwarded)?;
        if request::relay_body(&mut client, &mut upstream, head.body).is_err() {
            record_pending(audit, &mut pending, &host, port, false);
            abort_plain(&mut client, &mut upstream);
            return Ok(());
        }

        // The response, one interim at a time until the final one, relayed
        // under its own state machine.
        let keep_alive;
        loop {
            match response::read_step(&mut upstream, &head.method) {
                Ok(response::Step::Interim(raw)) => {
                    if client.write_all(&raw).is_err() {
                        record_pending(audit, &mut pending, &host, port, false);
                        abort_plain(&mut client, &mut upstream);
                        return Ok(());
                    }
                }
                Ok(response::Step::Final(answer)) => {
                    if let Some(request) = pending.take() {
                        record_allowed(
                            audit,
                            &request.method,
                            &host,
                            port,
                            &request.path,
                            &request.rule,
                            false,
                            Some(answer.status),
                        );
                    }
                    if client.write_all(&answer.serialise()).is_err() {
                        abort_plain(&mut client, &mut upstream);
                        return Ok(());
                    }
                    if response::relay_body(&mut upstream, &mut client, answer.body).is_err() {
                        // A truncation is passed on as an aborted
                        // connection: no final chunk, no clean end.
                        abort_plain(&mut client, &mut upstream);
                        return Ok(());
                    }
                    keep_alive = answer.keep_alive(head.client_close);
                    break;
                }
                // An ambiguous or unreadable response closes both sides.
                Err(_) => {
                    record_pending(audit, &mut pending, &host, port, false);
                    abort_plain(&mut client, &mut upstream);
                    return Ok(());
                }
            }
        }
        // The upstream connection ends with the response; a fresh one
        // serves the next request.
        drop(upstream);
        if !keep_alive {
            break;
        }
    }
    Ok(())
}

/// End an exchange that must look incomplete to the client: the sockets
/// close with nothing framed after what already travelled.
fn abort_plain(client: &mut TcpStream, upstream: &mut TcpStream) {
    let _ = client.shutdown(std::net::Shutdown::Both);
    let _ = upstream.shutdown(std::net::Shutdown::Both);
}

/// End an exchange that must look incomplete to both sides: the sockets
/// close with no TLS close notice on either leg.
fn abort(
    client: &mut StreamOwned<ServerConnection, TcpStream>,
    upstream: &mut StreamOwned<ClientConnection, TcpStream>,
) {
    let _ = client.sock.shutdown(std::net::Shutdown::Both);
    let _ = upstream.sock.shutdown(std::net::Shutdown::Both);
}

/// The header name and value one resolved credential attaches as.
fn attached_header(credential: &bailey::broker::BrokerCredential) -> (&str, String) {
    match &credential.auth {
        bailey::policy::AuthShape::Bearer => {
            ("Authorization", format!("Bearer {}", credential.value))
        }
        bailey::policy::AuthShape::Header(name) => (name, credential.value.clone()),
    }
}

/// The deciding rule's log and refusal name: its kind, its one-based
/// position in the list that carries it, and that list's source.
fn rule_name(
    kind: &str,
    config: &BrokerConfig,
    list: &[bailey::policy::HttpRule],
    rule: &bailey::policy::HttpRule,
) -> String {
    let index = list
        .iter()
        .position(|listed| std::ptr::eq(listed, rule))
        .map(|at| at + 1)
        .unwrap_or(0);
    let source = config
        .http
        .source
        .clone()
        .unwrap_or_else(|| "the policy".to_string());
    format!("{kind} rule {index} in {source}")
}

/// One refused decision, as the log line carries it.
fn record_refused(
    audit: &AuditLog,
    method: &str,
    host: &str,
    port: u16,
    path: &str,
    reason: &str,
    rule: &str,
) {
    audit.record(AuditEntry {
        method,
        host,
        port,
        path,
        verdict: "refused",
        reason,
        rule,
        intercepted: false,
        status: None,
    });
}

/// One allowed decision: an intercepted host only when the tunnel was
/// terminated, and a status once an upstream answer came back.
#[allow(clippy::too_many_arguments)]
fn record_allowed(
    audit: &AuditLog,
    method: &str,
    host: &str,
    port: u16,
    path: &str,
    rule: &str,
    intercepted: bool,
    status: Option<u16>,
) {
    audit.record(AuditEntry {
        method,
        host,
        port,
        path,
        verdict: "allowed",
        reason: "",
        rule,
        intercepted,
        status,
    });
}

/// Read the request head: to the first empty line, bounded.
fn read_head(client: &mut impl Read) -> io::Result<String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let read = client.read(&mut byte)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the client closed before sending a request",
            ));
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") || head.ends_with(b"\n\n") {
            break;
        }
        if head.len() > MAX_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the request head exceeds 8 KiB",
            ));
        }
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

/// Parse a CONNECT request into the authority the ACL matches, or `None`
/// for any request that is not a CONNECT.
///
/// The authority is `host:port`, with the CONNECT default applied when the
/// port is absent. The host must be a name or address a rule can be written
/// against: lowercase ASCII, no trailing dot, no userinfo.
fn parse_connect(head: &str) -> io::Result<Option<ConnectRequest>> {
    let line = head.lines().next().unwrap_or("");
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let authority = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method != "CONNECT" {
        return Ok(None);
    }
    if authority.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the CONNECT authority is missing",
        ));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the request is not HTTP/1.0 or HTTP/1.1",
        ));
    }
    let invalid = |reason| io::Error::new(io::ErrorKind::InvalidData, reason);
    let (host, port) = request::split_authority(authority)
        .ok_or_else(|| invalid("the CONNECT host is not a name"))?;
    let port = match port {
        Some(port) => port
            .parse()
            .map_err(|_| invalid("the CONNECT port is not a port"))?,
        None => 443,
    };
    let host = request_host(host).ok_or_else(|| invalid("the CONNECT host is not a name"))?;
    Ok(Some(ConnectRequest { host, port }))
}

/// Write an HTTP answer with a plain-text body, then nothing else.
fn write_answer(client: &mut impl Write, status: &str, body: &str) -> io::Result<()> {
    let answer = if body.is_empty() {
        format!("HTTP/1.1 {status}\r\n\r\n")
    } else {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    client.write_all(answer.as_bytes())?;
    client.flush()
}

/// The ClientHello a tunnel began with.
struct Greeting {
    /// The TLS records as they arrived, which go on byte for byte.
    records: Vec<u8>,
    /// The server the client named, when it named one.
    server_name: Option<String>,
}

/// Read the client's ClientHello whole, over as many TLS records as it takes.
///
/// The tunnel was granted on the CONNECT authority and the client is
/// expected to start TLS at once. Anything that is not one complete and
/// well-formed ClientHello inside the bound is an error, and ends the
/// connection: what cannot be read cannot be checked.
fn read_client_hello(client: &mut impl Read) -> io::Result<Greeting> {
    let malformed = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "the tunnel did not begin with a TLS ClientHello",
        )
    };
    let mut records = Vec::new();
    let mut message = Vec::new();
    loop {
        let mut header = [0u8; 5];
        read_exact_bounded(client, &mut header)?;
        let length = u16::from_be_bytes([header[3], header[4]]) as usize;
        if header[0] != 0x16 || length == 0 {
            return Err(malformed());
        }
        if records.len() + header.len() + length > MAX_CLIENT_HELLO {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the ClientHello exceeds the record bound",
            ));
        }
        let mut payload = vec![0u8; length];
        read_exact_bounded(client, &mut payload)?;
        records.extend_from_slice(&header);
        records.extend_from_slice(&payload);
        message.extend_from_slice(&payload);

        if message[0] != 0x01 {
            return Err(malformed());
        }
        let Some(&[a, b, c]) = message.get(1..4) else {
            continue;
        };
        let end = 4 + u32::from_be_bytes([0, a, b, c]) as usize;
        if message.len() < end {
            continue;
        }
        if message.len() > end {
            return Err(malformed());
        }
        let server_name = hello_server_name(&message[4..]).ok_or_else(malformed)?;
        return Ok(Greeting {
            records,
            server_name,
        });
    }
}

fn read_exact_bounded(client: &mut impl Read, buffer: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < buffer.len() {
        let read = client.read(&mut buffer[filled..])?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the client closed mid-flight",
            ));
        }
        filled += read;
    }
    Ok(())
}

/// Whether a ClientHello may open the tunnel the CONNECT asked for.
///
/// A hello that names a host must name the CONNECT's own: a target that
/// fronts another host through a granted one gets nothing. A hello that
/// names no host is not a mismatch, because the authority the CONNECT
/// carried is what passed the ACL, and plenty of clients send no name at
/// all.
fn names_authority(server_name: Option<&str>, host: &str) -> bool {
    server_name.is_none_or(|name| name.eq_ignore_ascii_case(host))
}

/// Take `count` bytes off the front of `input`.
fn take<'a>(input: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
    let (taken, rest) = input.split_at_checked(count)?;
    *input = rest;
    Some(taken)
}

/// Take a value that follows its own length, which is `width` bytes long.
fn take_prefixed<'a>(input: &mut &'a [u8], width: usize) -> Option<&'a [u8]> {
    let length = take(input, width)?
        .iter()
        .fold(0, |length, byte| length << 8 | *byte as usize);
    take(input, length)
}

/// The server name in the body of a ClientHello, if it carries one of the
/// `host_name` type. `None` for a body that is not well-formed throughout.
fn hello_server_name(mut body: &[u8]) -> Option<Option<String>> {
    const VERSION_AND_RANDOM: usize = 34;
    take(&mut body, VERSION_AND_RANDOM)?;
    take_prefixed(&mut body, 1)?;
    take_prefixed(&mut body, 2)?;
    take_prefixed(&mut body, 1)?;
    if body.is_empty() {
        return Some(None);
    }
    let mut extensions = take_prefixed(&mut body, 2)?;
    if !body.is_empty() {
        return None;
    }
    let mut named = None;
    while !extensions.is_empty() {
        let kind = take(&mut extensions, 2)?;
        let mut value = take_prefixed(&mut extensions, 2)?;
        if kind != [0, 0] {
            continue;
        }
        let mut entries = take_prefixed(&mut value, 2)?;
        if !value.is_empty() || named.is_some() {
            return None;
        }
        while !entries.is_empty() {
            let of_host = take(&mut entries, 1)? == [0];
            let name = take_prefixed(&mut entries, 2)?;
            if of_host && named.is_none() {
                named = Some(String::from_utf8(name.to_vec()).ok()?);
            }
        }
    }
    Some(named)
}

/// Why an allowed request got no answer from its host, as the client is told.
struct Unreachable {
    status: &'static str,
    reason: String,
}

impl Unreachable {
    fn new(step: &str, host: &str, error: &io::Error) -> Self {
        let status = match error.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "504 Gateway Timeout",
            _ => "502 Bad Gateway",
        };
        Self {
            status,
            reason: format!("{step} {host} failed: {error}"),
        }
    }

    fn answer(&self, client: &mut impl Write) -> io::Result<()> {
        write_answer(client, self.status, &format!("bailey: {}\r\n", self.reason))
    }
}

/// Resolve `host` once and connect to its first address the broker serves.
fn dial(host: &str, port: u16) -> Result<TcpStream, Unreachable> {
    let address = (host, port)
        .to_socket_addrs()
        .map_err(|error| Unreachable::new("resolving", host, &error))?
        .find(|address| is_dialable(address.ip()))
        .ok_or_else(|| Unreachable {
            status: "502 Bad Gateway",
            reason: format!("{host} resolves to no address the broker connects to"),
        })?;
    let upstream = TcpStream::connect_timeout(&address, DIAL_TIMEOUT)
        .map_err(|error| Unreachable::new("connecting to", host, &error))?;
    upstream.set_nodelay(true).ok();
    Ok(upstream)
}

/// Open the TLS session to an intercepted host, with the host's own trust
/// roots, `http/1.1` offered alone, and the certificate verified for the name
/// the CONNECT gave.
///
/// The handshake runs under the dial timeout, and the exchange after it gets
/// the response window for its reads.
fn open_tls(
    host: &str,
    upstream: TcpStream,
) -> io::Result<StreamOwned<ClientConnection, TcpStream>> {
    let client_config = crate::tls::upstream_config()
        .map_err(|error| io::Error::other(format!("the host's trust roots: {error}")))?;
    let name = if let Ok(ip) = host.parse::<IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else {
        ServerName::try_from(host.to_string())
            .map_err(|_| io::Error::other("the CONNECT host is not a TLS name"))?
    };
    let conn = ClientConnection::new(client_config, name).map_err(io::Error::other)?;
    let mut upstream = StreamOwned::new(conn, upstream);
    upstream.sock.set_write_timeout(Some(DIAL_TIMEOUT))?;
    upstream.sock.set_read_timeout(Some(DIAL_TIMEOUT))?;
    while upstream.conn.is_handshaking() {
        upstream.conn.complete_io(&mut upstream.sock)?;
    }
    upstream.sock.set_read_timeout(Some(RESPONSE_TIMEOUT))?;
    Ok(upstream)
}

/// Whether the broker may dial this address.
///
/// Loopback, unspecified, link-local, multicast and broadcast are refused,
/// in both families and through the IPv4-mapped form. Private ranges are
/// not: a rule naming an internal host is the user's statement.
fn is_dialable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            octets[0] != 127
                && octets[0] != 0
                && !octets.starts_with(&[169, 254])
                && !(224..240).contains(&octets[0])
                && octets != [255, 255, 255, 255]
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            // IPv4-mapped addresses answer for the address they carry.
            if segments[0..5].iter().all(|segment| *segment == 0)
                && (segments[5] == 0xffff || segments[5] == 0)
            {
                let mapped = IpAddr::V4(std::net::Ipv4Addr::new(
                    (segments[6] >> 8) as u8,
                    (segments[6] & 0xff) as u8,
                    (segments[7] >> 8) as u8,
                    (segments[7] & 0xff) as u8,
                ));
                return is_dialable(mapped);
            }
            !ip.is_loopback()
                && !ip.is_unspecified()
                && (segments[0] & 0xffc0) != 0xfe80
                && (segments[0] & 0xff00) != 0xff00
        }
    }
}

/// Move bytes both ways until one side ends; both close.
fn relay(client: TcpStream, upstream: TcpStream) {
    let Ok(other_client) = client.try_clone() else {
        return;
    };
    let Ok(mut other_upstream) = upstream.try_clone() else {
        return;
    };
    let client_to_upstream = std::thread::spawn(move || {
        copy_until_eof(other_client, &mut other_upstream);
        let _ = other_upstream.shutdown(std::net::Shutdown::Both);
    });
    let (mut read_upstream, mut write_client) = (upstream, client);
    copy_until_eof(&mut read_upstream, &mut write_client);
    let _ = write_client.shutdown(std::net::Shutdown::Both);
    let _ = client_to_upstream.join();
}

fn copy_until_eof<R: Read, W: Write>(mut reader: R, writer: &mut W) {
    let mut buffer = [0u8; 16 * 1024];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                if writer.write_all(&buffer[..read]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = writer.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal well-formed ClientHello record carrying the given
    /// extensions, shaped the way [`read_client_hello`] reads one.
    fn client_hello(extensions: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x5a; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.push(1);
        body.push(0);
        if !extensions.is_empty() {
            body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
            body.extend_from_slice(extensions);
        }
        let mut message = vec![0x01];
        let length = body.len() as u32;
        message.extend_from_slice(&length.to_be_bytes()[1..]);
        message.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(message.len() as u16).to_be_bytes());
        record.extend_from_slice(&message);
        record
    }

    /// One `server_name` extension carrying a single `host_name` entry.
    fn server_name(name: &str) -> Vec<u8> {
        let mut entry = vec![0x00];
        entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
        entry.extend_from_slice(name.as_bytes());
        let mut value = (entry.len() as u16).to_be_bytes().to_vec();
        value.extend_from_slice(&entry);
        let mut extension = vec![0x00, 0x00];
        extension.extend_from_slice(&(value.len() as u16).to_be_bytes());
        extension.extend_from_slice(&value);
        extension
    }

    /// An extension of a kind the broker does not read.
    fn other_extension() -> Vec<u8> {
        vec![0xff, 0xff, 0x00, 0x02, 0x01, 0x02]
    }

    fn named(records: &[u8]) -> io::Result<Option<String>> {
        read_client_hello(&mut &records[..]).map(|hello| hello.server_name)
    }

    /// The records of one hello, cut so that no record holds more than `size`
    /// bytes of it.
    fn split_records(record: &[u8], size: usize) -> Vec<u8> {
        record[5..]
            .chunks(size)
            .flat_map(|part| {
                let length = (part.len() as u16).to_be_bytes();
                [&[0x16, 0x03, 0x01], &length[..], part].concat()
            })
            .collect()
    }

    #[test]
    fn a_hello_without_a_name_is_not_a_mismatch() {
        assert_eq!(named(&client_hello(&[])).unwrap(), None);
        assert_eq!(named(&client_hello(&other_extension())).unwrap(), None);
        assert!(names_authority(None, "example.com"));
    }

    #[test]
    fn a_name_is_found_however_the_hello_is_cut() {
        let whole = client_hello(&[other_extension(), server_name("example.com")].concat());
        for size in [1, 3, 40, whole.len()] {
            let records = split_records(&whole, size);
            let hello = read_client_hello(&mut &records[..]).unwrap();
            assert_eq!(hello.server_name.as_deref(), Some("example.com"));
            assert_eq!(hello.records, records);
        }
    }

    /// A greeting that cannot be read whole says nothing about the server it
    /// names, so it is no better than one that names another.
    #[test]
    fn a_hello_that_is_not_whole_and_well_formed_is_refused() {
        let whole = client_hello(&server_name("example.com"));
        for end in 0..whole.len() {
            assert!(named(&whole[..end]).is_err(), "cut at {end}");
        }
        let mut short_message = whole.clone();
        short_message[8] -= 1;
        let mut short_extensions = whole.clone();
        let at = whole.len() - server_name("example.com").len() - 1;
        short_extensions[at] -= 1;
        let twice = client_hello(&[server_name("a.example"), server_name("b.example")].concat());
        for hello in [&short_message, &short_extensions, &twice] {
            assert_eq!(named(hello).unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }

    /// The whole IPv4 multicast range is refused, not only 224: a rule
    /// cannot name a group address, and 225 through 239 are multicast like
    /// 224 is. The loopback, unspecified, link-local and broadcast forms
    /// stay refused beside them; a global unicast stays dialable.
    #[test]
    fn every_ipv4_multicast_address_is_refused() {
        for first in 224..240 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(first, 0, 0, 9));
            assert!(
                !is_dialable(ip),
                "{ip} is multicast and must not be dialable"
            );
        }
        assert!(!is_dialable(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)));
        assert!(!is_dialable(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)));
        assert!(!is_dialable(IpAddr::V4(std::net::Ipv4Addr::new(
            169, 254, 1, 1
        ))));
        assert!(!is_dialable(IpAddr::V4(std::net::Ipv4Addr::BROADCAST)));
        assert!(is_dialable(IpAddr::V4(std::net::Ipv4Addr::new(
            203, 0, 113, 9
        ))));
    }

    #[test]
    fn a_hello_agrees_only_when_it_names_the_authority() {
        assert!(names_authority(Some("EXAMPLE.com"), "example.com"));
        assert!(!names_authority(Some("other.example"), "example.com"));
    }

    #[test]
    fn a_bracketed_address_is_the_address() {
        for (authority, host, port) in [
            ("[2001:db8::5]:8443", "2001:db8::5", 8443),
            ("[2001:DB8::5]", "2001:db8::5", 443),
            ("example.com", "example.com", 443),
        ] {
            let head = format!("CONNECT {authority} HTTP/1.1\r\n\r\n");
            let request = parse_connect(&head).unwrap().unwrap();
            assert_eq!((request.host.as_str(), request.port), (host, port));
        }
        for authority in [
            "2001:db8::5",
            "[2001:db8::5",
            "[]:443",
            "[::1]x:443",
            ":443",
        ] {
            let head = format!("CONNECT {authority} HTTP/1.1\r\n\r\n");
            assert!(parse_connect(&head).is_err(), "{authority}");
        }
    }
}
