//! Minimal blocking HTTPS client shared by providers: size-capped bodies, the certificate name always checked.
//! A transient DNS failure gets one more try. No redirect is followed: it would take every header along, an API key among
//! them, to whatever host it names, and no provider needs one. Every call blocks; run them off the window's thread.

use crate::error::{Error, Result};
use crate::redact;
pub use reqwest::Method;
use reqwest::blocking::Client;
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{verify_server_cert_signed_by_trust_anchor, verify_server_name};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, LazyLock};
use std::thread;
use std::time::Duration;
use url::{Host, Url};

/// The longest reply read, unpacked: replies come compressed where the server can.
const MAX_BODY: usize = 8 << 20;
/// What [`answer`] says of a longer reply than it may read.
pub const TOO_LARGE: &str = "The server's reply is too large for this version of unbraid.";

/// A request with headers carries the account's credentials in them, so a 401 means they were refused. A 401 to one
/// without, such as a public server list, is an ordinary failed request.
pub fn get(url: &str, headers: &[(&str, &str)]) -> Result<String> {
    get_at(None, url, headers)
}

/// As [`get`], connecting to `at` when given instead of looking the URL's host up: for a network that blocks or doesn't
/// resolve the name of a provider with an address for that. The certificate must be the host's all the same.
pub fn get_at(at: Option<Ipv4Addr>, url: &str, headers: &[(&str, &str)]) -> Result<String> {
    call(Method::GET, at, url, headers, None, None, !headers.is_empty())
}

/// A request whose URL carries the account's credentials, to a server reached by IP: its certificate must be `tls`'s
/// (the provider's own CA) and for `host`, whatever the URL says.
pub fn get_pinned(url: &str, tls: &RootCertStore, host: &str) -> Result<String> {
    call(Method::GET, None, url, &[], None, Some((tls, host)), true)
}

pub fn delete(url: &str, headers: &[(&str, &str)]) -> Result<String> {
    delete_at(None, url, headers)
}

/// [`delete`], as [`get_at`] connects.
pub fn delete_at(at: Option<Ipv4Addr>, url: &str, headers: &[(&str, &str)]) -> Result<String> {
    call(Method::DELETE, at, url, headers, None, None, true)
}

/// Runs a sign-in's first request with what the user entered. A refusal, or a 400, 401 or 403 to it, means the provider
/// didn't accept what was entered, so the user is told `message` (and pointed to `url`), never to try again later;
/// server errors and network failures pass through unchanged.
pub fn signing_in<T>(message: &str, url: Option<&str>, f: impl FnOnce() -> Result<T>) -> Result<T> {
    f().map_err(|e| match e {
        Error::Auth { .. } | Error::Status { code: 400 | 401 | 403 } => {
            Error::Auth { message: message.into(), url: url.map(String::from) }
        }
        e => e,
    })
}

/// Parses a provider reply. JSON errors quote the input, which may hold tokens or keys, so they are replaced by a fixed
/// message with no cause.
pub fn parsed<T>(what: &str, f: impl FnOnce() -> serde_json::Result<T>) -> Result<T> {
    f().map_err(|_| Error::Fail(format!("Unexpected reply from {what}. Try again later")))
}

/// What a failed sign-in at `provider` tells the user: the reason when the app knows it, never a reply's own text.
pub fn explain(e: &(dyn std::error::Error + 'static), provider: &str) -> String {
    let own = || {
        let m = redact::clean(&e.to_string());
        if m.trim().is_empty() { format!("{provider} didn't accept these details") } else { m }
    };
    match e.downcast_ref::<Error>() {
        Some(
            Error::Invalid(_)
            | Error::Auth { .. }
            | Error::SlotsFull(_)
            | Error::Fail(_)
            | Error::DeviceLeft(_)
            | Error::NoLongerOffered(_)
            | Error::BadAddress(_)
            | Error::Unsupported(_),
        ) => own(),
        // A JSON error is input that couldn't be used, like any other.
        None if e.is::<serde_json::Error>() => own(),
        Some(Error::Status { code: 429 }) => {
            format!("{provider} has had too many attempts. Wait a few minutes and try again")
        }
        Some(Error::Status { code }) => {
            format!("{provider} couldn't sign you in right now (error {code}). Try again later")
        }
        Some(Error::Io(_) | Error::Challenge(_)) => format!("Couldn't reach {provider}. Check the connection."),
        None if e.is::<std::io::Error>() => format!("Couldn't reach {provider}. Check the connection."),
        _ => format!("Something went wrong signing in to {provider}. Try again"),
    }
}

/// What a failed server-list fetch at `provider` tells the user: as [`explain`], but about the list, not a sign-in.
pub fn explain_list(e: &Error, provider: &str) -> String {
    match e {
        Error::Status { code } if *code != 429 => {
            format!("Couldn't load {provider}'s servers (error {code}). Try again later")
        }
        Error::State(_) => format!("Couldn't load {provider}'s servers. Try again"),
        e => explain(e, provider),
    }
}

/// POSTs JSON and returns status and body without failing on 4xx: Mullvad and IVPN report why a sign-in failed in the
/// error body, which the other calls discard. The request is sent once, never replayed (a registration whose reply was
/// lost must not be made twice); any error therefore means no HTTP status was seen.
pub fn post_json(url: &str, body: &str, headers: &[(&str, &str)]) -> Result<(u16, String)> {
    post_json_at(None, url, body, headers)
}

/// [`post_json`], as [`get_at`] connects.
pub fn post_json_at(at: Option<Ipv4Addr>, url: &str, body: &str, headers: &[(&str, &str)]) -> Result<(u16, String)> {
    let (code, reply) = exchange(Method::POST, at, url, headers, Some((body.into(), "application/json")), None)?;
    let mut b = Vec::new();
    reply.take(1 << 20).read_to_end(&mut b)?;
    Ok((code, String::from_utf8_lossy(&b).into_owned()))
}

/// Status and body whatever they are, as [`post_json`], for an API that says what is wrong in the body of any request;
/// `max` is the longest body it may send. A longer one is [`TOO_LARGE`], since asking again can't help.
pub fn answer(
    method: Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<String>,
    max: usize,
) -> Result<(u16, String)> {
    let (code, reply) = exchange(method, None, url, headers, body.map(|b| (b, "application/json")), None)?;
    Ok((code, read(reply, max)?.ok_or_else(|| Error::Fail(TOO_LARGE.into()))?))
}

/// The body of `reply`; none when it is longer than `max`.
fn read(reply: Box<dyn Read>, max: usize) -> Result<Option<String>> {
    let mut b = Vec::new();
    reply.take(max as u64 + 1).read_to_end(&mut b)?;
    Ok((b.len() <= max).then(|| String::from_utf8_lossy(&b).into_owned()))
}

pub fn post_form(url: &str, form: &[(&str, &str)], headers: &[(&str, &str)]) -> Result<String> {
    let body = form.iter().map(|(k, v)| enc(k) + "=" + &enc(v)).collect::<Vec<_>>().join("&");
    call(Method::POST, None, url, headers, Some((body, "application/x-www-form-urlencoded")), None, true)
}

/// `s` encoded for a form or a query: letters, digits and `.-*_` as they are, a space as `+`, the rest as `%XX`.
pub fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// A TLS setup that checks the server's certificate against the name it was made for in the handshake itself
/// (RFC 2818, as browsers do): `verify_host` when given, whatever address the connection goes to, else the host
/// connected to. `tls` replaces the system's trust store (e.g. a provider's pinned CA).
pub fn named(tls: Option<&RootCertStore>, verify_host: Option<&str>) -> Result<ClientConfig> {
    let roots = tls.map_or_else(|| SYSTEM.clone(), |r| Arc::new(r.clone()));
    // A name no certificate can hold fails like a handshake would.
    let name = verify_host
        .map(|h| ServerName::try_from(h.to_string()).map_err(|_| Error::Io(format!("Invalid host name: {h}"))))
        .transpose()?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let algs = provider.signature_verification_algorithms;
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::State(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Named { roots, name, algs }))
        .with_no_client_auth())
}

/// The system's CA certificates, read once.
static SYSTEM: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    Arc::new(roots)
});

/// Checks a server's certificate: its chain up to `roots`, then the name (`name` when given, else the host connected
/// to) among its DNS names or, when it has none, in its CN, as RFC 2818 allows. PIA's certificates name the server in
/// the CN only.
#[derive(Debug)]
struct Named {
    roots: Arc<RootCertStore>,
    name: Option<ServerName<'static>>,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Named {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let cert = ParsedCertificate::try_from(end_entity)?;
        verify_server_cert_signed_by_trust_anchor(&cert, &self.roots, intermediates, now, self.algs.all)?;
        let name = match &self.name {
            Some(n) => n,
            None => server_name,
        };
        match verify_server_name(&cert, name) {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) if common_name(end_entity, name) => {}
            r => r?,
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// OIDs (DER contents) of subjectAltName and of the CN.
const SAN: &[u8] = &[0x55, 0x1d, 0x11];
const CN: &[u8] = &[0x55, 0x04, 0x03];

/// Whether `cert`, which has no DNS name in its subjectAltName, names `name` in its subject's most specific CN: the
/// whole name, letter case aside, and never with a wildcard. An address is only ever checked against IP names.
fn common_name(cert: &[u8], name: &ServerName<'_>) -> bool {
    let ServerName::DnsName(name) = name else { return false };
    let Some((subject, false)) = subject_and_dns_names(cert) else { return false };
    most_specific_cn(subject).is_some_and(|cn| cn.eq_ignore_ascii_case(name.as_ref()))
}

/// A certificate's subject, and whether its subjectAltName holds any DNS name; none if it can't be read.
fn subject_and_dns_names(cert: &[u8]) -> Option<(&[u8], bool)> {
    let (0x30, cert, _) = der(cert)? else { return None };
    let (0x30, tbs, _) = der(cert)? else { return None };
    let mut fields = items(tbs)?;
    if fields.first()?.0 == 0xa0 {
        fields.remove(0); // the version
    }
    // Serial, signature algorithm, issuer, validity, subject, key, then the optional unique IDs and extensions ([3]).
    let (0x30, subject) = *fields.get(4)? else { return None };
    let mut dns = false;
    if let Some(&(_, extensions)) = fields.iter().find(|(tag, _)| *tag == 0xa3) {
        let (0x30, list, _) = der(extensions)? else { return None };
        for (_, extension) in items(list)? {
            let extension = items(extension)?;
            if extension.first() == Some(&(0x06, SAN)) {
                let &(0x04, value) = extension.last()? else { return None };
                let (0x30, names, _) = der(value)? else { return None };
                dns = items(names)?.iter().any(|(tag, _)| *tag == 0x82);
            }
        }
    }
    Some((subject, dns))
}

/// The first CN of the last relative name that has one, as text.
fn most_specific_cn(subject: &[u8]) -> Option<&str> {
    let mut cn = None;
    for (_, rdn) in items(subject)? {
        let mut first = None;
        for (_, attribute) in items(rdn)? {
            if let [(0x06, oid), (kind, value)] = items(attribute)?[..]
                && oid == CN
            {
                first = first.or(Some((kind, value)));
            }
        }
        cn = first.or(cn);
    }
    // UTF8String, PrintableString, T61String or IA5String: the string types a host name comes in.
    let (kind, value) = cn?;
    if matches!(kind, 0x0c | 0x13 | 0x14 | 0x16) { std::str::from_utf8(value).ok() } else { None }
}

/// The DER element at the start of `d`: its tag, its contents and what follows it.
fn der(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, d) = d.split_first()?;
    let (&first, d) = d.split_first()?;
    let (len, d) = match first {
        0..=0x7f => (first as usize, d),
        0x81..=0x84 => {
            let (bytes, d) = d.split_at_checked((first & 0x7f) as usize)?;
            (bytes.iter().fold(0usize, |a, &b| a << 8 | b as usize), d)
        }
        _ => return None,
    };
    // Tags of more than one byte never occur where this reads.
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (contents, rest) = d.split_at_checked(len)?;
    Some((tag, contents, rest))
}

/// The elements of a constructed DER value: all of them, or none if one can't be read.
fn items(mut d: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut all = Vec::new();
    while !d.is_empty() {
        let (tag, contents, rest) = der(d)?;
        all.push((tag, contents));
        d = rest;
    }
    Some(all)
}

/// `signed`: the request carries the account's credentials, so a 401 means they were refused.
fn call(
    method: Method,
    at: Option<Ipv4Addr>,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<(String, &str)>,
    pin: Option<(&RootCertStore, &str)>,
    signed: bool,
) -> Result<String> {
    let (code, reply) = exchange(method, at, url, headers, body, pin)?;
    if code == 401 && signed {
        return Err(Error::Auth { message: "Sign-in was refused".into(), url: None });
    }
    if !(200..=299).contains(&code) {
        return Err(Error::Status { code });
    }
    read(reply, MAX_BODY)?.ok_or_else(|| Error::Io("Response too large".into()))
}

/// Sends a request once and answers with its status and its body, not read yet. `at` is where to connect ([`get_at`]).
/// `pin` replaces the trust store, and checks the certificate against that name instead of the URL's host.
fn exchange(
    method: Method,
    at: Option<Ipv4Addr>,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<(String, &str)>,
    pin: Option<(&RootCertStore, &str)>,
) -> Result<(u16, Box<dyn Read>)> {
    // The URL is left out of errors: it may carry a token.
    let url = Url::parse(url).map_err(|e| Error::Io(format!("Invalid URL: {e}")))?;
    if url.scheme() != "https" {
        return Err(Error::Invalid("HTTPS only".into()));
    }
    #[cfg(test)]
    if let Some(answer) = fake::reply(&fake::Asked {
        method: method.as_str(),
        url: url.as_str(),
        headers,
        body: body.as_ref().map_or("", |(b, _)| b),
        at,
    }) {
        let (code, body) = answer?;
        return Ok((code, Box::new(std::io::Cursor::new(body))));
    }
    let looked_up = || {
        addresses(&url).or_else(|_| {
            thread::sleep(Duration::from_millis(1500));
            addresses(&url)
        })
    };
    let addrs = match at {
        Some(ip) => vec![SocketAddr::from((ip, url.port_or_known_default().unwrap_or(443)))],
        None => looked_up()?,
    };
    let mut client = Client::builder()
        .tls_backend_preconfigured(named(pin.map(|(tls, _)| tls), pin.map(|(_, host)| host))?)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(15))
        .no_proxy()
        .redirect(redirect::Policy::none());
    if let Some(Host::Domain(host)) = url.host() {
        client = client.resolve_to_addrs(host, &addrs);
    }
    let mut h = HeaderMap::new();
    h.insert(ACCEPT, HeaderValue::from_static("application/json"));
    for (k, v) in headers {
        h.insert(HeaderName::from_bytes(k.as_bytes()).map_err(|e| Error::Invalid(e.to_string()))?, value(v)?);
    }
    let mut request = client.build().map_err(io)?.request(method, url);
    if let Some((body, kind)) = body {
        h.insert(CONTENT_TYPE, value(kind)?);
        request = request.body(body);
    }
    let reply = request.headers(h).send().map_err(io)?;
    Ok((reply.status().as_u16(), Box::new(reply)))
}

/// The addresses of `url`'s host, looked up before connecting so that a failed lookup can be told apart.
fn addresses(url: &Url) -> Result<Vec<SocketAddr>> {
    let Some(Host::Domain(host)) = url.host() else { return Ok(vec![]) };
    let port = url.port_or_known_default().unwrap_or(443);
    (host, port).to_socket_addrs().map(Iterator::collect).map_err(|e| Error::Io(format!("{host}: {e}")))
}

fn value(v: &str) -> Result<HeaderValue> {
    HeaderValue::from_str(v).map_err(|e| Error::Invalid(e.to_string()))
}

/// A failed exchange as one line, its causes included and the URL left out (it may carry a token).
fn io(e: reqwest::Error) -> Error {
    let e = e.without_url();
    let mut text = e.to_string();
    let mut cause = std::error::Error::source(&e);
    while let Some(c) = cause {
        text = format!("{text}: {c}");
        cause = c.source();
    }
    Error::Io(text)
}

/// Tests answer in the network's place.
#[cfg(test)]
pub(crate) mod fake {
    use crate::error::Result;
    use std::cell::RefCell;
    use std::net::Ipv4Addr;
    use std::sync::{Mutex, PoisonError};

    /// A request, with the address it goes to in place of its host's own (`at`).
    pub(crate) struct Asked<'a> {
        pub(crate) method: &'a str,
        pub(crate) url: &'a str,
        pub(crate) headers: &'a [(&'a str, &'a str)],
        pub(crate) body: &'a str,
        pub(crate) at: Option<Ipv4Addr>,
    }

    type Answer = Box<dyn FnMut(&Asked) -> Result<(u16, String)>>;
    thread_local!(static ANSWER: RefCell<Option<Answer>> = const { RefCell::new(None) });

    thread_local!(static HEADERS: RefCell<Vec<(String, String)>> = const { RefCell::new(vec![]) });

    type Shared = Box<dyn FnMut(&str, &str) -> (u16, String) + Send>;
    static ELSEWHERE: Mutex<Option<(&str, Shared)>> = Mutex::new(None);

    /// Runs `f` with every request made on this thread answered by `answer`, given its URL.
    pub(crate) fn answering<T>(mut answer: impl FnMut(&str) -> (u16, String) + 'static, f: impl FnOnce() -> T) -> T {
        served(move |_, url, _| answer(url), f)
    }

    /// As [`answering`], given the method, the URL and the body.
    pub(crate) fn served<T>(
        mut answer: impl FnMut(&str, &str, &str) -> (u16, String) + 'static,
        f: impl FnOnce() -> T,
    ) -> T {
        reached(move |a| Ok(answer(a.method, a.url, a.body)), f)
    }

    /// As [`answering`], given all of the request; an error is one that got no answer.
    pub(crate) fn reached<T>(
        answer: impl FnMut(&Asked) -> Result<(u16, String)> + 'static,
        f: impl FnOnce() -> T,
    ) -> T {
        ANSWER.with(|a| *a.borrow_mut() = Some(Box::new(answer)));
        let result = f();
        ANSWER.with(|a| *a.borrow_mut() = None);
        result
    }

    /// As [`served`], for what other threads ask of `host` ("https://api.example"), given the URL and the body. For one
    /// test at a time.
    pub(crate) fn elsewhere<T>(
        host: &'static str,
        answer: impl FnMut(&str, &str) -> (u16, String) + Send + 'static,
        f: impl FnOnce() -> T,
    ) -> T {
        static TURN: Mutex<()> = Mutex::new(());
        let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        *ELSEWHERE.lock().unwrap() = Some((host, Box::new(answer)));
        let result = f();
        *ELSEWHERE.lock().unwrap() = None;
        result
    }

    /// As [`answering`], with the headers the last request of `f` was given.
    pub(crate) fn sent<T>(
        answer: impl FnMut(&str) -> (u16, String) + 'static,
        f: impl FnOnce() -> T,
    ) -> (T, Vec<(String, String)>) {
        (answering(answer, f), HEADERS.take())
    }

    pub(super) fn reply(asked: &Asked) -> Option<Result<(u16, String)>> {
        HEADERS.set(asked.headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect());
        ANSWER.with(|a| a.borrow_mut().as_mut().map(|f| f(asked))).or_else(|| {
            let mut all = ELSEWHERE.lock().unwrap_or_else(PoisonError::into_inner);
            let (host, answer) = all.as_mut()?;
            asked.url.starts_with(*host).then(|| Ok(answer(asked.url, asked.body)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection, StreamOwned};
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Sign-in failures say what happened, in the app's own words; a provider's reply text never reaches the screen.
    #[test]
    fn sign_in_failures_are_explained() {
        fn x(e: &(dyn std::error::Error + 'static)) -> String {
            explain(e, "Mullvad")
        }
        assert_eq!(
            "Mullvad has had too many attempts. Wait a few minutes and try again",
            x(&Error::Status { code: 429 })
        );
        assert_eq!(
            "Mullvad couldn't sign you in right now (error 503). Try again later",
            x(&Error::Status { code: 503 })
        );
        assert_eq!("Couldn't reach Mullvad. Check the connection.", x(&Error::Io("api.mullvad.net".into())));
        assert_eq!("Couldn't reach Mullvad. Check the connection.", x(&Error::Io("timeout".into())));
        assert_eq!("Sign-in was refused", x(&Error::Auth { message: "Sign-in was refused".into(), url: None }));
        let parse = parsed("Mullvad", || serde_json::from_str::<HashMap<String, i32>>("{\"token\":\"secret-value\"}"))
            .unwrap_err();
        assert_eq!("Unexpected reply from Mullvad. Try again later", x(&parse));
        let unknown: Box<dyn std::error::Error + Send + Sync> = "o[k] secret-value".into();
        assert_eq!("Something went wrong signing in to Mullvad. Try again", x(&*unknown));
        assert_eq!("That account number isn't valid", x(&Error::Invalid("That account number isn't valid".into())));
    }

    /// A key and a self-signed certificate for `cn` (and `san` when given), made at test time.
    fn keys(cn: &str, san: Option<&str>) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let mut params = rcgen::CertificateParams::new(san.map(|s| vec![s.to_string()]).unwrap_or_default()).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(rcgen::DnType::CommonName, cn);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.der().clone(), PrivatePkcs8KeyDer::from(key.serialize_der()).into())
    }

    fn trusting(cert: &CertificateDer<'static>) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        roots
    }

    /// An HTTPS server on 127.0.0.1 answering "{}" to every request, for as long as the tests run; its port.
    fn serving(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> u16 {
        answering(cert, key, "200 OK", b"{}").0
    }

    /// "{}" and 998 spaces, compressed.
    const PACKED: &[u8] = &[
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0xab, 0xae, 0x55, 0x18, 0x05, 0xa3, 0x60, 0x14,
        0x0c, 0x73, 0x00, 0x00, 0xcb, 0x90, 0x25, 0x35, 0xe8, 0x03, 0x00, 0x00,
    ];

    /// As [`serving`], with that status (a redirect to itself, when it is one) and `body`, but [`PACKED`] for whoever takes
    /// it when that is the body; its port and how often it was asked.
    fn answering(
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
        status: &'static str,
        body: &'static [u8],
    ) -> (u16, Arc<AtomicUsize>) {
        let tls = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let mut s = BufReader::new(StreamOwned::new(ServerConnection::new(tls.clone()).unwrap(), tcp));
                let (mut line, mut unpacks) = (String::new(), false);
                while s.read_line(&mut line).is_ok_and(|n| n > 2) {
                    unpacks |= line.to_lowercase().starts_with("accept-encoding:") && line.contains("gzip");
                    line.clear();
                }
                let (body, kind) = match body {
                    PACKED if unpacks => (PACKED, "Content-Encoding: gzip\r\n"),
                    PACKED => (&b"sent as it is"[..], ""),
                    plain => (plain, ""),
                };
                let mut s = s.into_inner();
                count.fetch_add(1, Ordering::SeqCst);
                let head = format!("HTTP/1.1 {status}\r\nLocation: https://127.0.0.1:{port}/\r\n{kind}");
                let _ = s
                    .write_all(format!("{head}Content-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes());
                let _ = s.write_all(body);
                s.conn.send_close_notify();
                let _ = s.flush();
            }
        });
        (port, asked)
    }

    /// A redirect is never followed, so a credential header can't travel to the host it names.
    #[test]
    fn redirects_are_not_followed() {
        for (status, code) in [("302 Found", 302), ("307 Temporary Redirect", 307)] {
            let (cert, key) = keys("unbraid-test", None);
            let (port, asked) = answering(cert.clone(), key, status, b"{}");
            let url = format!("https://127.0.0.1:{port}/x");
            let pin = Some((&trusting(&cert), "unbraid-test"));
            let e = call(Method::GET, None, &url, &[("API-KEY", "k")], None, pin, true).unwrap_err();
            assert!(matches!(e, Error::Status { code: c } if c == code), "{e:?}");
            let json = Some(("{}".to_string(), "application/json"));
            let (posted, _) = exchange(Method::POST, None, &url, &[("Authorization", "Bearer t")], json, pin).unwrap();
            assert_eq!(code, posted);
            assert_eq!(2, asked.load(Ordering::SeqCst));
        }
    }

    /// Replies are asked for compressed, and the longest one that may be read counts unpacked.
    #[test]
    fn a_compressed_reply_is_unpacked_and_its_length_counts_then() {
        let (cert, key) = keys("unbraid-test", None);
        let (port, _) = answering(cert.clone(), key, "200 OK", PACKED);
        let url = format!("https://127.0.0.1:{port}/x");
        let roots = trusting(&cert);
        let ask = |max: usize| {
            read(exchange(Method::GET, None, &url, &[], None, Some((&roots, "unbraid-test"))).unwrap().1, max).unwrap()
        };
        assert_eq!(Some(format!("{{}}{}", " ".repeat(998))), ask(1000));
        assert_eq!(None, ask(999));
    }

    /// A 401 means refused credentials only for a request that carried them; a public list's 401 is an ordinary failure.
    #[test]
    fn only_401s_to_signed_requests_are_refusals() {
        fake::answering(
            |_| (401, "{}".into()),
            || {
                assert!(matches!(get("https://api.example/public/list", &[]), Err(Error::Status { code: 401 })));
                let me = get("https://api.example/me", &[("Authorization", "Bearer t")]);
                assert!(matches!(me, Err(Error::Auth { .. })));
                let added = get_pinned("https://192.0.2.1:1337/addKey?pt=t", &RootCertStore::empty(), "x");
                assert!(matches!(added, Err(Error::Auth { .. })));
                let token = post_form("https://api.example/token", &[("username", "u")], &[]);
                assert!(matches!(token, Err(Error::Auth { .. })));
                assert!(matches!(crate::providers::nord_api::countries(), Err(Error::Status { code: 401 })));
            },
        );
    }

    /// A server list that fails to load says so, never that a sign-in failed.
    #[test]
    fn a_failed_list_is_not_a_sign_in() {
        let x = |e| explain_list(&e, "NordVPN");
        assert_eq!("Couldn't load NordVPN's servers (error 503). Try again later", x(Error::Status { code: 503 }));
        assert_eq!("Couldn't reach NordVPN. Check the connection.", x(Error::Io("x".into())));
        assert_eq!(
            "NordVPN has had too many attempts. Wait a few minutes and try again",
            x(Error::Status { code: 429 })
        );
        assert_eq!("Couldn't load NordVPN's servers. Try again", x(Error::State("x".into())));
        for code in [400, 500, 503] {
            assert!(!x(Error::Status { code }).contains("sign"));
        }
    }

    /// A server reached by its address, its certificate checked against a name the caller gives (PIA's, whose
    /// certificates name the server in CN only): that name passes, another doesn't, and the address never counts.
    #[test]
    fn http_checks_the_given_name() {
        let (cert, key) = keys("unbraid-test", None);
        let url = format!("https://127.0.0.1:{}/addKey", serving(cert.clone(), key));
        assert_eq!("{}", get_pinned(&url, &trusting(&cert), "unbraid-test").unwrap());
        let e = get_pinned(&url, &trusting(&cert), "other-test").unwrap_err();
        assert!(matches!(&e, Error::Io(m) if m.contains("certificate not valid for name")), "{e:?}");
    }

    /// A request to a given address reaches the server there under the URL's name, which its certificate must still be
    /// for and which must still be trusted; nothing is looked up.
    #[test]
    fn a_given_address_changes_nothing_but_where_to_connect() {
        let (cert, key) = keys("api.unbraid.invalid", Some("api.unbraid.invalid"));
        let port = serving(cert.clone(), key);
        let at = Some(Ipv4Addr::LOCALHOST);
        let url = |host: &str| format!("https://{host}:{port}/x");
        let roots = trusting(&cert);
        let ask = |at, host: &str| call(Method::GET, at, &url(host), &[], None, Some((&roots, host)), false);
        assert_eq!("{}", ask(at, "api.unbraid.invalid").unwrap());
        let e = ask(at, "other.unbraid.invalid").unwrap_err();
        assert!(matches!(&e, Error::Io(m) if m.contains("certificate not valid for name")), "{e:?}");
        let e = get_at(at, &url("api.unbraid.invalid"), &[]).unwrap_err();
        assert!(matches!(&e, Error::Io(m) if m.contains("invalid peer certificate")), "{e:?}");
    }

    /// The CN counts only for a certificate with no DNS name, only as the whole name and never for an address; and
    /// nothing counts before the chain is trusted.
    #[test]
    fn a_common_name_counts_only_where_rfc_2818_allows() {
        let name = |n: &str| ServerName::try_from(n.to_string()).unwrap();
        let (cn_only, _) = keys("unbraid-test", None);
        assert!(common_name(&cn_only, &name("unbraid-test")));
        assert!(common_name(&cn_only, &name("UNBRAID-Test")));
        assert!(!common_name(&cn_only, &name("other-test")));
        assert!(!common_name(&cn_only, &name("unbraid-test.example")));
        assert!(!common_name(&cn_only, &name("127.0.0.1")));
        assert!(!common_name(&keys("unbraid-test", Some("other-test")).0, &name("unbraid-test")));
        assert!(!common_name(&keys("*.unbraid.test", None).0, &name("a.unbraid.test")));

        let (cert, key) = keys("unbraid-test", None);
        let url = format!("https://127.0.0.1:{}/", serving(cert.clone(), key));
        assert!(get_pinned(&url, &trusting(&cert), "127.0.0.1").is_err());
        let stranger = keys("unbraid-test", None).0;
        let e = get_pinned(&url, &trusting(&stranger), "unbraid-test").unwrap_err();
        assert!(matches!(&e, Error::Io(m) if m.contains("invalid peer certificate")), "{e:?}");
    }
}
