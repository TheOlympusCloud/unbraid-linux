//! Proton VPN's account API as unbraid uses it: signing in with the password proof Proton's SRP scheme asks for, the
//! six-digit two-factor code, the servers the plan allows, and giving a session back.
//!
//! Every call blocks. Nothing here is stored or logged. It asks Proton's API at one HTTPS host, never follows a redirect
//! ([`http`]), and turns any reply that isn't what it expected into a sentence of unbraid's own, never the reply's text.

use crate::catalog::{self, Entry};
use crate::engine_api::unbraid::{ProtonProof, ProtonSignIn};
use crate::error::{Error, Result};
use crate::http::{self, Method};
use crate::manual::{invalid, require};
use crate::wg_conf::valid_wg_key;
use crate::{addr, log};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const API: &str = "https://vpn-api.proton.me";
const NAME: &str = "Proton VPN";
/// unbraid is not Proton's own client and says so, in the shape Proton's API expects a client to name itself.
const IDENTITY: &str = concat!("external-vpn-unbraid@", env!("CARGO_PKG_VERSION"));

/// Proton's own code for a reply that did what was asked, its human check, and its refused password or code.
const API_OK: i64 = 1000;
const HUMAN_CODE: i64 = 9001;
const WRONG_CODE: i64 = 8002;
/// The two-factor bit of the authenticator app; every other bit is a factor that can't be asked for here.
const TOTP: i64 = 1;
/// A server that is up.
const ONLINE: i64 = 1;
/// The `Features` bits of Secure Core and Tor.
const HOPS: i64 = 1 | 2;
/// Proton's 20,000 servers are about 15 MB, unpacked; anything far past that is no list unbraid asked for.
pub(super) const MAX_BODY: usize = 64 << 20;

const CREDENTIALS: &str = "Proton VPN didn't accept that username or password.";
const HUMAN: &str = "Proton asked for a human check, which this app can't do. Sign in at protonvpn.com in a browser, then try again here.";
const HARDWARE: &str = "This account's two-factor check wants a security key, which Proton's VPN API won't take. Add an authenticator app at account.protonvpn.com and try again.";
const BAD_CODE: &str = "That code didn't work. Enter the current 6-digit code from your authenticator app.";
const CODE_LATER: &str = "Proton VPN couldn't check that code right now. Try the next code, or sign in again later.";
const UNVERIFIED: &str = "Proton VPN's reply couldn't be verified. Try again later.";
const NO_VPN: &str = "This Proton account doesn't include Proton VPN.";
const LIST: &str = "Proton VPN couldn't list its servers. Try again later.";

/// What a sign-in gave back: a session that still wants its one-time code, or one ready to be used.
#[derive(Debug)]
pub enum Step {
    NeedCode(Session),
    Authorized(Session),
}

/// An account session. A `pending` one carries a restricted token, only for its second factor or for giving it back.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Session {
    pub uid: String,
    token: String,
    refresh: String,
    scope: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pending: bool,
}

impl std::fmt::Debug for Session {
    // Never its tokens.
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(if self.pending { "Session(pending)" } else { "Session" })
    }
}

fn unexpected() -> Error {
    addr::unexpected(NAME)
}

fn refused(message: &str) -> Error {
    Error::Auth { message: message.into(), url: None }
}

fn text(v: &Value, key: &str) -> Option<String> {
    v[key].as_str().map(String::from)
}

/// A value the reply must have, and not empty: the engine's proof code ends its process on an empty modulus.
fn filled(v: &Value, key: &str) -> Result<String> {
    text(v, key).filter(|t| !t.trim().is_empty()).ok_or_else(unexpected)
}

/// Signs in with what the user typed, and either finishes or asks for the account's two-factor code.
pub fn sign_in(username: &str, password: &str) -> Result<Step> {
    let user = username.trim();
    require!(!user.is_empty(), "Enter the Proton account's address or username.");
    require!(!password.is_empty(), "Enter the Proton account's password.");
    let credentials = |code| Error::Fail(if code == HUMAN_CODE { HUMAN } else { CREDENTIALS }.into());
    let info = done(send(Method::POST, "/auth/info", None, Some(json!({ "Username": user })))?, credentials)?;
    let number = |key| info[key].as_i64().and_then(|n| i32::try_from(n).ok()).ok_or_else(unexpected);
    let session = filled(&info, "SRPSession")?;
    let proof = proof(ProtonSignIn {
        version: number("Version")?,
        username: text(&info, "Username").unwrap_or_default(),
        password: password.into(),
        salt: text(&info, "Salt").ok_or_else(unexpected)?,
        modulus: filled(&info, "Modulus")?,
        server_ephemeral: filled(&info, "ServerEphemeral")?,
    })?;
    let answer = json!({ "Username": user, "ClientEphemeral": proof.client_ephemeral, "ClientProof": proof.client_proof, "SRPSession": session });
    let reply = done(send(Method::POST, "/auth", None, Some(answer))?, credentials)?;
    // Proton's own proof of its identity comes before anything else in the reply: a token handed over without it is
    // never used.
    if !text(&reply, "ServerProof").is_some_and(|p| same(&p, &proof.expected_server_proof)) {
        return Err(Error::Fail(UNVERIFIED.into()));
    }
    let factors = |v: &Value| v.as_i64().unwrap_or(0);
    let factors =
        factors(&reply["TwoFactor"]) | factors(&reply["2FA"]["Enabled"]) | factors(&reply["TwoFactor"]["Enabled"]);
    let session = Session {
        uid: filled(&reply, "UID")?,
        token: filled(&reply, "AccessToken")?,
        refresh: text(&reply, "RefreshToken").unwrap_or_default(),
        scope: scopes(&reply),
        pending: factors != 0,
    };
    if factors & TOTP != 0 {
        return Ok(Step::NeedCode(session));
    }
    if factors != 0 {
        revoke(&session);
        return Err(Error::Fail(HARDWARE.into()));
    }
    authorized(session).map(Step::Authorized)
}

/// Exchanges the account's six-digit code for a full session. A code Proton turns down leaves `session` as it was, for
/// the next code: [`asks_again`] says so of the error.
pub fn verify_code(session: &Session, code: &str) -> Result<Session> {
    require!(session.pending, "This Proton sign-in already has its session.");
    let digits = code.trim();
    require!(
        digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_digit()),
        "Enter the 6-digit code from the authenticator app."
    );
    let reply = send(Method::POST, "/auth/2fa", Some(session), Some(json!({ "TwoFactorCode": digits })))?;
    let reply = done(reply, |code| {
        Error::Fail(
            match code {
                HUMAN_CODE => HUMAN,
                WRONG_CODE => BAD_CODE,
                _ => CODE_LATER,
            }
            .into(),
        )
    })?;
    if text(&reply, "UID").is_some_and(|uid| uid != session.uid) {
        return Err(unexpected());
    }
    authorized(Session {
        uid: session.uid.clone(),
        token: text(&reply, "AccessToken").unwrap_or_else(|| session.token.clone()),
        refresh: text(&reply, "RefreshToken").unwrap_or_else(|| session.refresh.clone()),
        scope: scopes(&reply),
        pending: false,
    })
}

/// What to say with the next question, when another code on the same session may still pass after [`verify_code`]'s
/// error.
pub fn asks_again(e: &Error) -> Option<&str> {
    match e {
        Error::Fail(m) if m == BAD_CODE || m == CODE_LATER => Some(m),
        Error::Invalid(m) => Some(m),
        Error::Io(_) | Error::Status { .. } => Some(CODE_LATER),
        _ => None,
    }
}

/// `session` with new tokens: Proton may retire the old ones at once, so keep the new session before using it.
pub fn renew(session: &Session) -> Result<Session> {
    if session.pending || session.refresh.trim().is_empty() {
        return Err(refused(NO_VPN));
    }
    let body = json!({ "UID": session.uid, "RefreshToken": session.refresh, "ResponseType": "token",
        "GrantType": "refresh_token", "RedirectURI": API, "State": format!("{:032x}", rand::random::<u128>()) });
    let reply = done(send(Method::POST, "/auth/v4/refresh", Some(session), Some(body))?, |_| {
        refused("Your Proton session ended. Sign in again to update its server list.")
    })?;
    if text(&reply, "UID").as_ref() != Some(&session.uid) {
        return Err(unexpected());
    }
    authorized(Session {
        uid: session.uid.clone(),
        token: filled(&reply, "AccessToken")?,
        refresh: filled(&reply, "RefreshToken")?,
        scope: scopes(&reply),
        pending: false,
    })
}

/// The servers this session's plan allows, one [`Entry`] per WireGuard peer, its host, address and key all from one
/// physical server's row. Tor and Secure Core hops, gateways, offline servers, malformed addresses and keys, and rows
/// whose country or tier can't be read are left out rather than guessed at. `free`: the free plan, which has tier 0 only.
pub fn catalogue(session: &Session, free: bool) -> Result<Vec<Entry>> {
    if session.pending {
        return Err(Error::Fail("Finish the two-factor sign-in first.".into()));
    }
    let ask = |path| done(send(Method::GET, path, Some(session), None)?, |_| Error::Fail(LIST.into()));
    // The plan's highest tier comes from its own endpoint: the server list isn't asked to imply it.
    let max_tier = ask("/vpn/v2")?["VPN"]["MaxTier"].as_i64().ok_or_else(unexpected)?;
    let list = ask("/vpn/v1/logicals?WithIpV6=1")?;
    let rows = list["LogicalServers"].as_array().ok_or_else(unexpected)?;
    let mut all: Vec<Entry> = rows.iter().flat_map(|row| logical(row, if free { 0 } else { max_tier })).collect();
    let order = |e: &Entry| {
        (e.country.clone(), e.server_name.clone(), e.hostname.clone(), e.ips.clone(), e.wgpubkey.clone(), e.load)
    };
    all.sort_by_cached_key(order);
    all.dedup();
    Ok(all)
}

/// Gives `session` back. One that can't be given back now is left to expire.
pub fn revoke(session: &Session) {
    if send(Method::DELETE, "/auth/v4", Some(session), None).is_err() {
        log::w("Unbraid", "proton: a session wasn't given back");
    }
}

/// Whether two proofs are the same, in a time that doesn't tell where they differ.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (a, b)| d | (a ^ b)) == 0
}

/// `session`, unless it can't list servers: then it is handed straight back.
fn authorized(session: Session) -> Result<Session> {
    if !session.scope.split(' ').any(|s| s == "vpn") {
        revoke(&session);
        return Err(refused(NO_VPN));
    }
    Ok(session)
}

fn scopes(reply: &Value) -> String {
    match reply["Scopes"].as_array() {
        Some(all) => all.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" "),
        None => text(reply, "Scope").unwrap_or_default(),
    }
}

fn logical(row: &Value, max_tier: i64) -> Vec<Entry> {
    let number = |key: &str| row[key].as_i64();
    let words = |key: &str| text(row, key).filter(|t| !t.trim().is_empty());
    let hidden = number("Features").unwrap_or(0) & HOPS != 0
        || ["VPNGatewayID", "OrganizationID"].iter().any(|k| text(row, k).is_some_and(|t| !t.is_empty()));
    let (Some(tier), Some(name), Some(country)) = (number("Tier"), words("Name"), words("ExitCountry").and_then(place))
    else {
        return vec![];
    };
    if number("Status") != Some(ONLINE) || hidden || !(0..=max_tier).contains(&tier) {
        return vec![];
    }
    let load = number("Load").and_then(|n| i32::try_from(n).ok()).unwrap_or(-1);
    let peer = |s: &Value| {
        if s["Status"].as_i64() != Some(ONLINE) {
            return None;
        }
        let ip = text(&s["EntryPerProtocol"]["WireGuardUDP"], "IPv4").or_else(|| text(s, "EntryIP"));
        Some(Entry {
            vpn: "wireguard".into(),
            country: Some(country.into()),
            city: words("City"),
            server_name: Some(name.clone()),
            hostname: text(s, "Domain").filter(|h| !h.trim().is_empty())?,
            wgpubkey: Some(text(s, "X25519PublicKey").filter(|k| valid_wg_key(k))?),
            ips: vec![ip.filter(|ip| addr::server(ip))?],
            udp: true,
            free: tier == 0,
            load,
            ..Entry::default()
        })
    };
    row["Servers"].as_array().map(|all| all.iter().filter_map(peer).collect()).unwrap_or_default()
}

/// The country's name from its code, spelled as [`catalog`] spells it, so a place on this list is the same as on the
/// third-party one.
fn place(code: String) -> Option<&'static str> {
    let code = code.trim().to_uppercase();
    catalog::name(if code == "UK" { "GB" } else { &code })
}

/// Sends one request. Proton names what is wrong in the reply's own code, under a 4xx as often as under a 200: such a
/// reply is handed on for [`done`]. Any other status outside 2xx is a failed request, never a payload.
fn send(method: Method, path: &str, session: Option<&Session>, body: Option<Value>) -> Result<Value> {
    let mut headers = vec![("User-Agent", IDENTITY), ("x-pm-appversion", IDENTITY)];
    let bearer = session.map(|s| format!("Bearer {}", s.token));
    if let Some((s, bearer)) = session.zip(bearer.as_deref()) {
        headers.extend([("Authorization", bearer), ("x-pm-uid", &s.uid)]);
    }
    let delete = method == Method::DELETE;
    let (status, body) =
        http::answer(method, &format!("{API}{path}"), &headers, body.map(|b| b.to_string()), MAX_BODY)?;
    let parsed = || {
        let v = http::parsed(NAME, || serde_json::from_str::<Value>(&body))?;
        if v.is_object() { Ok(v) } else { Err(unexpected()) }
    };
    match status {
        401 if session.is_some() && path != "/auth/2fa" => Err(refused("Proton's session needs to be renewed.")),
        204 if delete => Ok(json!({ "Code": API_OK })),
        200..=299 => parsed(),
        400..=499 if status != 429 => {
            parsed().ok().filter(|v| v["Code"].is_i64()).ok_or(Error::Status { code: status })
        }
        _ => Err(Error::Status { code: status }),
    }
}

/// `reply`, if it did what was asked; else what `refuse` makes of its code.
fn done(reply: Value, refuse: impl Fn(i64) -> Error) -> Result<Value> {
    match reply["Code"].as_i64() {
        Some(API_OK) => Ok(reply),
        Some(code) => Err(refuse(code)),
        None => Err(unexpected()),
    }
}

/// The password proof, from the engine's worker: it refuses a modulus Proton didn't sign.
#[cfg(not(test))]
fn proof(r: ProtonSignIn) -> Result<ProtonProof> {
    let proof = async { crate::engine::get().proton_sign_in_proof(r).await };
    tokio::runtime::Handle::current().block_on(proof).map_err(|s| {
        log::w("Unbraid", &format!("proton: no proof ({:?})", s.code()));
        if s.code() == tonic::Code::InvalidArgument {
            Error::Fail(UNVERIFIED.into())
        } else {
            invalid("The engine couldn't prepare the sign-in to Proton VPN. Try again.")
        }
    })
}

#[cfg(test)]
use tests::proof;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::http::fake;
    use std::cell::RefCell;
    use std::collections::{HashMap, VecDeque};
    use std::rc::Rc;

    pub(crate) const KEY_A: &str = "RY8jot0tZvug/zGd4SDBa5yFlMvhzYEto55QfMPSTG0=";
    pub(crate) const KEY_B: &str = "KsZNPiyO6CgRBY80XmwHv1BmpBwCSBYk7/H/tCyx2Hc=";
    pub(crate) const INFO: &str = r#"{"Code":1000,"Version":4,"Username":"someone","Salt":"c2FsdA==","Modulus":"bW9kdWx1cw==","ServerEphemeral":"c2VydmVy","SRPSession":"srp-1"}"#;
    pub(crate) const LOGICALS: &str = "/vpn/v1/logicals?WithIpV6=1";
    pub(crate) const PLAN: &str = r#"{"Code":1000,"VPN":{"MaxTier":2}}"#;
    pub(crate) const DONE: &str = r#"{"Code":1000}"#;
    const SERVER_PROOF: &str = "aXMtc2VydmVyLXByb29m";
    const UNEXPECTED: &str = "Unexpected reply from Proton VPN. Try again later";

    thread_local! {
        /// What the engine was asked to prove, last.
        static PROVED: RefCell<Option<ProtonSignIn>> = const { RefCell::new(None) };
        static NO_ENGINE: RefCell<bool> = const { RefCell::new(false) };
    }

    /// Stands in for the engine's.
    pub(super) fn proof(r: ProtonSignIn) -> Result<ProtonProof> {
        PROVED.set(Some(r));
        if NO_ENGINE.take() {
            return Err(invalid("no engine"));
        }
        Ok(ProtonProof {
            client_ephemeral: "Y2xpZW50LWVwaGVtZXJhbA==".into(),
            client_proof: "Y2xpZW50LXByb29m".into(),
            expected_server_proof: SERVER_PROOF.into(),
        })
    }

    pub(crate) fn signed_in(server_proof: &str, scope: &str) -> String {
        format!(
            r#"{{"Code":1000,"UID":"uid-1","AccessToken":"access-1","RefreshToken":"refresh-1","Scope":"{scope}","ServerProof":"{server_proof}"}}"#
        )
    }

    pub(crate) fn accepted() -> String {
        signed_in(SERVER_PROOF, "vpn")
    }

    pub(crate) fn needs_code(enabled: i32) -> String {
        format!(
            r#"{{"Code":1000,"UID":"uid-2","AccessToken":"restricted","RefreshToken":"refresh-2","Scopes":["twofactor"],"2FA":{{"Enabled":{enabled}}},"ServerProof":"{SERVER_PROOF}"}}"#
        )
    }

    pub(crate) const CODE_ACCEPTED: &str =
        r#"{"Code":1000,"UID":"uid-2","AccessToken":"access-2","RefreshToken":"refresh-2","Scope":"vpn"}"#;

    pub(crate) fn session(uid: &str) -> Session {
        Session {
            uid: format!("uid-{uid}"),
            token: format!("access-{uid}"),
            refresh: format!("refresh-{uid}"),
            scope: "vpn".into(),
            pending: false,
        }
    }

    fn pending() -> Session {
        Session { token: "restricted".into(), scope: "twofactor".into(), pending: true, ..session("2") }
    }

    /// A physical server: name, address, key and host.
    pub(crate) fn peer(name: &str, ip: &str, key: &str, host: &str) -> Value {
        json!({ "ID": format!("s-{name}"), "Name": name, "EntryIP": ip, "ExitIP": ip, "Domain": host, "Status": 1, "X25519PublicKey": key })
    }

    pub(crate) fn logical(name: &str, tier: i64, servers: &[Value]) -> Value {
        json!({ "ID": format!("l-{name}"), "Name": name, "Status": 1, "Load": 12, "Tier": tier, "Features": 0,
            "City": "Amsterdam", "ExitCountry": "NL", "Servers": servers })
    }

    pub(crate) fn listed(rows: &[Value]) -> String {
        json!({ "Code": 1000, "LogicalServers": rows }).to_string()
    }

    /// `row` with `key` as `value`.
    fn with(mut row: Value, key: &str, value: impl Into<Value>) -> Value {
        row[key] = value.into();
        row
    }

    #[derive(Clone, Debug, PartialEq)]
    pub(crate) struct Sent {
        pub(crate) method: String,
        pub(crate) url: String,
        pub(crate) headers: HashMap<String, String>,
        pub(crate) body: String,
    }

    /// By a request's path.
    type Paths<T> = Rc<RefCell<HashMap<String, T>>>;

    /// A fake Proton: each path's answers, one after the other, the last one for every later request; any other path has
    /// none. What was asked of it stays in `sent`.
    #[derive(Clone, Default)]
    pub(crate) struct Proton {
        answers: Paths<VecDeque<(u16, String)>>,
        pub(crate) sent: Rc<RefCell<Vec<Sent>>>,
        meanwhile: Paths<Box<dyn Fn()>>,
    }

    impl Proton {
        pub(crate) fn new(answers: &[(&str, &str)]) -> Proton {
            let p = Proton::default();
            answers.iter().for_each(|(path, body)| p.answer(path, 200, body));
            p
        }

        pub(crate) fn answer(&self, path: &str, status: u16, body: &str) {
            self.answers.borrow_mut().entry(path.into()).or_default().push_back((status, body.into()));
        }

        /// Runs `f` while a request for `path` is on its way.
        pub(crate) fn on(&self, path: &str, f: impl Fn() + 'static) {
            self.meanwhile.borrow_mut().insert(path.into(), Box::new(f));
        }

        /// The paths asked for, in order, since the last call.
        pub(crate) fn seen(&self) -> Vec<String> {
            self.sent.take().iter().map(|s| s.url.trim_start_matches(API).to_string()).collect()
        }

        /// Runs `f` with this Proton in the network's place.
        pub(crate) fn serve<T>(&self, f: impl FnOnce() -> T) -> T {
            let me = self.clone();
            let answer = move |a: &fake::Asked| {
                let path = a.url.strip_prefix(API).unwrap_or(a.url).to_string();
                me.sent.borrow_mut().push(Sent {
                    method: a.method.into(),
                    url: a.url.into(),
                    headers: a.headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
                    body: a.body.into(),
                });
                if let Some(f) = me.meanwhile.borrow().get(&path) {
                    f();
                }
                let mut all = me.answers.borrow_mut();
                let queue = all.get_mut(&path).ok_or_else(|| Error::Io(format!("nothing answers {path}")))?;
                Ok(if queue.len() > 1 { queue.pop_front().unwrap() } else { queue[0].clone() })
            };
            fake::reached(answer, f)
        }
    }

    fn login() -> Result<Step> {
        sign_in("someone@example.com", "hunter2")
    }

    fn code_wanted(step: Result<Step>) -> Session {
        match step {
            Ok(Step::NeedCode(s)) => s,
            other => panic!("{other:?}"),
        }
    }

    /// A plain sign-in, and what the session it gives back can do: list servers as this account, nobody else.
    #[test]
    fn a_plain_sign_in_gives_a_session_the_server_list_answers() {
        let p =
            Proton::new(&[("/auth/info", INFO), ("/auth", &accepted()), ("/vpn/v2", PLAN), (LOGICALS, &listed(&[]))]);
        p.serve(|| {
            let Ok(Step::Authorized(session)) = login() else { panic!() };
            assert!(catalogue(&session, false).unwrap().is_empty());
        });
        let sent = p.sent.borrow().clone();
        assert_eq!(
            vec!["POST /auth/info", "POST /auth", "GET /vpn/v2", &format!("GET {LOGICALS}")],
            sent.iter().map(|s| format!("{} {}", s.method, s.url.trim_start_matches(API))).collect::<Vec<_>>()
        );
        assert_eq!("Bearer access-1", sent[3].headers["Authorization"]);
        assert_eq!("uid-1", sent[3].headers["x-pm-uid"]);
    }

    /// The restricted token and session UID accompany the one-time code.
    #[test]
    fn two_factors_give_a_pending_session_and_the_code_completes_it() {
        let p = Proton::new(&[("/auth/info", INFO), ("/auth", &needs_code(1)), ("/auth/2fa", CODE_ACCEPTED)]);
        p.serve(|| {
            let session = code_wanted(login());
            assert!(session.pending && session.uid == "uid-2");
            assert_eq!("access-2", verify_code(&session, " 123456 ").unwrap().token);
        });
        let last = p.sent.borrow()[2].clone();
        assert_eq!(("POST", "uid-2"), (last.method.as_str(), last.headers["x-pm-uid"].as_str()));
        assert_eq!("Bearer restricted", last.headers["Authorization"]);
        assert_eq!(vec!["/auth/info", "/auth", "/auth/2fa"], p.seen());
    }

    /// A turned-down code keeps the pending session as it was, so the next code can be tried on it, and the message is
    /// unbraid's own: neither the code typed nor anything in Proton's reply reaches the screen.
    #[test]
    fn a_code_that_is_turned_down_can_be_tried_again_and_quotes_nothing() {
        let p = Proton::new(&[
            ("/auth/info", INFO),
            ("/auth", &needs_code(1)),
            ("/auth/2fa", r#"{"Code":8002,"Error":"Wrong code 123456 for uid-2, access-2"}"#),
            ("/auth/2fa", r#"{"Code":2028,"Error":"access-2"}"#),
            ("/auth/2fa", CODE_ACCEPTED),
        ]);
        p.serve(|| {
            let session = code_wanted(login());
            let turned_down = |code: &str| {
                let e = verify_code(&session, code).unwrap_err();
                assert_eq!(Some(e.to_string().as_str()), asks_again(&e));
                e.to_string()
            };
            assert_eq!(BAD_CODE, turned_down("123456"));
            assert_eq!(CODE_LATER, turned_down("123457"));
            assert_eq!("access-2", verify_code(&session, "654321").unwrap().token);
        });
        assert!(!p.seen().contains(&"/auth/v4".to_string()));
    }

    /// Proton's human check can't be done here: the user is told where it can, and nothing of the reply is echoed.
    #[test]
    fn a_human_check_says_where_to_finish_it() {
        let p = Proton::new(&[
            ("/auth/info", INFO),
            ("/auth", r#"{"Code":9001,"Error":"human verification required from 203.0.113.9"}"#),
        ]);
        assert_eq!(HUMAN, p.serve(login).unwrap_err().to_string());
        assert_eq!(vec!["/auth/info", "/auth"], p.seen());
    }

    /// A security key is the only factor the account has: say what to add instead of asking for a code it lacks.
    #[test]
    fn a_security_key_is_said_plainly_instead_of_asking_for_a_code() {
        let p = Proton::new(&[("/auth/info", INFO), ("/auth", &needs_code(2)), ("/auth/v4", DONE)]);
        assert_eq!(HARDWARE, p.serve(login).unwrap_err().to_string());
        assert_eq!(vec!["/auth/info", "/auth", "/auth/v4"], p.seen());
    }

    /// A reply whose server proof doesn't match, or that has none, is refused, and the token it offered is never used.
    #[test]
    fn a_server_proof_that_does_not_match_is_refused() {
        for proof in ["c29tZXRoaW5nLWVsc2U=", "", &SERVER_PROOF[1..]] {
            let p = Proton::new(&[("/auth/info", INFO), ("/auth", &signed_in(proof, "vpn"))]);
            assert_eq!(UNVERIFIED, p.serve(login).unwrap_err().to_string());
            assert_eq!(vec!["/auth/info", "/auth"], p.seen());
        }
    }

    /// Proton reports a refused password under a 4xx as well as under a 200: the code is answered, not the status.
    #[test]
    fn a_refusal_under_a_4xx_is_answered_by_its_code() {
        let p = Proton::new(&[("/auth/info", INFO)]);
        p.answer("/auth", 422, r#"{"Code":8002,"Error":"Provided password is incorrect"}"#);
        assert_eq!(CREDENTIALS, p.serve(login).unwrap_err().to_string());
    }

    /// A 4xx that names no code explains nothing: the status is what there is to work with. Too many attempts are said
    /// as such, whatever the reply's code.
    #[test]
    fn a_status_that_names_no_code_stays_a_status() {
        for (status, body) in [(422, "<html>422</html>"), (429, r#"{"Code":2028}"#), (503, r#"{"Code":1000}"#)] {
            let p = Proton::new(&[("/auth/info", INFO)]);
            p.answer("/auth", status, body);
            let e = p.serve(login).unwrap_err();
            assert!(matches!(e, Error::Status { code } if code == status), "{e:?}");
        }
    }

    /// The proof is asked for with exactly what Proton's first reply gave, under the account's own name; what fails there
    /// ends the sign-in, and the password goes nowhere else.
    #[test]
    fn the_proof_is_asked_for_with_the_salt_and_session_proton_sent() {
        let p = Proton::new(&[("/auth/info", INFO), ("/auth", &accepted())]);
        p.serve(login).unwrap();
        let r = PROVED.take().unwrap();
        assert_eq!((4, "someone", &b"hunter2"[..]), (r.version, r.username.as_str(), &r.password[..]));
        assert_eq!(
            ("c2FsdA==", "bW9kdWx1cw==", "c2VydmVy"),
            (r.salt.as_str(), r.modulus.as_str(), r.server_ephemeral.as_str())
        );
        let sent = p.sent.borrow().clone();
        assert!(sent[1].body.contains("srp-1") && sent.iter().all(|s| !format!("{s:?}").contains("hunter2")));
        NO_ENGINE.set(true);
        assert_eq!("no engine", p.serve(login).unwrap_err().to_string());
    }

    /// A reply that lacks something, or has it empty, is unexpected: the engine is never asked. An empty modulus would
    /// end its process.
    #[test]
    fn an_incomplete_first_reply_never_reaches_the_engine() {
        PROVED.take();
        let info: Value = serde_json::from_str(INFO).unwrap();
        for key in ["Version", "Salt", "Modulus", "ServerEphemeral", "SRPSession"] {
            for value in [Value::Null, json!(""), json!(" \n")] {
                if key == "Salt" && !value.is_null() {
                    continue; // the oldest accounts have none
                }
                let p = Proton::new(&[("/auth/info", &with(info.clone(), key, value).to_string())]);
                assert_eq!(UNEXPECTED, p.serve(login).unwrap_err().to_string(), "{key}");
                assert_eq!(vec!["/auth/info"], p.seen());
            }
        }
        assert!(PROVED.take().is_none());
    }

    /// HTTPS at Proton's own host, named honestly as an outside client, and a redirect neither followed nor retried.
    #[test]
    fn requests_are_pinned_https_and_never_follow_a_redirect() {
        let p = Proton::default();
        p.answer("/auth/info", 302, DONE);
        assert!(matches!(p.serve(login), Err(Error::Status { code: 302 })));
        let sent = p.sent.borrow().clone();
        assert_eq!(vec!["https://vpn-api.proton.me/auth/info"], sent.iter().map(|s| &s.url).collect::<Vec<_>>());
        let identity = format!("external-vpn-unbraid@{}", env!("CARGO_PKG_VERSION"));
        assert_eq!((&identity, &identity), (&sent[0].headers["x-pm-appversion"], &sent[0].headers["User-Agent"]));
    }

    /// A reply that isn't Proton's own JSON is answered with a fixed sentence, never with what came back.
    #[test]
    fn a_reply_that_is_not_json_never_quotes_itself() {
        for body in ["<html>502 token access-9</html>", r#"{"AccessToken":"access-9"}"#, "[]", ""] {
            let p = Proton::new(&[("/auth/info", INFO), ("/auth", body)]);
            assert_eq!(UNEXPECTED, p.serve(login).unwrap_err().to_string());
        }
    }

    /// The list keeps one entry per WireGuard peer this plan can reach: Tor and Secure Core hops, offline servers,
    /// private addresses, malformed key rows, gateways and rows with no readable tier or country are all left out, and
    /// each entry's address and key come from the same physical server.
    #[test]
    fn the_catalogue_keeps_only_peers_this_plan_can_reach() {
        let row = |n: i32, tier: i64| {
            let (name, host) = (format!("NL#{n}"), format!("node-nl-{n:02}.protonvpn.net"));
            logical(&name, tier, &[peer(&name, &format!("185.159.157.{n}"), KEY_A, &host)])
        };
        let bad = |key: &str, value: Value| {
            let mut r = row(9, 1);
            r["Servers"][0][key] = value;
            r
        };
        let rotterdam = logical("NL#10", 2, &[peer("NL#10", "185.159.157.10", KEY_B, "node-nl-10.protonvpn.net")]);
        let p = Proton::new(&[
            ("/vpn/v2", r#"{"Code":1000,"VPN":{"MaxTier":2,"MaxConnect":10}}"#),
            (
                LOGICALS,
                &listed(&[
                    row(1, 0),
                    row(1, 0),
                    with(row(2, 2), "Features", 1),
                    with(row(3, 2), "Features", 2),
                    row(4, 3),
                    with(row(5, 1), "Tier", Value::Null),
                    row(5, -1),
                    with(row(6, 1), "Status", 0),
                    with(row(7, 1), "ExitCountry", ""),
                    with(row(7, 1), "ExitCountry", "XX"),
                    with(row(8, 1), "VPNGatewayID", "g-1"),
                    with(row(8, 1), "OrganizationID", "o-1"),
                    bad("Status", 0.into()),
                    bad("EntryIP", "10.2.0.9".into()),
                    bad("EntryIP", "2001:db8::1".into()),
                    bad("X25519PublicKey", "bm90LWEta2V5".into()),
                    bad("Domain", "".into()),
                    with(rotterdam, "City", "Rotterdam"),
                    "not a row".into(),
                ]),
            ),
        ]);
        let entries = p.serve(|| catalogue(&session("1"), false)).unwrap();
        let entry = |name: &str, city: &str, host: &str, ip: &str, key: &str, free: bool| Entry {
            vpn: "wireguard".into(),
            country: Some("Netherlands".into()),
            city: Some(city.into()),
            server_name: Some(name.into()),
            hostname: host.into(),
            wgpubkey: Some(key.into()),
            ips: vec![ip.into()],
            udp: true,
            free,
            load: 12,
            ..Entry::default()
        };
        assert_eq!(
            vec![
                entry("NL#1", "Amsterdam", "node-nl-01.protonvpn.net", "185.159.157.1", KEY_A, true),
                entry("NL#10", "Rotterdam", "node-nl-10.protonvpn.net", "185.159.157.10", KEY_B, false),
            ],
            entries
        );
        assert_eq!(vec!["/vpn/v2", LOGICALS], p.seen(), "the plan's tier comes first, from its own endpoint");
    }

    /// WireGuard's own entry address goes before the server's general one; the United Kingdom has its usual code.
    #[test]
    fn a_wireguard_entry_address_goes_first() {
        let mut row = logical("UK#1", 0, &[peer("UK#1", "185.159.157.1", KEY_A, "node-uk-01.protonvpn.net")]);
        row["ExitCountry"] = "UK".into();
        row["Servers"][0]["EntryPerProtocol"] = json!({ "WireGuardUDP": { "IPv4": "185.159.157.2" } });
        let p = Proton::new(&[("/vpn/v2", PLAN), (LOGICALS, &listed(&[row]))]);
        let all = p.serve(|| catalogue(&session("1"), false)).unwrap();
        assert_eq!((Some("185.159.157.2"), "United Kingdom"), (all[0].ipv4(), all[0].place()));
    }

    /// The free plan is offered tier 0 only, whatever the account's own reply says it may reach.
    #[test]
    fn the_free_plan_is_only_offered_tier_zero_peers() {
        let rows = [
            logical("NL-FREE#1", 0, &[peer("NL-FREE#1", "185.159.157.1", KEY_A, "node-nl-free-01.protonvpn.net")]),
            logical("NL#8", 2, &[peer("NL#8", "185.159.157.10", KEY_B, "node-nl-08.protonvpn.net")]),
        ];
        let p = Proton::new(&[("/vpn/v2", PLAN), (LOGICALS, &listed(&rows))]);
        let all = p.serve(|| catalogue(&session("1"), true)).unwrap();
        assert_eq!(vec![Some("NL-FREE#1".to_string())], all.into_iter().map(|e| e.server_name).collect::<Vec<_>>());
    }

    /// A plan reply that names no tier leaves the list empty rather than guessing which servers are paid.
    #[test]
    fn a_plan_with_no_tier_is_not_guessed() {
        let p = Proton::new(&[("/vpn/v2", r#"{"Code":1000,"VPN":{"MaxConnect":10}}"#)]);
        assert_eq!(UNEXPECTED, p.serve(|| catalogue(&session("1"), false)).unwrap_err().to_string());
        assert_eq!(vec!["/vpn/v2"], p.seen());
    }

    /// A list reply naming a code says only that the list couldn't be read, never what the reply said.
    #[test]
    fn a_refused_list_quotes_nothing_from_the_reply() {
        let p = Proton::new(&[("/vpn/v2", PLAN), (LOGICALS, r#"{"Code":2500,"Error":"session access-1 is not vpn"}"#)]);
        assert_eq!(LIST, p.serve(|| catalogue(&session("1"), false)).unwrap_err().to_string());
    }

    #[test]
    fn a_pending_session_cannot_list_but_can_be_revoked() {
        let p = Proton::new(&[("/auth/v4", DONE)]);
        p.serve(|| {
            assert!(catalogue(&pending(), false).unwrap_err().to_string().contains("two-factor"));
            assert!(renew(&pending()).is_err());
            revoke(&pending());
        });
        assert_eq!("Bearer restricted", p.sent.borrow()[0].headers["Authorization"]);
        assert_eq!(vec!["/auth/v4"], p.seen());
    }

    #[test]
    fn session_renewal_rotates_the_tokens_without_using_a_sign_in_request() {
        let renewed =
            r#"{"Code":1000,"UID":"uid-1","AccessToken":"rotated","RefreshToken":"rotated-refresh","Scopes":["vpn"]}"#;
        let p = Proton::new(&[("/auth/v4/refresh", renewed), ("/auth/v4/refresh", &renewed.replace("uid-1", "uid-9"))]);
        p.serve(|| {
            let new = renew(&session("1")).unwrap();
            assert_eq!(("rotated", "rotated-refresh"), (new.token.as_str(), new.refresh.as_str()));
            assert_eq!(UNEXPECTED, renew(&session("1")).unwrap_err().to_string(), "another account's");
        });
        let first = p.sent.borrow()[0].clone();
        assert_eq!("Bearer access-1", first.headers["Authorization"]);
        assert!(first.body.contains("refresh-1"));
        assert_eq!(vec!["/auth/v4/refresh"; 2], p.seen());
    }

    /// An ended session is refused as an account is, never as a passing failure.
    #[test]
    fn an_ended_session_is_an_auth_error() {
        let p = Proton::default();
        p.answer("/auth/v4/refresh", 422, r#"{"Code":10013}"#);
        p.answer("/vpn/v2", 401, r#"{"Code":401}"#);
        p.serve(|| {
            assert!(matches!(renew(&session("1")), Err(Error::Auth { .. })));
            assert!(matches!(catalogue(&session("1"), false), Err(Error::Auth { .. })));
        });
    }

    /// Only a six-digit code is sent, and the one-time code is never repeated back to the user.
    #[test]
    fn a_code_that_is_not_six_digits_never_reaches_proton() {
        let p = Proton::default();
        for code in ["12ab", "12345", "1234567", "١٢٣٤٥٦"] {
            let e = p.serve(|| verify_code(&pending(), code)).unwrap_err();
            assert_eq!("Enter the 6-digit code from the authenticator app.", e.to_string());
        }
        assert!(p.seen().is_empty());
    }

    /// A session gives back its own token, to its own account, and touches no other session.
    #[test]
    fn revoking_gives_back_that_sessions_own_token() {
        let p = Proton::default();
        p.answer("/auth/v4", 204, "");
        p.serve(|| revoke(&session("1")));
        let s = p.sent.borrow()[0].clone();
        assert_eq!(("DELETE", "https://vpn-api.proton.me/auth/v4"), (s.method.as_str(), s.url.as_str()));
        assert_eq!(("Bearer access-1", "uid-1"), (&*s.headers["Authorization"], &*s.headers["x-pm-uid"]));
    }

    /// An account with no VPN scope keeps no session: the token it was handed is given straight back.
    #[test]
    fn an_account_without_vpn_scope_is_not_kept() {
        let p =
            Proton::new(&[("/auth/info", INFO), ("/auth", &signed_in(SERVER_PROOF, "full mail")), ("/auth/v4", DONE)]);
        assert_eq!(NO_VPN, p.serve(login).unwrap_err().to_string());
        assert_eq!("Bearer access-1", p.sent.borrow()[2].headers["Authorization"]);
        assert_eq!(vec!["/auth/info", "/auth", "/auth/v4"], p.seen());
    }

    /// Nothing prints a session's tokens; its saved form keeps them, for the sealed account.
    #[test]
    fn a_session_never_prints_its_tokens() {
        let shown = format!("{:?} {:?}", session("1"), Step::NeedCode(pending()));
        assert!(!shown.contains("access") && !shown.contains("refresh") && !shown.contains("restricted"), "{shown}");
        let saved = serde_json::to_string(&session("1")).unwrap();
        assert_eq!(session("1"), serde_json::from_str(&saved).unwrap());
    }
}
