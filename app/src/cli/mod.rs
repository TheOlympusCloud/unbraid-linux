//! The command line: what the window does and sets, as commands. The running unbraid carries them out ([`serve`]) on
//! the window's own model, so a change made from either side shows in the other at once; this side parses, reads
//! secrets from stdin or a file (never from the command line, where other users' `ps` can see them), starts unbraid in
//! the background when none runs, and prints the answer as text or JSON with an exit code scripts can test.

mod app;
mod backup;
pub mod connection;
mod consent;
mod dns;
mod favorite;
mod home;
mod locations;
mod netbird;
mod place;
mod profile;
mod provider;
mod recovery;
mod report;
mod route;
pub mod serve;
mod server;
mod settings;
mod sign_out_all;
mod speed_test;
mod stats;
mod tailscale;
mod website;

pub use app::AppCmd;
pub use backup::{BackupArgs, RestoreArgs};
pub use consent::{APPS_DISCLOSURE, ConsentCmd, VPN_DISCLOSURE};
pub use dns::{DnsCmd, NamesCmd, Tunnel};
pub use favorite::FavoriteCmd;
pub use home::HomeCmd;
pub use locations::LocationsArgs;
pub use netbird::NetbirdCmd;
pub use place::Place;
pub use profile::{ProfileArgs, ProfileCmd};
pub use provider::ProviderCmd;
pub use recovery::RecoveryCmd;
pub use route::{Protection, RouteCmd};
pub use server::ServerCmd;
pub use settings::{SettingsCmd, Theme};
pub use speed_test::SpeedTestArgs;
pub use stats::StatsCmd;
pub use tailscale::TailscaleCmd;
pub use website::WebsiteCmd;

use crate::instance::{self, Args as Start};
use crate::ui::importer;
use crate::{APP, providers, site_import};
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Exit codes, as `--help` lists them.
pub const OK: i32 = 0;
pub const FAILED: i32 = 1;
pub const USAGE: i32 = 2;
pub const NOT_RUNNING: i32 = 3;
pub const ASK: i32 = 4;
pub const NOT_FOUND: i32 = 5;

const GLOBAL: &str = "Options for every command";

const AFTER_HELP: &str = "\
Commands other than show, status, disconnect and quit start unbraid in the background when it isn't running (it needs
your desktop session). Secrets are read from stdin or a file, never from the command line.

Exit codes:
  0  done
  1  it couldn't be done (the message says why)
  2  the command line is wrong
  3  unbraid isn't running and wasn't started (--no-start), or couldn't start
  4  it needs your answer first: a provider's connection limit (--over-limit), a sign-in question, a weak cipher
     or server (--accept-weak), a server that isn't as the backup kept it (--accept-changes), a consent (unbraid
     consent), a confirmation (--yes) or settings it can't open (unbraid recovery)
  5  no such route, app, website, profile, provider, server, place or device";

#[derive(Parser, Debug)]
#[command(
    name = "unbraid",
    version = crate::VERSION_NAME,
    about = "Every app its own route. Without a command, opens the window (or brings it to the front).",
    after_help = AFTER_HELP,
    max_term_width = 100
)]
pub struct Cli {
    /// Start without a window (for starting at login); with --connect, connect too
    #[arg(long)]
    pub background: bool,
    /// Connect once started
    #[arg(long)]
    pub connect: bool,
    /// Start with no window at all, even without a tray (how commands start unbraid)
    #[arg(long, hide = true)]
    pub hidden: bool,
    /// Print the answer as JSON
    #[arg(long, global = true, help_heading = GLOBAL)]
    pub json: bool,
    /// Don't start unbraid when it isn't running: exit with code 3 instead
    #[arg(long, global = true, help_heading = GLOBAL)]
    pub no_start: bool,
    /// Show or change this saved profile rather than the one in use (route, app and website commands)
    #[arg(long, global = true, value_name = "NAME", help_heading = GLOBAL)]
    pub profile: Option<String>,
    /// When a change would take a provider over its connection limit: apply it anyway, or put both routes on the
    /// server one of them already uses
    #[arg(long, global = true, value_enum, value_name = "ANSWER", help_heading = GLOBAL)]
    pub over_limit: Option<OverLimit>,
    #[command(subcommand)]
    pub cmd: Option<Cmd>,
}

#[derive(ValueEnum, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum OverLimit {
    Apply,
    Share,
}

#[derive(ValueEnum, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Switch {
    On,
    Off,
}

impl Switch {
    pub fn on(self) -> bool {
        self == Switch::On
    }
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
}

/// What the running unbraid is asked: the command, and the options every command takes.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Request {
    pub cmd: Cmd,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub over_limit: Option<OverLimit>,
}

/// Its answer: an exit code, the text a person reads, and the same as data for `--json`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Reply {
    pub code: i32,
    pub text: String,
    #[serde(default)]
    pub data: Value,
}

impl Reply {
    pub fn ok(text: impl Into<String>) -> Reply {
        Reply { code: OK, text: text.into(), data: Value::Null }
    }

    pub fn fail(code: i32, text: impl Into<String>) -> Reply {
        Reply { code, text: text.into(), data: Value::Null }
    }

    pub fn with(self, data: Value) -> Reply {
        Reply { data, ..self }
    }
}

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum Cmd {
    /// Open the window, or bring it to the front
    Show,
    /// Connect (resumes a pause too)
    Connect {
        /// Wait until connected, or until it fails (60 s at most)
        #[arg(long)]
        wait: bool,
    },
    /// End the connection
    Disconnect,
    /// Pause for 5 to 60 minutes (15 by default; 0 = until resumed with connect)
    Pause {
        #[arg(allow_negative_numbers = true)]
        minutes: Option<String>,
    },
    /// The connection: on, off, connecting or paused, what runs and the last error
    Status,
    /// Disconnect and close unbraid
    Quit,
    /// Saved profiles: each its own default route and app exceptions. With only a NAME, opens Routes on it in the window
    Profile(ProfileArgs),
    /// Routes: where apps exit, and the domains and networks each carries
    #[command(subcommand)]
    Route(RouteCmd),
    /// Apps and the route each takes
    #[command(subcommand)]
    App(AppCmd),
    /// Websites with a route of their own, whichever app opens them
    #[command(subcommand)]
    Website(WebsiteCmd),
    /// A provider's countries, cities and servers to route through
    Locations(LocationsArgs),
    /// Favourite places, listed first in the window's picker
    #[command(subcommand)]
    Favorite(FavoriteCmd),
    /// VPN providers: sign in and out, and each provider's settings
    #[command(subcommand)]
    Provider(ProviderCmd),
    /// Your own servers: WireGuard, OpenVPN, Shadowsocks, FortiGate SSL VPN and SOCKS5 proxies
    #[command(subcommand)]
    Server(ServerCmd),
    /// Tailscale: your tailnet, its devices and exit nodes, home subnets, and sending and receiving files
    #[command(subcommand)]
    Tailscale(TailscaleCmd),
    /// NetBird: signing in to your NetBird network, its devices, and the names its server may answer (experimental)
    #[command(subcommand)]
    Netbird(NetbirdCmd),
    /// Your home network through your router's own WireGuard
    #[command(subcommand)]
    Home(HomeCmd),
    /// Protection: unbraid's DNS filter, where it applies, and local names
    #[command(subcommand)]
    Dns(DnsCmd),
    /// The local network, starting at login, the tray, the window, the theme and checking for updates
    #[command(subcommand)]
    Settings(SettingsCmd),
    /// Statistics, recorded only on this computer
    #[command(subcommand)]
    Stats(StatsCmd),
    /// Measure an exit's speed with M-Lab's servers
    SpeedTest(SpeedTestArgs),
    /// What unbraid asks you to agree to before it starts, and reads your apps
    #[command(subcommand)]
    Consent(ConsentCmd),
    /// Print a report to paste into a bug report: no keys, accounts, addresses or app names
    Report,
    /// Sign out of every provider, Tailscale and NetBird, and forget your own servers' routes: back to the first run
    SignOutAll {
        /// Yes, sign out of everything
        #[arg(long)]
        yes: bool,
    },
    /// Save your setup to a new file locked with a passphrase, read from stdin (its first line)
    ///
    /// It holds your routes, app and website choices, favourites, profiles, own servers and settings. Provider sign-ins
    /// and your Tailscale and NetBird sign-ins are never in it.
    Backup(BackupArgs),
    /// Replace your setup with the one in a backup file; its passphrase is read from stdin (its first line)
    ///
    /// Without --yes it says what would change. Apps that aren't installed here keep their route for 30 days.
    Restore(RestoreArgs),
    /// When unbraid can't open your saved settings: try again, or start fresh
    #[command(subcommand)]
    Recovery(RecoveryCmd),
    /// Print a shell's completion script
    #[serde(skip)]
    Completions { shell: Shell },
    /// Print the manual page (roff), or write one page per command into DIR (unbraid.1, unbraid-route-add.1, ...)
    #[serde(skip)]
    Man { dir: Option<PathBuf> },
}

/// A secret, from stdin or a file.
#[derive(Args, Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Secret {
    /// Read the password from stdin (its first line)
    #[arg(long, conflicts_with = "password_file")]
    #[serde(skip)]
    pub password_stdin: bool,
    /// Read the password from this file (its first line)
    #[arg(long, value_name = "FILE")]
    #[serde(skip)]
    pub password_file: Option<PathBuf>,
    #[arg(skip)]
    pub password: Option<String>,
}

/// The command line as typed (clap exits on --help, --version and mistakes).
pub fn parse() -> Cli {
    Cli::parse()
}

impl Cli {
    /// What a start without a command does: the window's start options, and its line for a running unbraid.
    pub fn start(&self) -> Option<Start> {
        let command = match &self.cmd {
            None if self.background => String::new(),
            None => "show".into(),
            Some(Cmd::Show) => "show".into(),
            Some(Cmd::Profile(ProfileArgs { name: Some(n), cmd: None })) => format!("profile {n}"),
            _ => return None,
        };
        Some(Start { command, background: self.background, connect: self.connect, hidden: self.hidden })
    }
}

/// Runs a command for the running unbraid (starting one when needed): its exit code. None: this process is the start
/// (no command, `show`, or `profile NAME`) and none runs, so it becomes unbraid.
pub fn run(cli: Cli, socket: &Path) -> Option<i32> {
    if let Some(start) = cli.start() {
        let line = if start.command.is_empty() { "ping" } else { start.command.as_str() };
        let answer = instance::send(socket, line)?;
        if answer.starts_with("error") {
            eprintln!("{answer}");
            return Some(FAILED);
        }
        if !answer.is_empty() && answer != "ok" {
            println!("{answer}");
        }
        return Some(OK);
    }
    let json = cli.json;
    let Some(cmd) = cli.cmd else { return Some(OK) };
    let request = match read_secrets(cmd) {
        Ok(cmd) => Request { cmd, profile: cli.profile, over_limit: cli.over_limit },
        Err(e) => return Some(print(&Reply::fail(USAGE, e), json)),
    };
    Some(print(&ask(socket, &request, cli.no_start), json))
}

/// Commands that never need unbraid, nor its folders: completions and the manual.
pub fn offline(cli: &Cli) -> Option<i32> {
    let mut out = std::io::stdout();
    match cli.cmd.as_ref()? {
        Cmd::Completions { shell } => {
            let shell = match shell {
                Shell::Bash => clap_complete::Shell::Bash,
                Shell::Zsh => clap_complete::Shell::Zsh,
                Shell::Fish => clap_complete::Shell::Fish,
            };
            clap_complete::generate(shell, &mut Cli::command(), APP, &mut out);
            Some(OK)
        }
        Cmd::Man { dir } => {
            let made = match dir {
                Some(d) => clap_mangen::generate_to(Cli::command(), d),
                None => clap_mangen::Man::new(Cli::command()).render(&mut out),
            };
            Some(match made {
                Ok(()) => OK,
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => OK,
                Err(e) => {
                    eprintln!("{APP}: {e}");
                    FAILED
                }
            })
        }
        _ => None,
    }
}

/// The answer of the running unbraid, started in the background first when none runs and the command needs it.
fn ask(socket: &Path, request: &Request, no_start: bool) -> Reply {
    let line = match serde_json::to_string(request) {
        Ok(l) => l,
        Err(e) => return Reply::fail(FAILED, e.to_string()),
    };
    if let Some(answer) = instance::send(socket, &line) {
        // Quitting may end the process before its answer is written.
        return if answer.is_empty() && request.cmd == Cmd::Quit { Reply::ok("") } else { read_reply(&answer) };
    }
    match &request.cmd {
        Cmd::Status => return connection::off(),
        Cmd::Disconnect | Cmd::Pause { .. } | Cmd::Quit => return Reply::ok(format!("{APP} isn't running")),
        _ if no_start => return Reply::fail(NOT_RUNNING, format!("{APP} isn't running")),
        _ => {}
    }
    if let Err(e) = start_background(socket) {
        return Reply::fail(NOT_RUNNING, e);
    }
    instance::send(socket, &line).map_or_else(|| Reply::fail(NOT_RUNNING, format!("{APP} stopped")), |a| read_reply(&a))
}

fn read_reply(answer: &str) -> Reply {
    serde_json::from_str(answer).unwrap_or_else(|_| Reply::fail(FAILED, format!("{APP} answered: {answer}")))
}

/// How long a start in the background may take to answer.
const START_WAIT: Duration = Duration::from_secs(20);

/// Starts this program again as unbraid in the background, with no window, on its own (it outlives this command),
/// and waits for it to answer.
fn start_background(socket: &Path) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    let exe = std::env::current_exe().map_err(|e| format!("couldn't start {APP}: {e}"))?;
    let mut child = Command::new(exe)
        .args(["--background", "--hidden"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|e| format!("couldn't start {APP}: {e}"))?;
    let end = Instant::now() + START_WAIT;
    while Instant::now() < end {
        if instance::send(socket, "ping").is_some() {
            return Ok(());
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!("{APP} couldn't start ({status}); it needs your desktop session"));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // It answers once its settings are open, and the key to them is usually in the keyring.
    Err(format!(
        "{APP} didn't start within {} s. Your desktop's keyring may be waiting to be unlocked: unlock it, then try again",
        START_WAIT.as_secs()
    ))
}

/// Prints `r` as text (errors to stderr) or as JSON, and gives its exit code.
fn print(r: &Reply, json: bool) -> i32 {
    if json {
        let out = serde_json::json!({ "ok": r.code == OK, "code": r.code, "message": r.text, "data": r.data });
        println!("{out}");
    } else if r.code == OK {
        if !r.text.is_empty() {
            println!("{}", r.text);
        }
    } else {
        eprintln!("{APP}: {}", r.text);
    }
    r.code
}

/// The first line of `text`, as a password file or a piped password ends.
fn first_line(text: &str) -> String {
    text.lines().next().unwrap_or("").to_string()
}

/// What is piped in. Never typed at a terminal, which would show it on the screen.
fn stdin_text() -> Result<String, String> {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() {
        return Err("pipe the secret in, or give it in a file: typed here, it would show on the screen".into());
    }
    let mut s = String::new();
    std::io::stdin().read_to_string(&mut s).map_err(|e| format!("couldn't read stdin: {e}"))?;
    Ok(s)
}

fn file_text(path: &Path) -> Result<String, String> {
    importer::read_capped(path).ok_or_else(|| format!("couldn't read {}: {}", path.display(), importer::UNREADABLE))
}

/// A path as the running unbraid can find it: it has its own working folder.
fn absolute(path: &Path) -> Result<PathBuf, String> {
    std::path::absolute(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn pair(s: &str) -> Result<(String, String), String> {
    s.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())).ok_or_else(|| format!("{s}: use KEY=VALUE"))
}

impl Secret {
    fn read(&mut self, what: &str) -> Result<(), String> {
        self.password = match (&self.password_file, self.password_stdin) {
            (Some(f), _) => Some(first_line(&file_text(f)?)),
            (None, true) => Some(first_line(&stdin_text()?)),
            (None, false) => None,
        };
        if self.password.as_deref() == Some("") {
            return Err(format!("the {what} is empty"));
        }
        Ok(())
    }
}

/// `cmd` with what it reads from files and stdin read in, paths made absolute, and a secret given on the command line
/// refused.
fn read_secrets(mut cmd: Cmd) -> Result<Cmd, String> {
    match &mut cmd {
        Cmd::Provider(ProviderCmd::SignIn { provider, fields, files, stdin, qr, input, .. }) => {
            *input = provider::sign_in_input(provider, fields, files, stdin.as_deref(), qr)?;
        }
        Cmd::Server(ServerCmd::Import { file, secret, text, file_name, .. }) => {
            *text = file_text(file)?;
            *file_name = importer::file_name(file);
            secret.read("password")?;
        }
        Cmd::Server(ServerCmd::Shadowsocks { key_file, key, .. }) => {
            *key = first_line(&match key_file {
                Some(f) => file_text(f)?,
                None => stdin_text()?,
            })
            .trim()
            .to_string();
            if key.is_empty() {
                return Err("give the ss:// key on stdin or with --key-file".into());
            }
        }
        Cmd::Server(ServerCmd::Fortigate { secret, .. }) => {
            secret.read("password")?;
            if secret.password.is_none() {
                return Err("give the password with --password-stdin or --password-file".into());
            }
        }
        Cmd::Server(
            ServerCmd::AddProxy { username, secret, program, .. }
            | ServerCmd::SetProxy { username, secret, program, .. },
        ) => {
            secret.read("password")?;
            if let Some(p) = program.as_mut().filter(|p| p.contains('/')) {
                *p = absolute(Path::new(p))?.to_string_lossy().into_owned();
            }
            if username.as_ref().is_some_and(|u| !u.is_empty()) && secret.password.is_none() {
                return Err("give the password with --password-stdin or --password-file".into());
            }
        }
        Cmd::Tailscale(TailscaleCmd::Server { auth_key_stdin, auth_key_file, auth_key, .. }) => {
            *auth_key = match (auth_key_file, *auth_key_stdin) {
                (Some(f), _) => Some(first_line(&file_text(f)?).trim().to_string()),
                (None, true) => Some(first_line(&stdin_text()?).trim().to_string()),
                (None, false) => None,
            }
            .filter(|k| !k.is_empty());
        }
        Cmd::Netbird(NetbirdCmd::SignIn { setup_key_stdin, setup_key_file, setup_key, .. }) => {
            let text = match (setup_key_file, *setup_key_stdin) {
                (Some(f), _) => file_text(f)?,
                (None, true) => stdin_text()?,
                (None, false) => return Ok(cmd),
            };
            // Never a browser sign-in in place of a key that is missing.
            *setup_key = Some(first_line(&text).trim().to_string()).filter(|k| !k.is_empty());
            if setup_key.is_none() {
                return Err("the setup key is empty".into());
            }
        }
        Cmd::Tailscale(TailscaleCmd::Send { files, .. }) => {
            for f in files.iter_mut() {
                *f = absolute(f)?;
                if !f.is_file() {
                    return Err(format!("{}: no such file", f.display()));
                }
            }
        }
        Cmd::Backup(BackupArgs { file, passphrase, .. }) | Cmd::Restore(RestoreArgs { file, passphrase, .. }) => {
            *file = absolute(file)?;
            *passphrase = first_line(&stdin_text()?);
            if passphrase.is_empty() {
                return Err("give the passphrase on stdin".into());
            }
        }
        Cmd::Home(HomeCmd::Import { file, text }) => *text = file_text(file)?,
        Cmd::Website(WebsiteCmd::Import { file, text }) => {
            *text = importer::read_up_to(file, site_import::CAP)
                .ok_or_else(|| format!("couldn't read {}, or it is over 512 KB", file.display()))?;
        }
        Cmd::App(AppCmd::AddProgram { file }) => *file = absolute(file)?,
        _ => {}
    }
    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("unbraid").chain(args.iter().copied())).unwrap()
    }

    #[test]
    fn the_definitions_hold_together() {
        Cli::command().debug_assert();
    }

    /// What started the window before still does: no command, --background (with --connect), show and profile NAME.
    #[test]
    fn starts_read_as_before() {
        assert_eq!("show", cli(&[]).start().unwrap().command);
        let b = cli(&["--background", "--connect"]).start().unwrap();
        assert!(b.background && b.connect && b.command.is_empty());
        assert_eq!("profile Work", cli(&["profile", "Work"]).start().unwrap().command);
        assert!(cli(&["profile", "list"]).start().is_none());
        assert!(cli(&["connect"]).start().is_none());
        assert!(cli(&["--background", "--hidden"]).start().unwrap().hidden);
    }

    #[test]
    fn options_every_command_takes() {
        let c = cli(&[
            "route",
            "add",
            "--provider",
            "mullvad",
            "--country",
            "se",
            "--profile",
            "Work",
            "--over-limit",
            "share",
            "--json",
        ]);
        assert!(c.json);
        assert_eq!(Some("Work".into()), c.profile);
        assert_eq!(Some(OverLimit::Share), c.over_limit);
        let Some(Cmd::Route(RouteCmd::Add { place, default: false })) = c.cmd else { panic!() };
        assert_eq!((Some("mullvad".into()), Some("se".into())), (place.provider, place.country));
        assert!(
            Cli::try_parse_from(["unbraid", "route", "add", "--country", "se"]).is_err(),
            "a country needs its provider"
        );
        assert!(Cli::try_parse_from(["unbraid", "app", "set", "firefox"]).is_err(), "a route or a place");
        assert!(cli(&["profile", "move", "Work", "-1"]).cmd.is_some());
    }

    /// A proxy's password is read from a file or stdin, never typed on the command line, and is asked for with a username.
    #[test]
    fn a_proxys_password_is_read_from_a_file() {
        let read = |args: &[&str]| {
            read_secrets(cli(&[&["server", "add-proxy", "--port", "1080"], args].concat()).cmd.unwrap())
        };
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(&file, "s5pw\nmore").unwrap();
        let file = file.path().to_str().unwrap();
        let Ok(Cmd::Server(ServerCmd::AddProxy { secret, .. })) = read(&["--username", "ana", "--password-file", file])
        else {
            panic!()
        };
        assert_eq!(Some("s5pw"), secret.password.as_deref());
        assert!(read(&["--username", "ana"]).is_err_and(|e| e.contains("--password-stdin")));
        assert!(read(&[]).is_ok(), "no login");
        assert!(Cli::try_parse_from(["unbraid", "server", "add-proxy", "--port", "70000"]).is_err());
    }

    /// A NetBird setup key comes from a file or stdin only. An empty one is a mistake, never a sign-in with a browser.
    #[test]
    fn a_setup_key_is_read_from_a_file() {
        let read = |args: &[&str]| read_secrets(cli(&[&["netbird", "sign-in"], args].concat()).cmd.unwrap());
        let file = tempfile::NamedTempFile::new().unwrap();
        let path = file.path().to_str().unwrap();
        assert!(read(&["--setup-key-file", path]).is_err_and(|e| e.contains("empty")));
        std::fs::write(&file, " KEY-1 \nmore").unwrap();
        let key = |cmd| match cmd {
            Ok(Cmd::Netbird(NetbirdCmd::SignIn { setup_key, .. })) => setup_key,
            _ => panic!(),
        };
        assert_eq!(Some("KEY-1".into()), key(read(&["--server", "https://nb.example.org", "--setup-key-file", path])));
        assert_eq!(None, key(read(&["--direct"])));
        for wrong in [&["--setup-key", "KEY-1"][..], &["--cancel", "--direct"], &["--direct", "--setup-key-file", path]]
        {
            assert!(Cli::try_parse_from([&["unbraid", "netbird", "sign-in"], wrong].concat()).is_err(), "{wrong:?}");
        }
    }

    /// The request crosses the socket as JSON and comes back the same, secrets read in included; what only this side
    /// needs (the files they came from) stays here.
    #[test]
    fn requests_cross_the_socket_whole() {
        let mut secret = Secret { password_stdin: true, ..Secret::default() };
        secret.password = Some("pw".into());
        let r = Request {
            cmd: Cmd::Server(ServerCmd::Fortigate {
                gateway: "vpn.example.com".into(),
                username: "me".into(),
                secret,
                realm: None,
                trusted_certs: vec![],
                name: None,
                accept_changes: false,
                server: None,
            }),
            profile: Some("Work".into()),
            over_limit: None,
        };
        let back: Request = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        let Cmd::Server(ServerCmd::Fortigate { secret, .. }) = &back.cmd else { panic!() };
        assert_eq!((Some("pw"), false), (secret.password.as_deref(), secret.password_stdin));
        assert_eq!(Some("Work".into()), back.profile);
    }
}
