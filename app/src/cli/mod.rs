//! The command line: what the window does and sets, as commands. The running unbraid carries them out ([`serve`]) on
//! the window's own model, so a change made from either side shows in the other at once; this side parses, reads
//! secrets from stdin or a file (never from the command line, where other users' `ps` can see them), starts unbraid in
//! the background when none runs, and prints the answer as text or JSON with an exit code scripts can test.

pub mod serve;

use crate::instance::{self, Args as Start};
use crate::ui::importer;
use crate::{APP, providers};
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
     (--accept-weak), a consent (unbraid consent) or a confirmation (--yes)
  5  no such route, app, profile, provider, server, place or device";

#[derive(Parser, Debug)]
#[command(
    name = "unbraid",
    version = crate::VERSION_NAME,
    about = "Every app its own VPN exit. Without a command, opens the window (or brings it to the front).",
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
    /// Show or change this saved profile rather than the one in use (route and app commands)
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

#[derive(ValueEnum, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Theme {
    System,
    Dark,
    Light,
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
    /// A provider's countries, cities and servers to route through
    Locations(LocationsArgs),
    /// Favourite places, listed first in the window's picker
    #[command(subcommand)]
    Favorite(FavoriteCmd),
    /// VPN providers: sign in and out, and each provider's settings
    #[command(subcommand)]
    Provider(ProviderCmd),
    /// Your own servers: WireGuard, OpenVPN, Shadowsocks and FortiGate SSL VPN
    #[command(subcommand)]
    Server(ServerCmd),
    /// Tailscale: your tailnet, its exit nodes, home subnets and sending files
    #[command(subcommand)]
    Tailscale(TailscaleCmd),
    /// Your home network through your router's own WireGuard
    #[command(subcommand)]
    Home(HomeCmd),
    /// Protection: unbraid's DNS filter and where it applies
    #[command(subcommand)]
    Dns(DnsCmd),
    /// The local network, starting at login, the tray, the window and the theme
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
    /// Sign out of every provider and Tailscale, and forget your own servers' routes: back to the first run
    SignOutAll {
        /// Yes, sign out of everything
        #[arg(long)]
        yes: bool,
    },
    /// Print a shell's completion script
    #[serde(skip)]
    Completions { shell: Shell },
    /// Print the manual page (roff), or write one page per command into DIR (unbraid.1, unbraid-route-add.1, ...)
    #[serde(skip)]
    Man { dir: Option<PathBuf> },
}

#[derive(Args, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[command(args_conflicts_with_subcommands = true)]
pub struct ProfileArgs {
    /// Open Routes on this saved profile in the window; Use there switches to it
    pub name: Option<String>,
    #[command(subcommand)]
    pub cmd: Option<ProfileCmd>,
}

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum ProfileCmd {
    /// The saved profiles, the one in use marked
    List,
    /// Switch to a profile: its routes connect
    Use { name: String },
    /// Save a new profile: a copy of the setup in use, or empty
    New {
        name: String,
        /// Start with no routes or exceptions (give it a default route before using it)
        #[arg(long)]
        empty: bool,
    },
    /// Rename a profile
    Rename { name: String, new_name: String },
    /// Forget a profile (its routes stay for the others)
    Remove { name: String },
    /// Move a profile up (negative) or down the list
    Move {
        name: String,
        #[arg(allow_negative_numbers = true)]
        by: i32,
    },
}

/// Where a route exits: a provider's place, one of your own servers, or a Tailscale exit node.
#[derive(Args, Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Place {
    /// A provider (unbraid provider list): its fastest server, or the place the options below name
    #[arg(long, value_name = "PROVIDER", conflicts_with_all = ["own", "tailscale_exit"])]
    pub provider: Option<String>,
    /// The provider's country, by code or name (unbraid locations PROVIDER)
    #[arg(long, requires = "provider")]
    pub country: Option<String>,
    /// A city in that country
    #[arg(long, requires = "country")]
    pub city: Option<String>,
    /// One server there, by name (unbraid locations PROVIDER --country C --servers)
    #[arg(long, requires = "country")]
    pub server: Option<String>,
    /// NordVPN's server type: p2p, dedicated-ip, double-vpn or onion
    #[arg(long, requires = "provider")]
    pub group: Option<String>,
    /// NordVPN's protocol: nordlynx (the default), openvpn-udp or openvpn-tcp
    #[arg(long, requires = "provider")]
    pub protocol: Option<String>,
    /// One of your own servers, by id or name (unbraid server list)
    #[arg(long, value_name = "SERVER", conflicts_with = "tailscale_exit")]
    pub own: Option<String>,
    /// A Tailscale exit node, by name or tailnet address (unbraid tailscale exit-nodes)
    #[arg(long, value_name = "NODE")]
    pub tailscale_exit: Option<String>,
}

impl Place {
    pub fn given(&self) -> bool {
        self.provider.is_some() || self.own.is_some() || self.tailscale_exit.is_some()
    }
}

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum RouteCmd {
    /// The routes, the default marked, with their apps and domains and networks
    List,
    /// Add a route (or reuse the one already exiting there)
    Add {
        #[command(flatten)]
        place: Place,
        /// Make it the default route
        #[arg(long)]
        default: bool,
    },
    /// Point a route at another place
    Set {
        /// The route: its id, its name, or "default"
        route: String,
        #[command(flatten)]
        place: Place,
    },
    /// Make a route the default, the one every app without an exception takes; "direct" for none
    Default { route: String },
    /// Rename a route on one of your own servers
    Rename { route: String, name: String },
    /// Show or set the domains and networks a route carries for every app
    Destinations {
        route: String,
        /// Domains (with the names under them) and IPv4 networks of /8 or narrower, commas or spaces between them
        #[arg(long, conflicts_with = "clear")]
        set: Option<String>,
        /// Carry none
        #[arg(long)]
        clear: bool,
        /// Look the domains up with this VPN's own DNS, even while unbraid's filter is on VPN routes
        #[arg(long)]
        vpn_dns: Option<Switch>,
    },
    /// unbraid's DNS filter on this route: on, off, or as its provider's page says
    Protection { route: String, setting: Protection },
    /// Remove a route: its apps follow the default
    Remove { route: String },
    /// Take a route out of the profile given with --profile (it stays for the others)
    Drop { route: String },
}

#[derive(ValueEnum, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Protection {
    On,
    Off,
    Provider,
}

// Parsed once per run: a variant's size doesn't matter.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum AppCmd {
    /// The installed apps and the route each takes (after unbraid consent apps)
    List {
        /// System apps too
        #[arg(long)]
        all: bool,
    },
    /// Give an app a route ("default" to follow the default, "direct" to skip the VPN), or a new route at a place
    Set {
        /// The app: its key (unbraid app list) or name
        app: String,
        /// The route: its id or name, "default" or "direct"
        #[arg(required_unless_present_any = ["provider", "own", "tailscale_exit"])]
        route: Option<String>,
        #[command(flatten)]
        place: Place,
    },
    /// Add a program without a desktop entry (a command-line tool, a game) by its file
    AddProgram { file: PathBuf },
    /// For an app set to Direct: whether its lookups go through unbraid's DNS filter
    Filter { app: String, switch: Switch },
}

#[derive(Args, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct LocationsArgs {
    /// The provider (unbraid provider list)
    pub provider: String,
    /// Only this country, with its cities
    #[arg(long)]
    pub country: Option<String>,
    /// The country's servers too, least loaded first (asks the provider)
    #[arg(long, requires = "country")]
    pub servers: bool,
    /// NordVPN: only countries with this server type (p2p, dedicated-ip, double-vpn, onion)
    #[arg(long)]
    pub group: Option<String>,
    /// Read the provider's list again first
    #[arg(long)]
    pub refresh: bool,
}

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum FavoriteCmd {
    List,
    Add {
        #[command(flatten)]
        place: Place,
    },
    Remove {
        #[command(flatten)]
        place: Place,
    },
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

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderCmd {
    /// Every provider, the ones signed in marked, and what each sign-in asks for
    List,
    /// A provider's sign-in fields, settings, device slot, plan and connection limit
    Show { provider: String },
    /// Sign in. Fields that aren't secret: --field KEY=VALUE; secret ones from --stdin KEY or --field-file KEY=FILE
    SignIn {
        provider: String,
        /// A field that isn't secret, as KEY=VALUE (unbraid provider show PROVIDER lists the keys)
        #[arg(long = "field", value_name = "KEY=VALUE")]
        fields: Vec<String>,
        /// A field read from this file: a secret, or a whole config file
        #[arg(long = "field-file", value_name = "KEY=FILE")]
        files: Vec<String>,
        /// The field read from stdin (all of it, a final line break dropped)
        #[arg(long = "stdin", value_name = "KEY")]
        stdin: Option<String>,
        /// A field read from a QR code in this picture
        #[arg(long = "field-qr", value_name = "KEY=PICTURE")]
        qr: Vec<String>,
        #[arg(skip)]
        input: Vec<(String, String)>,
    },
    /// Sign out of a provider: its routes' apps wait until you sign in again or move them
    SignOut { provider: String },
    /// Change one of a provider's settings (unbraid provider show PROVIDER lists them), or its connection limit ("limit")
    Set { provider: String, key: String, value: String },
    /// Read a provider's countries and servers again
    Refresh { provider: String },
}

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum ServerCmd {
    /// Your own servers
    List,
    /// Save a server from a WireGuard, OpenVPN or openfortivpn config file
    Import {
        file: PathBuf,
        /// What to call it (the file's name by default)
        #[arg(long)]
        name: Option<String>,
        /// The login, for an OpenVPN config that asks for one, or to replace an openfortivpn config's
        #[arg(long)]
        username: Option<String>,
        #[command(flatten)]
        secret: Secret,
        /// Import it although its cipher is weak
        #[arg(long)]
        accept_weak: bool,
        #[arg(skip)]
        text: String,
        #[arg(skip)]
        file_name: String,
    },
    /// Save a Shadowsocks server from its ss:// key, read from stdin or a file
    Shadowsocks {
        /// Read the key from this file (else from stdin)
        #[arg(long, value_name = "FILE")]
        #[serde(skip)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        name: Option<String>,
        /// Import it although its cipher is weak
        #[arg(long)]
        accept_weak: bool,
        #[arg(skip)]
        key: String,
    },
    /// Save a FortiGate SSL VPN gateway (the work VPN FortiClient and openfortivpn connect to)
    Fortigate {
        /// The gateway: host, host:port or https:// address
        #[arg(long)]
        gateway: String,
        #[arg(long)]
        username: String,
        #[command(flatten)]
        secret: Secret,
        #[arg(long)]
        realm: Option<String>,
        /// The SHA-256 of a certificate to trust, as openfortivpn's trusted-cert takes it (repeatable)
        #[arg(long = "trusted-cert", value_name = "SHA256")]
        trusted_certs: Vec<String>,
        #[arg(long)]
        name: Option<String>,
    },
    /// Rename a server and every route on it
    Rename { server: String, name: String },
    /// Remove a server and the routes on it: their apps follow the default
    Remove { server: String },
}

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum TailscaleCmd {
    /// Whether unbraid reaches your tailnet, and what the tailnet says
    Status,
    /// Reach your tailnet from every app
    On,
    /// Stop reaching your tailnet
    Off,
    /// The address to open in a browser to sign this computer in to the tailnet
    Login,
    /// Skip VPN providers: Tailscale only
    Only,
    /// Use a self-hosted control server (Headscale), and an auth key read from stdin or a file
    Server {
        /// The control server's https:// address; "default" for Tailscale's own
        #[arg(long)]
        url: Option<String>,
        /// Read an auth key from stdin (signs in without a browser)
        #[arg(long, conflicts_with = "auth_key_file")]
        #[serde(skip)]
        auth_key_stdin: bool,
        #[arg(long, value_name = "FILE")]
        #[serde(skip)]
        auth_key_file: Option<PathBuf>,
        #[arg(skip)]
        auth_key: Option<String>,
    },
    /// Sign this computer out of its tailnet; Tailscale exit routes go
    SignOut,
    /// Show or set the home subnets (private ranges) and domains reached through Tailscale
    Subnets {
        /// Subnets and domains, commas or spaces between them
        #[arg(long, conflicts_with = "clear")]
        set: Option<String>,
        #[arg(long)]
        clear: bool,
    },
    /// Let the tailnet's DNS answer for the names under its suffix, or stop
    DnsSuffix { switch: Switch },
    /// The tailnet's exit nodes
    ExitNodes,
    /// The tailnet's devices that take files
    Devices,
    /// Send files to a device on the tailnet
    Send {
        /// The device: its name or Tailscale ID (unbraid tailscale devices)
        device: String,
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Wait until they're sent
        #[arg(long)]
        wait: bool,
    },
    /// Stop the files being sent
    CancelSend,
}

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum HomeCmd {
    /// Reach your home network through your router's WireGuard: its .conf file
    Import {
        file: PathBuf,
        #[arg(skip)]
        text: String,
    },
    /// Stop using the home WireGuard tunnel
    Remove,
}

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum DnsCmd {
    /// The filters, the one in use marked, and where it applies
    List,
    /// Use a filter, or "none" for each provider's own blocking. NextDNS takes your profile ID, "own" your
    /// servers: up to three, commas between them, each asked when the one before it doesn't answer
    Set {
        filter: String,
        #[arg(long)]
        value: Option<String>,
    },
    /// The filter on VPN routes
    Routes { switch: Switch },
    /// The filter on Direct traffic
    Direct { switch: Switch },
    /// Apps set to Direct pass through unbraid for the filter (on), or stay outside it (off)
    DirectApps { switch: Switch },
}

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum SettingsCmd {
    /// Every setting below
    Show,
    /// Printers, casting and NAS on the local network stay reachable outside the VPN
    Lan { switch: Switch },
    /// Start unbraid when you log in
    StartAtLogin { switch: Switch },
    /// Connect when started at login
    ConnectAtLogin { switch: Switch },
    /// Start in the tray (or hidden) at login
    StartMinimised { switch: Switch },
    /// Closing the window keeps unbraid in the tray
    CloseToTray { switch: Switch },
    /// Reopen the window where it was
    RememberWindow { switch: Switch },
    /// The window's theme
    Theme { theme: Theme },
}

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum StatsCmd {
    /// Data per app and exit, from DAYS ago to today
    Show {
        #[arg(long, default_value_t = 0)]
        days: u32,
    },
    /// Record statistics
    On,
    /// Stop recording (what's recorded stays)
    Off,
    /// Erase every statistic and the record of looked-up domains
    Delete {
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Args, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct SpeedTestArgs {
    /// The route to test (its id or name), or "direct"; the default route when left out
    pub route: Option<String>,
    /// With M-Lab's nearest server when it has none in the exit's country
    #[arg(long)]
    pub anywhere: bool,
    /// Agree to M-Lab's privacy policy, which publishes each test's results and your exit's address
    #[arg(long)]
    pub agree_mlab: bool,
}

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum ConsentCmd {
    /// What each asks, and whether you agreed
    Show,
    /// The welcome is done
    Welcome,
    /// Agree to how the VPN works: needed before connecting
    Vpn,
    /// Agree to unbraid reading your installed apps: needed to route them
    Apps,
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
        Cmd::Status => return serve::off(),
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
    Err(format!("{APP} didn't start within {} s", START_WAIT.as_secs()))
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
        Cmd::Provider(ProviderCmd::SignIn { provider, fields, files, stdin, qr, input }) => {
            *input = sign_in_input(provider, fields, files, stdin.as_deref(), qr)?;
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
        Cmd::Tailscale(TailscaleCmd::Server { auth_key_stdin, auth_key_file, auth_key, .. }) => {
            *auth_key = match (auth_key_file, *auth_key_stdin) {
                (Some(f), _) => Some(first_line(&file_text(f)?).trim().to_string()),
                (None, true) => Some(first_line(&stdin_text()?).trim().to_string()),
                (None, false) => None,
            }
            .filter(|k| !k.is_empty());
        }
        Cmd::Tailscale(TailscaleCmd::Send { files, .. }) => {
            for f in files.iter_mut() {
                *f = absolute(f)?;
                if !f.is_file() {
                    return Err(format!("{}: no such file", f.display()));
                }
            }
        }
        Cmd::Home(HomeCmd::Import { file, text }) => *text = file_text(file)?,
        Cmd::App(AppCmd::AddProgram { file }) => *file = absolute(file)?,
        _ => {}
    }
    Ok(cmd)
}

/// A sign-in's fields as typed: a secret one only from a file or stdin, a QR code's picture by its full path (the
/// running unbraid reads it).
fn sign_in_input(
    provider: &str,
    fields: &[String],
    files: &[String],
    stdin: Option<&str>,
    qr: &[String],
) -> Result<Vec<(String, String)>, String> {
    let secret = |key: &str| {
        providers::all()
            .into_iter()
            .find(|p| p.id() == provider || p.name().eq_ignore_ascii_case(provider))
            .and_then(|p| p.fields().into_iter().find(|f| f.key == key))
            .is_some_and(|f| f.secret)
    };
    let mut input = vec![];
    for f in fields {
        let (k, v) = pair(f)?;
        if secret(&k) {
            return Err(format!("{k} is secret: give it with --stdin {k} or --field-file {k}=FILE"));
        }
        input.push((k, v));
    }
    for f in files {
        let (k, path) = pair(f)?;
        let text = file_text(Path::new(&path))?;
        // A one-line secret file ends with a line break that isn't part of it; a config file keeps its own.
        input.push((k, if text.trim_end().contains('\n') { text } else { text.trim_end_matches(['\n', '\r']).into() }));
    }
    if let Some(k) = stdin {
        let text = stdin_text()?;
        input.push((
            k.to_string(),
            text.strip_suffix('\n').map(|t| t.strip_suffix('\r').unwrap_or(t)).unwrap_or(&text).into(),
        ));
    }
    for f in qr {
        let (k, path) = pair(f)?;
        input.push((format!("qr:{k}"), absolute(Path::new(&path))?.to_string_lossy().into_owned()));
    }
    Ok(input)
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

    /// A secret field is never taken from the command line, where every user's `ps` reads it.
    #[test]
    fn secrets_stay_off_the_command_line() {
        let e = sign_in_input("mullvad", &["account=1234".into()], &[], None, &[]).unwrap_err();
        assert!(e.contains("--stdin account"), "{e}");
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("acct");
        std::fs::write(&f, "1234 5678\n").unwrap();
        let input = sign_in_input("mullvad", &[], &[format!("account={}", f.display())], None, &[]).unwrap();
        assert_eq!(vec![("account".to_string(), "1234 5678".to_string())], input);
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
