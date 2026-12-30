//! Unbraid by TheOlympus: every app its own route, on Linux. The app around the engine (sing-box's Linux daemon,
//! `unbraid-engine`): the setup and its store, providers, the engine's config, statistics and the window.

pub mod addr;
pub mod app;
pub mod apps;
pub mod auto_switch;
pub mod autostart;
pub mod backup;
pub mod catalog;
pub mod cli;
pub mod clock;
pub mod compiler;
pub mod desktop;
pub mod desktop_settings;
pub mod dns_rules;
pub mod engine;
pub mod error;
pub mod exit_check;
pub mod fake_pool;
pub mod fortinet;
pub mod health;
pub mod http;
pub mod inbound;
pub mod instance;
pub mod intro;
pub mod keyring;
pub mod let_out;
pub mod limits;
pub mod link_picker;
pub mod linux_pass;
pub mod log;
pub mod manual;
pub mod model;
pub mod nb_sign_in;
pub mod nb_status;
pub mod ndt7;
pub mod net;
pub mod networks;
pub mod paths;
pub mod prefs;
pub mod probe;
pub mod providers;
pub mod redact;
pub mod releases;
pub mod report;
pub mod restore_traffic;
pub mod rotation;
pub mod site_import;
pub mod sites;
pub mod snapshot;
pub mod socks5;
pub mod speed_test;
pub mod sqlite;
pub mod stats;
pub mod store;
pub mod taildrop;
pub mod tray;
pub mod ts_devices;
pub mod ts_dns;
pub mod ts_login;
pub mod ts_ping;
pub mod ui;
pub mod updates;
pub mod vpn;
pub mod wg_conf;
pub mod window;

/// The engine's gRPC services (`unbraid-engine`), generated from its own .proto files.
pub mod engine_api {
    pub mod daemon {
        tonic::include_proto!("daemon");
    }
    pub mod desktop {
        tonic::include_proto!("desktop");
    }
    pub mod unbraid {
        tonic::include_proto!("unbraid");
    }
}

/// The app's name as people see it, in the window title, the sidebar, the launcher and About.
pub const TITLE: &str = "Unbraid by TheOlympus";
/// The app's name in sentences and on the command line.
pub const APP: &str = "unbraid";
pub const VERSION_NAME: &str = env!("CARGO_PKG_VERSION");
