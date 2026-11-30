use unbraid::{cli, instance};

fn main() {
    let args = cli::parse();
    if let Some(code) = cli::offline(&args) {
        std::process::exit(code);
    }
    let fail = |e: unbraid::error::Error| -> ! {
        eprintln!("{}: {e}", unbraid::APP);
        std::process::exit(cli::FAILED)
    };
    let socket = instance::socket(unbraid::paths::runtime().unwrap_or_else(|e| fail(e)));
    // A command, or a start while another unbraid runs: it does what was asked.
    let Some(start) = args.start() else { std::process::exit(cli::run(args, &socket).unwrap_or(cli::OK)) };
    if let Some(code) = cli::run(args, &socket) {
        std::process::exit(code);
    }
    // Kept for the whole run: the connection, statistics and the engine's streams live on it.
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap_or_else(|e| fail(e.into()));
    // Onboarding first: the app's start may read what it settles.
    unbraid::ui::tour::init();
    unbraid::app::init(rt.handle(), unbraid::paths::data().unwrap_or_else(|e| fail(e)));
    unbraid::window::run(&start, &socket);
}
