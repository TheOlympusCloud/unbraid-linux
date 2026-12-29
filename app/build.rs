// The engine's gRPC services from the same .proto files the engine is built with, compiled without protoc; the UI.
fn main() {
    let files = [
        "proto/daemon/started_service.proto",
        "proto/daemon/managed_service.proto",
        "proto/boxdd/desktop_service.proto",
        "proto/boxdd/unbraid_service.proto",
    ];
    for f in files {
        println!("cargo:rerun-if-changed={f}");
    }
    let fds = protox::compile(files, ["proto"]).expect("compile the engine's .proto files");
    tonic_prost_build::configure()
        .build_server(false)
        // They hold an account's password or key: printing one, to a log say, doesn't compile.
        .skip_debug([".unbraid.ProtonSignIn", ".unbraid.NetbirdAccount", ".unbraid.NetbirdSignInRequest"])
        .compile_fds(fds)
        .expect("generate the engine client");
    // The packages' revision, the last part of a release's tag, is written in one place only: the script that makes them.
    let packages = "../packaging/build.sh";
    println!("cargo:rerun-if-changed={packages}");
    let script = std::fs::read_to_string(packages).expect("read the packages' script");
    let revision = script.lines().find_map(|l| l.strip_prefix("PKGREL=")).expect("the packages' revision");
    println!("cargo:rustc-env=UNBRAID_PKGREL={revision}");
    slint_build::compile("ui/app.slint").expect("compile the UI");
}
