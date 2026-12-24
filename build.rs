fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto");
    // protox compiles the protos in pure Rust, so protoc is not needed.
    let daemon = protox::compile(["daemon.proto"], ["proto"])?;
    tonic_build::configure().compile_fds(daemon)?;
    let servers = protox::compile(["management.proto", "signalexchange.proto"], ["proto"])?;
    tonic_build::configure()
        .build_server(false)
        .compile_fds(servers)?;
    Ok(())
}
