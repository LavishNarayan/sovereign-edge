use std::env;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if env::var_os("PROTOC").is_none() {
        if let Ok(user_profile) = env::var("USERPROFILE") {
            let candidate = PathBuf::from(user_profile)
                .join(".local")
                .join("toolchains")
                .join("protoc")
                .join("bin")
                .join("protoc.exe");
            if candidate.exists() {
                env::set_var("PROTOC", &candidate);
            }
        }
    }

    let proto_dir = PathBuf::from("../proto");
    let protos = [
        proto_dir.join("identity.proto"),
        proto_dir.join("policy.proto"),
        proto_dir.join("telemetry.proto"),
        proto_dir.join("audit.proto"),
        proto_dir.join("control.proto"),
    ];

    for proto in &protos {
        println!("cargo:rerun-if-changed={}", proto.display());
    }

    tonic_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_protos(&protos, &[proto_dir])?;

    Ok(())
}
