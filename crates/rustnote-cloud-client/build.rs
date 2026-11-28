use std::path::PathBuf;

fn main() {
    let location = PathBuf::from("../rustnote-worker/build");
    let output = PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo output directory"));
    println!("cargo:rerun-if-env-changed=RUSTNOTE_REQUIRE_WORKER");
    let require_worker = std::env::var_os("RUSTNOTE_REQUIRE_WORKER").is_some();
    for file in ["index.js", "index_bg.wasm"] {
        let source = location.join(file);
        println!("cargo:rerun-if-changed={}", source.display());
        let bytes = match std::fs::read(&source) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !require_worker => {
                Vec::new()
            }
            Err(error) => panic!("Cannot read Worker module {}: {error}", source.display()),
        };
        assert!(
            !require_worker
                || (!bytes.is_empty() && (file != "index_bg.wasm" || bytes.starts_with(b"\0asm"))),
            "Invalid Worker module {}",
            source.display()
        );
        std::fs::write(output.join(file), bytes).expect("Write bundled Worker module");
    }
}
