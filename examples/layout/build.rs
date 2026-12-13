//! Builds the demo app the example patches and compiles `patches.toml` for it.

use std::{env, path::PathBuf, process::Command};

fn main() -> Result<(), bytra_build::Error> {
    // Builds the demo binary the example patches; a real project only needs the `compile` line.
    build_demo();
    // `include` entries and `file.toml::patch` references are found and tracked by `compile` itself.
    bytra_build::compile("patches.toml")
}

fn build_demo() {
    println!("cargo::rerun-if-changed=demo/app.c");

    let compiler = cc::Build::new().get_compiler();
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    let outputs: [(&str, &[&str]); 3] = [
        ("demo", &["arm64", "x86_64"]),
        ("demo_arm64", &["arm64"]),
        ("demo_x86_64", &["x86_64"]),
    ];
    for (name, archs) in outputs {
        let mut command = Command::new(compiler.path());
        for arch in archs {
            command.args(["-arch", arch]);
        }
        let status = command
            .arg("-o")
            .arg(out_dir.join(name))
            .arg("demo/app.c")
            .status()
            .expect("failed to run the C compiler");
        assert!(status.success(), "compiling `{name}` failed: {status}");
    }
}
