use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo::rerun-if-changed=fixtures/hello.c");

    let compiler = cc::Build::new().get_compiler();
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    let outputs: [(&str, &[&str]); 3] = [
        ("fat", &["arm64", "arm64e", "arm64e.x1", "x86_64"]),
        ("thin_arm64", &["arm64"]),
        ("thin_x86_64", &["x86_64"]),
    ];
    for (name, archs) in outputs {
        let mut command = Command::new(compiler.path());
        for arch in archs {
            command.args(["-arch", arch]);
        }
        let status = command
            .arg("-o")
            .arg(out_dir.join(name))
            .arg("fixtures/hello.c")
            .status()
            .expect("failed to run the C compiler");
        assert!(status.success(), "compiling `{name}` failed: {status}");
    }

    bytra_build::compile("patches.toml").unwrap();
}
