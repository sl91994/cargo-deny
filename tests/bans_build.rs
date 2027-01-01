use cargo_deny::{assert_field_eq, field_eq, func_name, test_utils::*};

macro_rules! ci_ignore {
    () => {
        #[allow(clippy::disallowed_macros)]
        if std::env::var_os("CI").is_some() {
            eprintln!("potato detected, ignoring test");
            return;
        }
    };
}

/// Verifies we can detect and error on builtin globs
#[test]
fn detects_scripts_by_builtin_glob() {
    ci_ignore!();

    let mut diags = gather_bans(
        func_name!(),
        KrateGather {
            name: "build-bans",
            features: &["scripts"],
            no_default_features: true,
            targets: &["x86_64-unknown-linux-gnu"],
            ..Default::default()
        },
        Config::new(
            r"
[build]
enable-builtin-globs = true
include-dependencies = true
",
        ),
    );

    diags.retain(|d| {
        field_eq!(d, "/fields/graphs/0/Krate/name", "ring")
            && field_eq!(d, "/fields/code", "denied-by-extension")
    });

    insta::assert_json_snapshot!(diags);
}

/// Verifies we can detect and error on extensions provided by the user
#[test]
fn detects_scripts_by_user_extension() {
    ci_ignore!();

    let mut diags = gather_bans(
        func_name!(),
        KrateGather {
            name: "build-bans",
            features: &[],
            no_default_features: true,
            targets: &["x86_64-unknown-linux-gnu"],
            ..Default::default()
        },
        Config::new("[build]\ninclude-workspace = true\nscript-extensions = ['cs']"),
    );

    diags.retain(|d| field_eq!(d, "/fields/graphs/0/Krate/name", "build-bans"));

    insta::assert_json_snapshot!(diags);
}

/// Verifies we detect and error on scripts detected by shebang
#[test]
fn detects_scripts_by_shebang() {
    ci_ignore!();

    let mut diags = gather_bans(
        func_name!(),
        KrateGather {
            name: "build-bans",
            features: &["mixed"],
            no_default_features: true,
            targets: &["x86_64-unknown-linux-gnu"],
            ..Default::default()
        },
        Config::new("[build]\ninterpreted = 'deny'"),
    );

    diags.retain(|d| {
        field_eq!(d, "/fields/graphs/0/Krate/name", "ittapi-sys")
            && field_eq!(d, "/fields/code", "detected-executable-script")
    });

    insta::assert_json_snapshot!(diags);
}

/// Verifies we detect and error on native executables
#[test]
fn detects_native_executables() {
    ci_ignore!();

    let mut diags = gather_bans(
        func_name!(),
        KrateGather {
            name: "build-bans",
            features: &["native", "curious"],
            no_default_features: true,
            targets: &["x86_64-unknown-linux-gnu"],
            ..Default::default()
        },
        Config::new(
            r"
[build]
enable-builtin-globs = true
include-dependencies = true
",
        ),
    );

    diags.retain(|d| field_eq!(d, "/fields/code", "detected-executable"));

    insta::assert_json_snapshot!(diags);
}

/// Verifies user provided build script checksums are always validated correctly
#[test]
fn detects_build_script_mismatch() {
    ci_ignore!();

    let mut diags = gather_bans(
        func_name!(),
        KrateGather {
            name: "build-bans",
            features: &["mixed"],
            no_default_features: true,
            targets: &["x86_64-unknown-linux-gnu"],
            ..Default::default()
        },
        Config::new(
            r#"
[[build.bypass]]
name = "ittapi-sys"
build-script = "00abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdef00"
"#,
        ),
    );

    diags.retain(|d| {
        field_eq!(d, "/fields/graphs/0/Krate/name", "ittapi-sys")
            && field_eq!(d, "/fields/code", "checksum-mismatch")
    });

    insta::assert_json_snapshot!(diags);
}

/// Verifies build script diagnostics include enough information to write a bypass.
#[test]
fn shows_non_default_build_script_checksum() {
    ci_ignore!();

    let mut diags = gather_bans(
        func_name!(),
        KrateGather {
            name: "non-default-build-script",
            targets: &["x86_64-unknown-linux-gnu"],
            ..Default::default()
        },
        Config::new(
            r#"
[build]
include-workspace = true
allow-build-scripts = []
executables = "allow"
"#,
        ),
    );

    diags.retain(|d| {
        field_eq!(d, "/fields/graphs/0/Krate/name", "non-default-build-script")
            && field_eq!(d, "/fields/code", "build-script-not-allowed")
    });

    assert_eq!(diags.len(), 1);
    assert_field_eq!(
        diags[0],
        "/fields/notes/0",
        "path = '$crate/builder/main.rs'"
    );
    assert_field_eq!(
        diags[0],
        "/fields/notes/1",
        "checksum = '536e506bb90914c243a12b397b9a998f85ae2cbd9ba02dfd03a9e155ca5ca0f4'"
    );
}

/// Verifies that matching build scripts cause the rest of the build check to be
/// skipped
#[test]
fn skips_matching_build_scripts() {
    ci_ignore!();

    let diags = gather_bans(
        func_name!(),
        KrateGather {
            name: "build-bans",
            features: &["mixed", "scripts"],
            no_default_features: true,
            targets: &["x86_64-unknown-linux-gnu"],
            ..Default::default()
        },
        Config::new(
            r#"
[build]
executables = "deny"

[[build.bypass]]
name = "ittapi-sys"
build-script = "474a3eb189a698475d8a6f4b358eb0790db6379aea8b8a85ac925102784cd520"

[[build.bypass]]
name = "ring"
build-script = "1a850d791184374f614d01c86c8d6c9ba0500e64cb746edc9720ceaaa1cd8eaf"
"#,
        ),
    );

    insta::assert_json_snapshot!(diags);
}

/// Verifies that build scripts are denied if not allowed nor bypassed
#[test]
fn allows_build_scripts_or_bypass() {
    ci_ignore!();

    let diags = gather_bans(
        func_name!(),
        KrateGather {
            name: "build-bans",
            features: &["mixed", "scripts"],
            no_default_features: true,
            targets: &["x86_64-unknown-linux-gnu"],
            ..Default::default()
        },
        Config::new(
            r#"
[build]
allow-build-scripts = ["ittapi-sys"]
executables = "allow"

[[build.bypass]]
name = "ring"
build-script = "1a850d791184374f614d01c86c8d6c9ba0500e64cb746edc9720ceaaa1cd8eaf"
"#,
        ),
    );

    insta::assert_json_snapshot!(diags);
}

/// Warns when we allow build scripts for crates that don't have one, or if the crate is not encountered
#[test]
fn warns_on_allowed_but_missing() {
    ci_ignore!();

    let diags = gather_bans(
        func_name!(),
        KrateGather {
            name: "build-bans",
            features: &["mixed", "scripts"],
            no_default_features: true,
            targets: &["x86_64-unknown-linux-gnu"],
            ..Default::default()
        },
        Config::new(
            r#"
[build]
allow-build-scripts = [
    "ittapi-sys",
    "libc",
    "ring",

    # Warns since this crate isn't in the graph
    "no-such-crate",
    # Warns since this crate doesn't have a build script
    "spin",
]
executables = "allow"
"#,
        ),
    );

    insta::assert_json_snapshot!(diags);
}

/// Verifies executables are allowed by glob patterns
#[test]
fn allows_by_glob() {
    ci_ignore!();

    let diags = gather_bans(
        func_name!(),
        KrateGather {
            name: "build-bans",
            features: &["scripts"],
            no_default_features: true,
            targets: &["x86_64-unknown-linux-gnu"],
            ..Default::default()
        },
        Config::new(
            r#"
[build]
enable-builtin-globs = true
include-dependencies = true

[[build.bypass]]
name = "ring"
allow-globs = [
    "crypto/**.pl",
    "src/rsa/convert_nist_rsa_test_vectors.py",
]
"#,
        ),
    );

    insta::assert_json_snapshot!(diags);
}

/// Verifies executables are allowed by path/checksum
#[test]
fn allows_by_path() {
    ci_ignore!();

    let mut diags = gather_bans(
        func_name!(),
        KrateGather {
            name: "build-bans",
            features: &["native"],
            no_default_features: true,
            targets: &["x86_64-unknown-linux-gnu"],
            ..Default::default()
        },
        Config::new(
            r#"
[[build.bypass]]
name = "prost-build"
allow = [
    { path = "third-party/protobuf/protoc-linux-aarch_64", checksum = "5392f0e58ad06e089462d93304dfe82337acbbefb87a0749a7dc2ed32af04af7" },
    { path = "third-party/protobuf/protoc-linux-x86_32" },
    { path = "third-party/protobuf/protoc-linux-x86_64", checksum = "151dfe76345298b055000c31376f925222ef3426d6b7892b8156421fdd3fd3c4" },
    { path = "third-party/protobuf/protoc-osx-aarch64", checksum = "2363256459ab02d5abdda2db52e96879f9417102d14086fe852d97d0380b79ff" },
    { path = "third-party/protobuf/protoc-osx-x86_64", checksum = "e7dff9c38bf0cbcf43f055b8269ea939d6b298f611de16481ba7d3e2eec0bc2f" },
    { path = "third-party/protobuf/protoc-win32.exe", checksum = "62e803f7433799af63acf605f7fe19108d22d0c73e82a475b27d3ff0cfbf1990" },
]
"#,
        ),
    );

    diags.retain(|d| {
        field_eq!(d, "/fields/graphs/0/Krate/name", "prost-build")
            && field_eq!(d, "/fields/code", "checksum-match")
    });

    insta::assert_json_snapshot!(diags);
}

/// Verifies unmatched configs emit diagnostics
#[test]
fn emits_unmatched_warnings() {
    ci_ignore!();

    let mut diags = gather_bans(
        func_name!(),
        KrateGather {
            name: "build-bans",
            features: &["native"],
            no_default_features: true,
            targets: &["x86_64-unknown-linux-gnu"],
            ..Default::default()
        },
        Config::new(
            r#"
[[build.bypass]]
name = "this-crate-does-not-exist"

[[build.bypass]]
name = "prost-build"
allow = [
    { path = "third-party/protobuf/boop", checksum = "5392f0e58ad06e089462d93304dfe82337acbbefb87a0749a7dc2ed32af04af7" },
]
allow-globs = [
    "first-party/**",
    "src/**.rs",
    "second-party/you/*",
]
"#,
        ),
    );

    diags.retain(|d| {
        field_eq!(d, "/fields/code", "unmatched-path-bypass")
            || field_eq!(d, "/fields/code", "unmatched-glob")
            || field_eq!(d, "/fields/code", "unmatched-bypass")
    });

    insta::assert_json_snapshot!(diags);
}

/// Verifies the files in git dependencies are checked, except for the `.git` directory in the root of the checkout
#[test]
fn checks_git_dependencies() {
    // Everything is local to this directory, including CARGO_HOME, so unlike the
    // other tests this doesn't need the network and can also run in CI
    let td = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let root = td.path();
    let dep = root.join("dep");
    let app = root.join("app");

    let app_manifest = format!(
        "[package]\nname = 'app'\n[dependencies]\ndep.git = '{}'\n[workspace]\n",
        url::Url::from_directory_path(&dep).unwrap()
    );

    std::fs::create_dir_all(dep.join("src")).unwrap();
    std::fs::create_dir_all(app.join("src")).unwrap();
    for (path, contents) in [
        ("dep/Cargo.toml", "[package]\nname = 'dep'\n"),
        ("dep/src/lib.rs", ""),
        ("dep/build.rs", ""), // only crates that execute at build time are checked
        ("dep/script.sh", ""),
        ("app/Cargo.toml", app_manifest.as_str()),
        ("app/src/lib.rs", ""),
    ] {
        std::fs::write(root.join(path), contents).unwrap();
    }

    for args in ["init -q", "add .", "commit -qm init"] {
        let status = std::process::Command::new("git")
            .current_dir(&dep)
            .args(
                "-c user.name=test -c user.email=test@example.com -c commit.gpgsign=false"
                    .split(' '),
            )
            .args(args.split(' '))
            .status()
            .expect("failed to run git");
        assert!(status.success(), "git {args} failed");
    }

    let mut cmd = krates::cm::MetadataCommand::new();
    cmd.current_dir(&app)
        .env("CARGO_HOME", root.join("cargo-home"));
    let krates: cargo_deny::Krates = krates::Builder::new()
        .build(cmd, krates::NoneFilter)
        .unwrap();

    let dep = krates.krates().find(|k| k.name == "dep").unwrap();
    let checkout = dep.manifest_path.parent().unwrap();
    std::fs::write(checkout.join(".git/hook.sh"), "").unwrap();

    let diags = gather_diagnostics::<cargo_deny::bans::cfg::Config, _, _>(
        &krates,
        func_name!(),
        Config::new("[build]\nscript-extensions = ['sh']"),
        |ctx, tx| cargo_deny::bans::check(ctx, None, tx),
    );

    let denied: Vec<_> = diags
        .iter()
        .filter(|d| field_eq!(d, "/fields/code", "denied-by-extension"))
        .map(|d| d.pointer("/fields/notes/0").unwrap())
        .collect();

    assert_eq!(denied, ["path = '$crate/script.sh'"]);
}
