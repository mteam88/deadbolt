//! Check the viewer's actual mobile dependency graph. Cargo.lock unions all
//! platforms (including deadbolt-os's Windows-only Tokio dependency) and all
//! features of every workspace member.

use std::collections::BTreeSet;
use std::process::Command;

const BANNED: [&str; 9] = [
    "argon2",
    "tokio",
    "iroh",
    "reqwest",
    "hyper",
    "redb",
    "rune",
    "wgpu",
    "deadbolt-net",
];

#[test]
fn nothing_heavy_reaches_the_viewer() {
    let output = Command::new(env!("CARGO"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "tree",
            "--locked",
            "--package",
            "deadbolt-viewer",
            "--target",
            "aarch64-apple-ios",
            "--target",
            "aarch64-apple-ios-sim",
            "--target",
            "aarch64-linux-android",
            "--target",
            "x86_64-linux-android",
            "--edges",
            "normal",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let tree = String::from_utf8(output.stdout).unwrap();
    let seen: BTreeSet<&str> = tree
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert!(seen.contains("deadbolt-pack") && seen.contains("deadbolt-core"));
    let banned: Vec<&str> = seen
        .iter()
        .copied()
        .filter(|name| {
            BANNED.iter().any(|b| {
                *name == *b
                    || name.starts_with(&format!("{b}-"))
                    || name.starts_with(&format!("{b}_"))
            })
        })
        .collect();
    assert!(banned.is_empty(), "the viewer reaches {banned:?}");
}
