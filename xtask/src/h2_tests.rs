//! `xtask test-h2`: runs vendored `h2`'s unit and doc tests plus the upstream `h2 v0.4.20`
//! integration suite (`vendor/h2-tests/`) in both stock and `handshake_split` client modes,
//! skipping only the cases documented in `vendor/PATCHES.md` where Concord intentionally diverges
//! or where crates.io omits `fixtures/hpack/`.

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

const H2_MANIFEST: &str = "vendor/h2/Cargo.toml";
const H2_LOCK_DEST: &str = "vendor/h2/Cargo.lock";
const H2_UNIT_LOCK: &str = "vendor/h2-tests/h2-unit.Cargo.lock";
const SUITE_MANIFEST: &str = "vendor/h2-tests/Cargo.toml";
const VENDOR_PATCH_ARGS: &[&str] = &[
    "--config",
    r#"patch.crates-io.tokio.path="vendor/tokio""#,
    "--config",
    r#"patch.crates-io.mio.path="vendor/mio""#,
];

const UNIT_SKIPS: &[&str] = &[
    // Excluded from the crates.io package (58 MB of JSON stories).
    "hpack::test::fixture::",
    // Intentional Huffman-only-when-shorter patch encodes equal-length literals raw.
    "hpack::encoder::test::test_encode_method_patch",
    "hpack::encoder::test::test_encode_indexed_name_literal_value",
    "hpack::encoder::test::test_encoding_headers_with_same_name",
    "hpack::encoder::test::test_evicting_headers_when_multiple_of_same_name_are_in_table",
    "hpack::encoder::test::test_max_size_zero",
    "frame::headers::test::test_nameless_header_at_resume",
];

const FORGOTTEN_STREAM_SKIPS: &[&str] = &[
    "rogue_server_reused_headers",
    "padded_data_on_forgotten_stream_releases_connection_capacity",
    "skipped_stream_ids_are_implicitly_closed",
    "rst_stream_expires",
    "rst_stream_max",
];

const HUFFMAN_SUITE_SKIPS: &[&str] = &[
    // Huffman-only-when-shorter encodes 1-byte literals raw.
    "server_settings_header_table_size",
];

const SPLIT_CLIENT_TARGETS: &[&str] = &[
    "client_request",
    "codec_read",
    "codec_write",
    "concord_split_order",
    "flow_control",
    "hammer",
    "informational_responses",
    "ping_pong",
    "prioritization",
    "push_promise",
    "stream_states",
    "trailers",
];

// `tokio_test::io::Mock` tests that assert stock `Connection`'s exact write order
// (stream HEADERS before SETTINGS ACK), whereas `SplitConnection` flushes control frames first.
const SPLIT_MOCK_ORDER_SKIPS: &[&str] = &[
    "client_settings_header_table_size",
    "recv_invalid_server_stream_id",
    "send_data_without_requesting_capacity",
    "single_stream_send_extra_large_body_multi_frames_multi_buffer",
    "send_recv_headers_only",
    "send_recv_data",
    "send_headers_recv_data_single_frame",
    "recv_trailers_only",
    "send_trailers_immediately",
];

struct LockGuard {
    dest: std::path::PathBuf,
}

impl LockGuard {
    fn install(root: &Path) -> Result<Self, String> {
        let src = root.join(H2_UNIT_LOCK);
        let dest = root.join(H2_LOCK_DEST);
        std::fs::copy(&src, &dest)
            .map_err(|err| format!("copy {H2_UNIT_LOCK} -> {H2_LOCK_DEST}: {err}"))?;
        Ok(Self { dest })
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.dest);
    }
}

pub fn run() -> Result<(), String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    {
        let _lock = LockGuard::install(&root)?;
        run_h2_unit_tests(&root)?;
        run_h2_doc_tests(&root)?;
    }
    run_suite_stock(&root)?;
    run_suite_split(&root)?;
    Ok(())
}

fn run_h2_unit_tests(root: &Path) -> Result<(), String> {
    let mut cargo_args = vec!["test", "--locked", "--manifest-path", H2_MANIFEST, "--lib"];
    cargo_args.extend_from_slice(VENDOR_PATCH_ARGS);
    let mut test_args = Vec::new();
    push_skips(&mut test_args, UNIT_SKIPS);
    run_cargo(root, &cargo_args, &test_args, "vendor/h2 unit tests")
}

fn run_h2_doc_tests(root: &Path) -> Result<(), String> {
    let mut cargo_args = vec!["test", "--locked", "--manifest-path", H2_MANIFEST, "--doc"];
    cargo_args.extend_from_slice(VENDOR_PATCH_ARGS);
    run_cargo(root, &cargo_args, &[], "vendor/h2 doc tests")
}

fn run_suite_stock(root: &Path) -> Result<(), String> {
    let mut test_args = vec!["--exact"];
    push_skips(&mut test_args, HUFFMAN_SUITE_SKIPS);
    push_skips(&mut test_args, FORGOTTEN_STREAM_SKIPS);
    run_cargo(
        root,
        &[
            "test",
            "--locked",
            "--manifest-path",
            SUITE_MANIFEST,
            "-p",
            "h2-tests",
        ],
        &test_args,
        "vendor/h2-tests (stock)",
    )
}

fn run_suite_split(root: &Path) -> Result<(), String> {
    let mut cargo_args = vec![
        "test",
        "--locked",
        "--manifest-path",
        SUITE_MANIFEST,
        "-p",
        "h2-tests",
        "--features",
        "split-client",
    ];
    for target in SPLIT_CLIENT_TARGETS {
        cargo_args.push("--test");
        cargo_args.push(target);
    }
    let mut test_args = vec!["--exact"];
    push_skips(&mut test_args, HUFFMAN_SUITE_SKIPS);
    push_skips(&mut test_args, FORGOTTEN_STREAM_SKIPS);
    push_skips(&mut test_args, SPLIT_MOCK_ORDER_SKIPS);
    run_cargo(
        root,
        &cargo_args,
        &test_args,
        "vendor/h2-tests (split-client)",
    )
}

fn push_skips<'a>(args: &mut Vec<&'a str>, skips: &[&'a str]) {
    for name in skips {
        args.push("--skip");
        args.push(name);
    }
}

fn target_dir(root: &Path) -> OsString {
    std::env::var_os("CARGO_TARGET_DIR").unwrap_or_else(|| root.join("target").into_os_string())
}

fn run_cargo(
    root: &Path,
    cargo_args: &[&str],
    test_args: &[&str],
    label: &str,
) -> Result<(), String> {
    let cargo: OsString = std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
    let mut cmd = Command::new(cargo);
    cmd.args(cargo_args)
        .arg("--target-dir")
        .arg(target_dir(root));
    if !test_args.is_empty() {
        cmd.arg("--").args(test_args);
    }
    let status = cmd
        .current_dir(root)
        .status()
        .map_err(|err| format!("{label}: {err}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{label} failed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::fs;

    fn collect_rs_sources(dir: &Path, out: &mut Vec<String>) {
        for entry in fs::read_dir(dir).expect("read_dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                collect_rs_sources(&path, out);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
                out.push(fs::read_to_string(&path).expect("read rs source"));
            }
        }
    }

    fn count_fn_defs(sources: &[String], name: &str) -> usize {
        let needle = format!("fn {name}(");
        sources.iter().map(|src| src.matches(&needle).count()).sum()
    }

    #[test]
    fn h2_test_manifests_targets_and_skips_are_valid() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        assert!(root.join(H2_MANIFEST).is_file());
        assert!(root.join(H2_UNIT_LOCK).is_file());
        assert!(root.join(SUITE_MANIFEST).is_file());

        for list in [
            UNIT_SKIPS,
            FORGOTTEN_STREAM_SKIPS,
            HUFFMAN_SUITE_SKIPS,
            SPLIT_CLIENT_TARGETS,
            SPLIT_MOCK_ORDER_SKIPS,
        ] {
            let unique: BTreeSet<&str> = list.iter().copied().collect();
            assert_eq!(unique.len(), list.len());
        }

        let suite_tests_dir = root.join("vendor/h2-tests/h2-tests/tests");
        for target in SPLIT_CLIENT_TARGETS {
            let path = suite_tests_dir.join(format!("{target}.rs"));
            assert!(path.is_file(), "missing split target: {}", path.display());
        }

        let mut h2_sources = Vec::new();
        collect_rs_sources(&root.join("vendor/h2/src"), &mut h2_sources);
        for skip in UNIT_SKIPS {
            if *skip == "hpack::test::fixture::" {
                assert!(root.join("vendor/h2/src/hpack/test/fixture.rs").is_file());
                continue;
            }
            let short = skip.rsplit("::").next().unwrap_or(skip);
            assert_eq!(
                count_fn_defs(&h2_sources, short),
                1,
                "unit skip `{skip}` must match exactly one fn in vendor/h2/src"
            );
        }

        let mut suite_sources = Vec::new();
        collect_rs_sources(&suite_tests_dir, &mut suite_sources);
        for skip in HUFFMAN_SUITE_SKIPS
            .iter()
            .chain(FORGOTTEN_STREAM_SKIPS)
            .chain(SPLIT_MOCK_ORDER_SKIPS)
        {
            assert_eq!(
                count_fn_defs(&suite_sources, skip),
                1,
                "suite skip `{skip}` must match exactly one fn in vendor/h2-tests"
            );
        }
    }
}
