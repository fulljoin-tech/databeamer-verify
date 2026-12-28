//! Runs the command as a person does.

#![allow(
    clippy::unwrap_used,
    reason = "a test fails with a panic, also in its helper functions"
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn format_file(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../format")
        .join(name)
}

fn run(arguments: &[&Path]) -> (i32, String, String) {
    let Output {
        status,
        stdout,
        stderr,
    } = Command::new(env!("CARGO_BIN_EXE_databeamer-verify"))
        .args(arguments)
        .output()
        .unwrap();
    (
        status.code().unwrap(),
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

#[test]
fn reports_a_valid_file() {
    let (status, report, _) = run(&[
        &format_file("example.json"),
        &format_file("example-receipt.txt"),
    ]);

    assert_eq!(status, 0, "{report}");
    for line in [
        "Result: VALID",
        "  34a4cbb8963bffd25dfd45297879da64a0ef94fe2e8566c8c63507f1ad2394ea56e32e4c6891a70a4f25775d988b4e99900b4e1605a56c69d471d8a4d458f042",
        "Signer (stated in the file, not checked)",
        "  Person with a link that was sent to: robin@example.com",
        "  2026-12-28 00:00:00 UTC",
        "  Message: (not in the file)",
        "  NOT SHOWN TO THE SIGNER",
        "  A given file agrees.",
        "  Name (typed by the signer, not checked): Robin Example",
        "This file does not show if the submission was withdrawn later.",
    ] {
        assert!(
            report.lines().any(|found| found == line),
            "{line}\n{report}"
        );
    }
}

#[test]
fn reports_a_given_file_that_is_not_in_the_submission() {
    let example = format_file("example.json");
    let (status, report, _) = run(&[&example, &example]);

    assert_eq!(status, 0);
    assert!(report.contains("  No given file agrees."), "{report}");
    assert!(
        report.contains("  Given file that is not in this submission: "),
        "{report}"
    );
}

#[test]
fn a_file_that_is_not_valid_has_its_own_status() {
    let (status, report, _) = run(&[&format_file("example-receipt.txt")]);
    assert_eq!(status, 1);
    assert!(
        report.starts_with("Result: NOT VALID\nFailed at step 1: "),
        "{report}"
    );
}

#[test]
fn a_wrong_command_is_not_a_result() {
    for arguments in [
        &[][..],
        &[Path::new("--json")],
        &[Path::new("/does/not/exist")],
    ] {
        let (status, report, error) = run(arguments);
        assert_eq!(status, 3);
        assert_eq!(report, "");
        assert!(error.starts_with("databeamer-verify: "), "{error}");
    }
    assert_eq!(
        run(&[&format_file("example.json"), Path::new("/does/not/exist")]).0,
        3
    );
}

#[test]
fn an_argument_cannot_control_the_terminal() {
    let (status, _, error) = run(&[Path::new("--x\u{1b}[2J")]);
    assert_eq!(status, 3);
    assert!(error.contains("--x\\u{1b}[2J"), "{error}");
    assert!(!error.contains('\u{1b}'), "{error}");
}

/// The status 0 must always mean that the file is valid.
#[test]
fn an_option_next_to_a_file_does_not_hide_the_result() {
    let example = format_file("example.json");
    for option in ["-h", "--help", "-V", "--version"] {
        assert_eq!(run(&[Path::new(option)]).0, 0);
        assert_eq!(run(&[&example, Path::new(option)]).0, 3);
        assert_eq!(run(&[Path::new(option), &example]).0, 3);
    }

    assert_eq!(run(&[Path::new("--"), &example]).0, 0);
    // After `--` this is the name of a file, and that file is not there.
    assert_eq!(run(&[Path::new("--"), Path::new("--help")]).0, 3);
}
