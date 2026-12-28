//! The command `databeamer-verify`: checks a signed submission of Databeamer.

mod report;

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use databeamer_verify::{FileDigest, FileHasher, MAX_FILE_BYTES, Outcome, escape, verify};
use report::{GivenFile, Report};

const HELP: &str = "\
Checks a signed submission of Databeamer. It uses no connection.

Usage: databeamer-verify [--] <FILE> [ATTACHED FILE]...

  <FILE>           The signed submission (.json)
  [ATTACHED FILE]  A file to compare with the attached files of the submission

Exit status:
  0  The file is valid
  1  The file is not valid
  2  The file needs another version of this program
  3  The command is wrong, or a file cannot be read

An attached file that does not agree is in the report. It does not change the
exit status.
";

const NOT_VALID: u8 = 1;
const NOT_SUPPORTED: u8 = 2;
const FAILED: u8 = 3;

fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();

    // The status 0 says that a file is valid. So these options work only alone:
    // next to a file they would hide the result.
    if let [only] = arguments.as_slice() {
        match only.to_str() {
            Some("-h" | "--help") => return print(HELP, 0),
            Some("-V" | "--version") => {
                return print(
                    concat!("databeamer-verify ", env!("CARGO_PKG_VERSION"), "\n"),
                    0,
                );
            }
            _ => {}
        }
    }

    let paths = match paths(arguments) {
        Ok(paths) => paths,
        Err(reason) => return fail(&reason),
    };
    let Some((file, attached)) = paths.split_first() else {
        return fail("give the file to check. See --help");
    };
    match run(file, attached) {
        Ok((text, status)) => print(&text, status),
        Err(reason) => fail(&reason),
    }
}

/// Reads the arguments as paths. After `--`, a path can start with a hyphen.
fn paths(arguments: Vec<OsString>) -> Result<Vec<PathBuf>, String> {
    let mut paths = Vec::new();
    let mut only_paths = false;
    for argument in arguments {
        if !only_paths && argument == "--" {
            only_paths = true;
        } else if !only_paths && argument.as_encoded_bytes().starts_with(b"-") {
            let name = escape(&argument.to_string_lossy());
            return Err(format!(
                "cannot use {name} here. Write -- before a file with this name"
            ));
        } else {
            paths.push(argument.into());
        }
    }
    Ok(paths)
}

/// Checks the file. Returns the report and the exit status.
fn run(file: &Path, attached: &[PathBuf]) -> Result<(String, u8), String> {
    let bytes = read_submission(file).map_err(|error| cannot_read(file, &error))?;

    let mut given = Vec::new();
    for path in attached {
        given.push(GivenFile {
            name: path.display().to_string(),
            digest: digest(path).map_err(|error| cannot_read(path, &error))?,
        });
    }

    Ok(match verify(&bytes) {
        Outcome::Valid(submission) => {
            let report = Report {
                submission: &submission,
                given: &given,
            };
            (report.to_string(), 0)
        }
        Outcome::NotValid(failure) => (
            format!("Result: NOT VALID\nFailed at {failure}.\n"),
            NOT_VALID,
        ),
        Outcome::NotSupported(failure) => (
            format!(
                "Result: NOT SUPPORTED\nStopped at {failure}.\n\
                 This version cannot say if the file is valid. Use another version, normally the latest one.\n"
            ),
            NOT_SUPPORTED,
        ),
    })
}

/// Reads the submission. It stops after the first byte above the limit, so that
/// a very large file does not fill the memory.
fn read_submission(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn digest(path: &Path) -> io::Result<FileDigest> {
    let mut file = File::open(path)?;
    let mut hasher = FileHasher::default();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            return Ok(hasher.finish());
        }
        hasher.update(buffer.get(..count).unwrap_or_default());
    }
}

fn cannot_read(path: &Path, error: &io::Error) -> String {
    format!(
        "cannot read {}: {error}",
        escape(&path.display().to_string())
    )
}

/// Writes the report. A report that is not complete must not look like success.
fn print(text: &str, status: u8) -> ExitCode {
    let mut out = io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => ExitCode::from(status),
        Err(_) => ExitCode::from(FAILED),
    }
}

fn fail(reason: &str) -> ExitCode {
    // There is no other place to report a failure of this write.
    let _ = writeln!(io::stderr(), "databeamer-verify: {reason}");
    ExitCode::from(FAILED)
}
