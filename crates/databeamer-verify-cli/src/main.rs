//! The command `databeamer-verify`: checks a signed submission of Databeamer.

mod report;

use std::fs::File;
use std::io::{self, Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, error::ErrorKind};
use databeamer_verify::{FileDigest, FileHasher, MAX_FILE_BYTES, Outcome, escape, verify};
use report::{GivenFile, Report};

const EXIT_STATUS: &str = "\
Exit status:
  0  The file is valid
  1  The file is not valid
  2  The file needs another version of this program
  3  The command is wrong, or a file cannot be read

An attached file that does not agree is in the report. It does not change the
exit status.";

/// Checks a signed submission of Databeamer. It uses no connection.
#[derive(Parser)]
#[command(name = "databeamer-verify", version, after_help = EXIT_STATUS)]
struct Arguments {
    /// The signed submission (.json)
    #[arg(value_name = "FILE")]
    file: PathBuf,

    /// A file to compare with the attached files of the submission
    #[arg(value_name = "ATTACHED FILE")]
    attached: Vec<PathBuf>,
}

const NOT_VALID: u8 = 1;
const NOT_SUPPORTED: u8 = 2;
const FAILED: u8 = 3;

fn main() -> ExitCode {
    let Arguments { file, attached } = match Arguments::try_parse() {
        Ok(arguments) => arguments,
        Err(error) => return stop(&error),
    };
    match run(&file, &attached) {
        Ok((text, status)) => print(&text, status),
        Err(reason) => fail(&reason),
    }
}

/// Handles a command that gives no file to check: a request for help or for the
/// version, or a wrong command.
fn stop(error: &clap::Error) -> ExitCode {
    let text = error.render().to_string();
    if matches!(
        error.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    ) {
        // The status 0 says that a file is valid. So these options work only
        // alone: next to a file they would hide the result.
        return if std::env::args_os().len() == 2 {
            print(&text, 0)
        } else {
            fail("use the options for help and version alone, without a file")
        };
    }

    // The status of clap for a wrong command is 2, which has another meaning
    // here. Its text can contain an argument, so it needs the escape.
    let reason = text.strip_prefix("error: ").unwrap_or(&text);
    fail(&escape(reason.trim_end()))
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
