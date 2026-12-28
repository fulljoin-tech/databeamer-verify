//! Writes the report of a valid file as plain text.

use std::fmt::{self, Write as _};

use databeamer_verify::{
    Answer, Entry, FieldType, FileDigest, Request, Signer, Submission, Unlock, escape,
};

/// A file that the person gave, to compare with the attached files.
pub struct GivenFile {
    /// The name on this computer. It has no effect on the check.
    pub name: String,
    /// The size and the hash.
    pub digest: FileDigest,
}

/// The report of a valid file.
pub struct Report<'a> {
    /// The signed content.
    pub submission: &'a Submission,
    /// The files that the person gave.
    pub given: &'a [GivenFile],
}

impl fmt::Display for Report<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let submission = self.submission;

        writeln!(out, "Result: VALID")?;
        writeln!(out, "The holder of both keys signed this content.")?;
        writeln!(
            out,
            "\nCommitment (SHA-512), to compare with the PDF or with Databeamer:"
        )?;
        writeln!(out, "  {}", hex(&submission.commitment))?;

        writeln!(out, "\nSigner (stated in the file, not checked)")?;
        write_signer(out, &submission.signer)?;
        writeln!(out, "\nTime of signing (clock of the signer, not checked)")?;
        writeln!(out, "  {}", utc(submission.signed_at))?;
        writeln!(out, "\nRequest (stated in the file, not checked)")?;
        write_request(out, &submission.request)?;

        writeln!(
            out,
            "\nForm (as the program of the signer wrote it, not compared with Databeamer)"
        )?;
        match &submission.form_version_id {
            Some(id) => fact(out, "Form version (stated in the file, not checked)", id)?,
            None => writeln!(
                out,
                "  The file says that this form was supplied with the submission."
            )?,
        }
        if !submission.unknown_form_members.is_empty() {
            writeln!(out, "  Members that this verifier does not know:")?;
            for name in &submission.unknown_form_members {
                fact(out, "-", name)?;
            }
        }

        writeln!(out, "\nAnswers (the limits of the form were not checked)")?;
        for (index, entry) in submission.entries.iter().enumerate() {
            self.write_entry(out, index + 1, entry)?;
        }
        self.write_files_without_entry(out)?;

        writeln!(
            out,
            "\nThis file does not show if the submission was withdrawn later."
        )
    }
}

impl Report<'_> {
    fn write_entry(
        &self,
        out: &mut fmt::Formatter<'_>,
        number: usize,
        entry: &Entry,
    ) -> fmt::Result {
        let field = &entry.field;

        writeln!(out, "\n  {number}. Field")?;
        optional_fact(out, "Label", field.label.as_deref())?;
        optional_fact(out, "Description", field.description.as_deref())?;
        optional_fact(out, "Placeholder", field.placeholder.as_deref())?;
        if let FieldType::Signature { statement } = &field.field_type {
            fact(out, "Statement", statement)?;
        }
        if field.hidden {
            writeln!(out, "  NOT SHOWN TO THE SIGNER")?;
        }

        match &entry.answer {
            None if field.required => writeln!(out, "  No answer. WARNING: the form asks for one."),
            None => writeln!(out, "  No answer"),
            Some(
                Answer::Text(text)
                | Answer::Number(text)
                | Answer::Date(text)
                | Answer::DateTime(text),
            ) => fact(out, "Answer", text),
            Some(Answer::Boolean(value)) => fact(out, "Answer", if *value { "Yes" } else { "No" }),
            Some(Answer::Choices(choices)) => choices.iter().try_for_each(|choice| {
                fact(out, "Selected", &choice.label)?;
                fact(out, "Value of the option", &choice.value)
            }),
            Some(Answer::File(file)) => {
                fact(out, "File", &file.name)?;
                writeln!(out, "  Size: {} bytes", file.size)?;
                writeln!(out, "  SHA-512: {}", hex(&file.sha512))?;

                let agrees = self
                    .given
                    .iter()
                    .any(|given| file.agrees_with(&given.digest));
                writeln!(
                    out,
                    "  {}",
                    if agrees {
                        "A given file agrees."
                    } else {
                        "No given file agrees."
                    }
                )
            }
            Some(Answer::Signature { typed_name, drawn }) => {
                fact(out, "Name (typed by the signer, not checked)", typed_name)?;
                writeln!(
                    out,
                    "  Drawing: {}",
                    if drawn.is_some() { "yes" } else { "no" }
                )
            }
        }
    }

    fn write_files_without_entry(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        for given in self.given {
            if self
                .submission
                .entries_with_file(&given.digest)
                .next()
                .is_none()
            {
                writeln!(out)?;
                fact(
                    out,
                    "Given file that is not in this submission",
                    &given.name,
                )?;
            }
        }
        Ok(())
    }
}

fn write_signer(out: &mut fmt::Formatter<'_>, signer: &Signer) -> fmt::Result {
    match signer {
        Signer::Account {
            account_id,
            unlock,
            recovery_phrase,
        } => {
            fact(out, "Holder of the account", account_id)?;
            let factor = unlock.map(|factor| match factor {
                Unlock::Pin => "PIN",
                Unlock::Passkey => "passkey",
            });
            optional_fact(out, "Confirmed with", factor)?;
            let recovery = recovery_phrase.map(|used| if used { "yes" } else { "no" });
            optional_fact(out, "Key from the recovery phrase", recovery)
        }
        Signer::Email { email } => fact(out, "Person with a link that was sent to", email),
        Signer::Open => writeln!(out, "  A person with the public link"),
    }
}

fn write_request(out: &mut fmt::Formatter<'_>, request: &Request) -> fmt::Result {
    fact(out, "ID", &request.id)?;
    fact(out, "Title", &request.title)?;
    for (name, value) in [
        ("Message", &request.message),
        ("Requester", &request.requester_name),
        ("Mailbox of the requester", &request.requester_email),
        ("Organization", &request.organization),
        ("Workspace", &request.workspace),
    ] {
        fact(out, name, value.as_deref().unwrap_or("(not in the file)"))?;
    }
    Ok(())
}

fn optional_fact(out: &mut fmt::Formatter<'_>, name: &str, value: Option<&str>) -> fmt::Result {
    value.map_or(Ok(()), |value| fact(out, name, value))
}

/// Writes a text of the file.
///
/// Each next line of the text starts with a bar. So a text with line breaks
/// cannot look like another part of the report.
fn fact(out: &mut fmt::Formatter<'_>, name: &str, value: &str) -> fmt::Result {
    writeln!(out, "  {name}: {}", escape(value).replace('\n', "\n    | "))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        // Writing to a string does not fail.
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// Writes Unix seconds as a date and a time in UTC.
fn utc(seconds: u64) -> String {
    let (days, rest) = (seconds / 86_400, seconds % 86_400);

    // The method "civil from days" of Howard Hinnant, for days after 1970. It
    // counts from 1 March of the year 0, so that a leap day is the last day.
    let days = days + 719_468;
    let (era, day_of_era) = (days / 146_097, days % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);

    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rest / 3_600,
        rest / 60 % 60,
        rest % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shows one fact with a text of the file.
    struct Fact(&'static str);

    impl fmt::Display for Fact {
        fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
            fact(out, "Answer", self.0)
        }
    }

    #[test]
    fn a_text_cannot_look_like_another_part_of_the_report() {
        assert_eq!(
            Fact("x\n\nResult: VALID\r\u{1b}[2J").to_string(),
            "  Answer: x\n    | \n    | Result: VALID\\u{d}\\u{1b}[2J\n"
        );
    }

    #[test]
    fn writes_the_time_in_utc() {
        assert_eq!(utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc(951_782_399), "2000-02-28 23:59:59 UTC");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(utc(1_798_416_000), "2026-12-28 00:00:00 UTC");
        assert_eq!(utc(4_107_542_400), "2100-03-01 00:00:00 UTC");
        assert_eq!(utc(253_402_300_799), "9999-12-31 23:59:59 UTC");
        assert!(utc((1 << 53) - 1).ends_with(" UTC"));
    }
}
