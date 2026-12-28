//! Checks a signed submission of Databeamer, without a connection.
//!
//! The [format text] defines the file and each step of this check. This library
//! reads only the bytes that it gets. It opens no files and uses no network.
//!
//! ```
//! use databeamer_verify::{Outcome, verify};
//!
//! let file = include_bytes!("../../../format/example.json");
//! match verify(file) {
//!     Outcome::Valid(submission) => assert_eq!(submission.request.title, "Declaration of travel costs"),
//!     Outcome::NotValid(failure) => panic!("not valid: {failure}"),
//!     Outcome::NotSupported(failure) => panic!("not supported: {failure}"),
//! }
//! ```
//!
//! # What a valid file proves
//!
//! It proves one thing: the holder of both keys signed this content. The file
//! does not prove who that person is, when they signed, or that Databeamer has
//! the same request and form. A program that shows a [`Submission`] must say so.
//! It must also use [`escape`] for each text of the file.
//!
//! [format text]: https://github.com/fulljoin-tech/databeamer-verify/blob/main/format/README.md

mod answers;
mod form;
mod json;
mod members;
mod payload;
mod signature;
mod text;

use std::fmt;

use sha2::{Digest as _, Sha512};

pub use answers::{Answer, AttachedFile, Entry};
pub use form::{Choice, Field, FieldType};
pub use payload::{Keys, Request, Signer, Unlock};
pub use text::escape;

use form::TypeName;
use json::{Object, Value};
use signature::{
    ED25519_HEADER, ML_DSA_65_HEADER, base64url, base64url_array, ed25519_is_valid,
    ml_dsa_65_is_valid,
};

/// The largest file that the format allows, in bytes: 16 MiB.
pub const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;

/// The result of a check.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use]
pub enum Outcome {
    /// The holder of both keys signed this content.
    Valid(Box<Submission>),
    /// The file breaks a rule of the format.
    NotValid(Failure),
    /// The file has a version, a level or a field type that this verifier does
    /// not know. So it cannot say if the file is valid.
    NotSupported(Failure),
}

/// The step that failed. The check stops at the first failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    /// The number of the step in the format text, from 1 to 9.
    pub step: u8,
    /// The rule that the file breaks. It never holds text of the file.
    pub reason: String,
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "step {}: {}", self.step, self.reason)
    }
}

/// The signed content of a valid file. Only [`verify`] makes it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Submission {
    /// The SHA-512 hash of the payload bytes, to compare with Databeamer or with
    /// the PDF.
    pub commitment: [u8; 64],
    /// The bytes that both keys signed.
    pub payload: Vec<u8>,
    /// The request, as the file states it.
    pub request: Request,
    /// The ID of the form version. It is absent when the file says that the form
    /// was supplied with the submission.
    pub form_version_id: Option<String>,
    /// Each field with its answer, in the order of the form.
    pub entries: Vec<Entry>,
    /// The names of the members of the form that this verifier does not know.
    pub unknown_form_members: Vec<String>,
    /// Who the signer says they are.
    pub signer: Signer,
    /// Both public keys of the signer.
    pub keys: Keys,
    /// The time of signing on the clock of the signer, in Unix seconds.
    pub signed_at: u64,
}

impl Submission {
    /// Returns each entry whose attached file has these bytes.
    pub fn entries_with_file(&self, digest: &FileDigest) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(
            |entry| matches!(&entry.answer, Some(Answer::File(file)) if file.agrees_with(digest)),
        )
    }
}

/// The size and the hash of a file, to compare with an attached file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileDigest {
    /// The number of bytes.
    pub size: u64,
    /// The SHA-512 hash of the bytes.
    pub sha512: [u8; 64],
}

/// Calculates a [`FileDigest`] from parts of a file, so that a large file does
/// not have to be in memory.
#[derive(Clone, Debug, Default)]
pub struct FileHasher {
    size: u64,
    hash: Sha512,
}

impl FileHasher {
    /// Adds the next bytes of the file.
    pub fn update(&mut self, bytes: &[u8]) {
        self.size = self.size.saturating_add(bytes.len() as u64);
        self.hash.update(bytes);
    }

    /// Returns the size and the hash of all bytes.
    #[must_use]
    pub fn finish(self) -> FileDigest {
        FileDigest {
            size: self.size,
            sha512: self.hash.finalize().into(),
        }
    }
}

/// Checks a file with the nine steps of the format.
pub fn verify(file: &[u8]) -> Outcome {
    match check(file) {
        Ok(submission) => Outcome::Valid(Box::new(submission)),
        Err(Stop::NotValid(step, reason)) => Outcome::NotValid(Failure { step, reason }),
        Err(Stop::NotSupported(step, reason)) => Outcome::NotSupported(Failure { step, reason }),
    }
}

/// Why the check stops: the step and the reason.
enum Stop {
    NotValid(u8, String),
    NotSupported(u8, String),
}

fn not_valid(step: u8, reason: impl Into<String>) -> Stop {
    Stop::NotValid(step, reason.into())
}

fn check(file: &[u8]) -> Result<Submission, Stop> {
    // Step 1: the file.
    if file.len() > MAX_FILE_BYTES {
        return Err(not_valid(1, "the file has more than 16 MiB"));
    }
    let file = json::parse(file).map_err(|reason| not_valid(1, reason))?;
    let file = file
        .as_object()
        .ok_or_else(|| not_valid(1, "the file is not an object"))?;
    let payload_text = file
        .get("payload")
        .and_then(Value::as_text)
        .ok_or_else(|| not_valid(1, "the file has no text `payload`"))?;
    let payload_bytes =
        base64url(payload_text).ok_or_else(|| not_valid(1, "`payload` is not base64url"))?;

    // Step 2: the payload as JSON.
    let payload = json::parse(&payload_bytes).map_err(|reason| not_valid(2, reason))?;
    let payload = payload
        .as_object()
        .ok_or_else(|| not_valid(2, "the payload is not an object"))?;

    check_version(payload)?;
    let signatures = read_signatures(file)?;
    let keys = check_signatures(payload, payload_text, &signatures)?;
    check_form_version(payload)?;

    // Steps 8 and 9: the content.
    let content = payload::Content::read(payload).map_err(|reason| not_valid(8, reason))?;
    let entries = answers::join(content.definition, &content.answers)
        .map_err(|reason| not_valid(9, reason))?;

    Ok(Submission {
        commitment: Sha512::digest(&payload_bytes).into(),
        request: content.request,
        form_version_id: content.form_version_id,
        entries,
        unknown_form_members: content.unknown_form_members,
        signer: content.signer,
        keys,
        signed_at: content.signed_at,
        payload: payload_bytes,
    })
}

/// Step 3: the version and the level.
fn check_version(payload: &Object) -> Result<(), Stop> {
    match payload.get("version").and_then(Value::as_whole) {
        Some(1) => {}
        Some(_) => {
            return Err(Stop::NotSupported(
                3,
                "this verifier does not know the version of the file".to_owned(),
            ));
        }
        None => return Err(not_valid(3, "`version` is not a whole number")),
    }
    match payload.get("level").and_then(Value::as_text) {
        Some("simple") => Ok(()),
        Some("advanced") => Err(Stop::NotSupported(
            3,
            "this verifier does not know the level `advanced`".to_owned(),
        )),
        _ => Err(not_valid(3, "`level` is not a level of this format")),
    }
}

/// The two texts of `signature`, each with the header that belongs to it.
struct Signatures<'a> {
    ed25519: &'a str,
    ml_dsa_65: &'a str,
}

/// Steps 4 and 5: the members of the file and the two headers.
fn read_signatures(file: &Object) -> Result<Signatures<'_>, Stop> {
    const WRONG: &str = "the file does not have exactly a payload and two signatures";
    let wrong = || not_valid(4, WRONG);

    // `payload` is there, so two members are `payload` and `signatures`.
    let list = file
        .get("signatures")
        .and_then(Value::as_list)
        .ok_or_else(wrong)?;
    let [first, second] = list else {
        return Err(wrong());
    };
    if file.len() != 2 {
        return Err(wrong());
    }

    let (first_header, first_signature) = signature_members(first).ok_or_else(wrong)?;
    let (second_header, second_signature) = signature_members(second).ok_or_else(wrong)?;

    match (first_header, second_header) {
        (ED25519_HEADER, ML_DSA_65_HEADER) => Ok(Signatures {
            ed25519: first_signature,
            ml_dsa_65: second_signature,
        }),
        (ML_DSA_65_HEADER, ED25519_HEADER) => Ok(Signatures {
            ed25519: second_signature,
            ml_dsa_65: first_signature,
        }),
        _ => Err(not_valid(
            5,
            "the two headers are not the two headers of the format",
        )),
    }
}

/// Reads `protected` and `signature` when there is no other member.
fn signature_members(signature: &Value) -> Option<(&str, &str)> {
    let members = signature.as_object().filter(|members| members.len() == 2)?;
    Some((
        members.get("protected")?.as_text()?,
        members.get("signature")?.as_text()?,
    ))
}

/// Step 6: both signatures. One valid signature is not sufficient.
fn check_signatures(
    payload: &Object,
    payload_text: &str,
    signatures: &Signatures<'_>,
) -> Result<Keys, Stop> {
    let key = |name: &str| payload.get("keys")?.as_object()?.get(name)?.as_text();

    let ed25519 = key("ed25519")
        .and_then(base64url_array::<32>)
        .ok_or_else(|| not_valid(6, "the payload has no Ed25519 key"))?;
    let ml_dsa_65 = key("mlDsa65")
        .and_then(base64url_array::<1952>)
        .ok_or_else(|| not_valid(6, "the payload has no ML-DSA-65 key"))?;

    let message = |header: &str| format!("{header}.{payload_text}").into_bytes();
    let ed25519_result = base64url_array::<64>(signatures.ed25519)
        .is_some_and(|signature| ed25519_is_valid(&ed25519, &message(ED25519_HEADER), &signature));
    if !ed25519_result {
        return Err(not_valid(6, "the Ed25519 signature is not valid"));
    }
    let ml_dsa_65_result = base64url_array::<3309>(signatures.ml_dsa_65).is_some_and(|signature| {
        ml_dsa_65_is_valid(&ml_dsa_65, &message(ML_DSA_65_HEADER), &signature)
    });
    if !ml_dsa_65_result {
        return Err(not_valid(6, "the ML-DSA-65 signature is not valid"));
    }

    Ok(Keys {
        ed25519,
        ml_dsa_65: Box::new(ml_dsa_65),
    })
}

/// Step 7: the version of the form and the types of its fields.
fn check_form_version(payload: &Object) -> Result<(), Stop> {
    let definition = payload
        .get("form")
        .and_then(Value::as_object)
        .and_then(|form| form.get("definition"))
        .and_then(Value::as_object)
        .ok_or_else(|| not_valid(7, "the payload has no definition of the form"))?;
    match definition.get("schemaVersion").and_then(Value::as_whole) {
        Some(1) => {}
        Some(_) => {
            return Err(Stop::NotSupported(
                7,
                "this verifier does not know the version of the form".to_owned(),
            ));
        }
        None => {
            return Err(not_valid(
                7,
                "`schemaVersion` of the form is not a whole number",
            ));
        }
    }

    let types = definition
        .get("fields")
        .and_then(Value::as_list)
        .and_then(|fields| {
            fields
                .iter()
                .map(|field| field.as_object()?.get("type")?.as_text())
                .collect::<Option<Vec<_>>>()
        })
        .ok_or_else(|| {
            not_valid(
                7,
                "`fields` of the form is not a list of fields with a type",
            )
        })?;
    if types.iter().all(|name| TypeName::read(name).is_some()) {
        Ok(())
    } else {
        Err(Stop::NotSupported(
            7,
            "this verifier does not know a field type of the form".to_owned(),
        ))
    }
}
