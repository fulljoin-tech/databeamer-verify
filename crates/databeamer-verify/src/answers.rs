//! The answers and how they agree with the form: step 9.

use std::collections::{HashMap, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::FileDigest;
use crate::form::{Choice, Definition, Field, FieldType};
use crate::json::Value;
use crate::members::{Broken, Members, filled, text_with};
use crate::signature::base64url_array;
use crate::text::{has_visible_character, is_date, is_date_time, is_file_id};

const PNG_PREFIX: &str = "data:image/png;base64,";
const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";

/// A field of the form with the answer of the signer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The field, as the program of the signer wrote it.
    pub field: Field,
    /// The answer, or nothing when the field has no answer.
    pub answer: Option<Answer>,
}

/// An answer. Its kind agrees with the type of its field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The answer of a text field or an email field.
    Text(String),
    /// A number, as the text of RFC 8785.
    Number(String),
    /// Yes or no.
    Boolean(bool),
    /// The options that the signer selected.
    Choices(Vec<Choice>),
    /// A date without a time zone, as `YYYY-MM-DD`.
    Date(String),
    /// A date and a time without a time zone, as `YYYY-MM-DDThh:mm`.
    DateTime(String),
    /// An attached file.
    File(AttachedFile),
    /// The signature under the statement of the field.
    Signature {
        /// The name that the signer typed.
        typed_name: String,
        /// The drawing: bytes that start as a PNG image. Nothing else of the
        /// image is checked.
        drawn: Option<Vec<u8>>,
    },
}

/// What the file says about an attached file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachedFile {
    /// The ID of the file in Databeamer, as hexadecimal text.
    pub file_id: String,
    /// The name that the client showed.
    pub name: String,
    /// The number of bytes.
    pub size: u64,
    /// The SHA-512 hash of the bytes.
    pub sha512: [u8; 64],
}

impl AttachedFile {
    /// Tells if a given file has the same size and the same hash.
    #[must_use]
    pub fn agrees_with(&self, digest: &FileDigest) -> bool {
        self.size == digest.size && self.sha512 == digest.sha512
    }
}

/// An entry of `answers` that has the correct members.
pub(crate) struct RawEntry<'a> {
    field: &'a str,
    hidden: bool,
    value: Option<&'a Value>,
}

impl<'a> RawEntry<'a> {
    /// Reads the list `answers`. This is a part of step 8.
    pub(crate) fn read_all(entries: &'a [Value]) -> Result<Vec<Self>, Broken> {
        entries
            .iter()
            .map(|entry| {
                let members =
                    Members::of(entry, "an answer")?.only(&["field", "hidden", "value"])?;
                Ok(Self {
                    field: members.necessary("field", Value::as_text)?,
                    hidden: members.necessary("hidden", Value::as_bool)?,
                    value: members.optional("value", Some)?,
                })
            })
            .collect()
    }
}

/// Joins each field with its answer.
pub(crate) fn join(definition: Definition, answers: &[RawEntry<'_>]) -> Result<Vec<Entry>, Broken> {
    if !definition.level_is_simple {
        return Err("`signatureLevel` of the form is not equal to `level`".to_owned());
    }
    let same_fields = definition.fields.len() == answers.len()
        && definition
            .fields
            .iter()
            .zip(answers)
            .all(|(field, answer)| field.id == answer.field);
    if !same_fields {
        return Err(
            "`answers` does not have one entry for each field in the order of the form".to_owned(),
        );
    }

    let mut entries = Vec::new();
    let mut file_ids = HashSet::new();
    for (index, (field, raw)) in definition.fields.into_iter().zip(answers).enumerate() {
        let number = index + 1;
        if field.hidden != raw.hidden {
            return Err(format!(
                "`hidden` of answer {number} is not equal to `hidden` of its field"
            ));
        }

        let answer = raw
            .value
            .map(|value| {
                read_answer(&field, value).ok_or_else(|| {
                    format!("the value of answer {number} does not agree with its field")
                })
            })
            .transpose()?;
        if let Some(Answer::File(file)) = &answer
            && !file_ids.insert(file.file_id.clone())
        {
            return Err("two answers have the same `fileId`".to_owned());
        }
        if matches!(field.field_type, FieldType::Signature { .. })
            && field.required
            && answer.is_none()
        {
            return Err(format!(
                "answer {number} is a required signature without a value"
            ));
        }
        entries.push(Entry { field, answer });
    }

    let is_signed = entries
        .iter()
        .any(|entry| matches!(entry.answer, Some(Answer::Signature { .. })));
    if !is_signed {
        return Err("no signature field has a value".to_owned());
    }
    Ok(entries)
}

/// Reads a value as the type of its field asks.
fn read_answer(field: &Field, value: &Value) -> Option<Answer> {
    match &field.field_type {
        FieldType::Text | FieldType::TextArea | FieldType::Email => filled(value).map(Answer::Text),
        FieldType::Number => match value {
            Value::Number(number) => Some(Answer::Number(number.clone())),
            _ => None,
        },
        FieldType::Boolean => value.as_bool().map(Answer::Boolean),
        FieldType::SelectOne(options) => {
            let value = value.as_text()?;
            let choice = options.iter().find(|choice| choice.value == value)?;
            Some(Answer::Choices(vec![choice.clone()]))
        }
        FieldType::SelectMany(options) => {
            // Each selected option leaves the map. So a second selection finds
            // nothing, and a file cannot ask for many copies of one label.
            let mut left: HashMap<&str, &Choice> = options
                .iter()
                .map(|choice| (choice.value.as_str(), choice))
                .collect();
            let choices = value
                .as_list()?
                .iter()
                .map(|value| left.remove(value.as_text()?).cloned())
                .collect::<Option<Vec<_>>>()?;
            (!choices.is_empty()).then_some(Answer::Choices(choices))
        }
        FieldType::Date => text_with(is_date)(value).map(Answer::Date),
        FieldType::DateTime => text_with(is_date_time)(value).map(Answer::DateTime),
        FieldType::File => read_file(value).ok().map(Answer::File),
        FieldType::Signature { .. } => read_signature(value).ok(),
    }
}

fn read_file(value: &Value) -> Result<AttachedFile, Broken> {
    let file = Members::of(value, "a file")?.only(&["fileId", "name", "size", "sha512"])?;
    Ok(AttachedFile {
        file_id: file.necessary("fileId", text_with(is_file_id))?,
        name: file.necessary("name", filled)?,
        size: file.necessary("size", Value::as_whole)?,
        sha512: file.necessary("sha512", |hash| base64url_array(hash.as_text()?))?,
    })
}

fn read_signature(value: &Value) -> Result<Answer, Broken> {
    let signature = Members::of(value, "a signature")?.only(&["typedName", "drawn"])?;
    Ok(Answer::Signature {
        typed_name: signature.necessary("typedName", text_with(has_visible_character))?,
        drawn: signature.optional("drawn", |image| {
            let bytes = STANDARD
                .decode(image.as_text()?.strip_prefix(PNG_PREFIX)?)
                .ok()?;
            bytes.starts_with(PNG_SIGNATURE).then_some(bytes)
        })?,
    })
}
