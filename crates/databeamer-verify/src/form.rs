//! The definition of the form: step 8 for `form.definition`.

use std::collections::{BTreeSet, HashSet};

use crate::json::Value;
use crate::members::{Broken, Members, filled, text, text_with};

/// Members that the verifier knows and that have no effect on the check.
const NO_EFFECT: [&str; 13] = [
    "id",
    "version",
    "name",
    "defaultValue",
    "min",
    "max",
    "step",
    "slider",
    "range",
    "mustBeTrue",
    "defaultToday",
    "acceptedTypes",
    "allowDrawn",
];

/// Members of the definition that the check uses.
const OF_DEFINITION: [&str; 3] = ["schemaVersion", "signatureLevel", "fields"];

/// Members of a field that the check uses.
const OF_FIELD: [&str; 12] = [
    "id",
    "type",
    "orderKey",
    "label",
    "placeholder",
    "description",
    "required",
    "hidden",
    "timePicker",
    "selectType",
    "options",
    "statement",
];

/// Members of an option of a selection.
const OF_OPTION: [&str; 2] = ["value", "label"];

/// The type of a field, with the members that only this type uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldType {
    /// One line of text.
    Text,
    /// Text of more lines.
    TextArea,
    /// An email address.
    Email,
    /// A number.
    Number,
    /// Yes or no.
    Boolean,
    /// One of these options.
    SelectOne(Vec<Choice>),
    /// One of these options or more.
    SelectMany(Vec<Choice>),
    /// A date.
    Date,
    /// A date and a time.
    DateTime,
    /// An attached file.
    File,
    /// A signature under a statement.
    Signature {
        /// The statement that the form shows.
        statement: String,
    },
}

/// The value of `type` of a field.
#[derive(Clone, Copy)]
pub(crate) enum TypeName {
    Text,
    TextArea,
    Email,
    Number,
    Boolean,
    Select,
    DateTime,
    File,
    Signature,
}

impl TypeName {
    /// Reads a type. Step 7 refuses a form with another type.
    pub(crate) fn read(name: &str) -> Option<Self> {
        match name {
            "text" => Some(Self::Text),
            "textarea" => Some(Self::TextArea),
            "email" => Some(Self::Email),
            "number" => Some(Self::Number),
            "boolean" => Some(Self::Boolean),
            "select" => Some(Self::Select),
            "datetime" => Some(Self::DateTime),
            "file" => Some(Self::File),
            "signature" => Some(Self::Signature),
            _ => None,
        }
    }
}

/// An option of a selection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    /// The value that the answer holds.
    pub value: String,
    /// The text that the form shows.
    pub label: String,
}

/// A field of the form, as the program of the signer wrote it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// The ID of the field. It is unique in the form.
    pub id: String,
    /// The type of the field.
    pub field_type: FieldType,
    /// The name of the field that the form shows.
    pub label: Option<String>,
    /// The text inside an empty field.
    pub placeholder: Option<String>,
    /// The explanation of the field.
    pub description: Option<String>,
    /// If the form asks for an answer.
    pub required: bool,
    /// If the client did not show the field to the signer.
    pub hidden: bool,
}

/// A definition that obeys each rule of the format.
pub(crate) struct Definition {
    pub(crate) level_is_simple: bool,
    /// The fields in the order in which the form shows them.
    pub(crate) fields: Vec<Field>,
    /// The names of members that the verifier does not know.
    pub(crate) unknown: BTreeSet<String>,
}

impl Definition {
    pub(crate) fn read(value: &Value) -> Result<Self, Broken> {
        let definition = Members::of(value, "the definition of the form")?;
        let level_is_simple = definition
            .optional("signatureLevel", |level| match level.as_text()? {
                "simple" => Some(true),
                "advanced" => Some(false),
                _ => None,
            })?
            .unwrap_or(true);

        let mut unknown = BTreeSet::new();
        let mut names = |members: Members<'_>, known: &[&str]| {
            unknown.extend(members.unknown(known).map(str::to_owned));
        };
        names(definition, &[&OF_DEFINITION[..], &NO_EFFECT].concat());

        let mut fields = Vec::new();
        for (index, value) in definition
            .necessary("fields", Value::as_list)?
            .iter()
            .enumerate()
        {
            let place = format!("field {} of the form", index + 1);
            let members = Members::of(value, &place)?;
            names(members, &[&OF_FIELD[..], &NO_EFFECT].concat());

            for option in members
                .optional("options", Value::as_list)?
                .unwrap_or_default()
            {
                names(Members::of(option, "an option of the form")?, &OF_OPTION);
            }
            fields.push(read_field(members, &place)?);
        }
        if fields.is_empty() {
            return Err("the form has no fields".to_owned());
        }

        let mut ids = HashSet::new();
        if !fields
            .iter()
            .all(|(_, field)| ids.insert(field.id.as_str()))
        {
            return Err("two fields of the form have the same `id`".to_owned());
        }
        let mut order_keys = HashSet::new();
        if !fields
            .iter()
            .all(|(order_key, _)| order_keys.insert(order_key.as_str()))
        {
            return Err("two fields of the form have the same `orderKey`".to_owned());
        }

        // Each order key is ASCII, so this compares the bytes.
        fields.sort_by(|(first, _), (second, _)| first.cmp(second));
        Ok(Self {
            level_is_simple,
            fields: fields.into_iter().map(|(_, field)| field).collect(),
            unknown,
        })
    }
}

/// Reads a field and its `orderKey`.
///
/// A member has its type in each field, also in a field where it has no effect.
/// A client does not show such a member, so [`Field`] does not have it.
fn read_field(members: Members<'_>, place: &str) -> Result<(String, Field), Broken> {
    let order_key = members.necessary(
        "orderKey",
        text_with(|key| !key.is_empty() && key.bytes().all(|byte| byte.is_ascii_graphic())),
    )?;
    let has_time = members
        .optional("timePicker", Value::as_bool)?
        .unwrap_or(false);
    let has_many = members
        .optional("selectType", |kind| match kind.as_text()? {
            "single" => Some(false),
            "multiple" => Some(true),
            _ => None,
        })?
        .unwrap_or(false);
    let options = members
        .optional("options", Value::as_list)?
        .map(|options| read_options(options, place))
        .transpose()?;
    let statement = members.optional("statement", filled)?;
    let hidden = members.optional("hidden", Value::as_bool)?.unwrap_or(false);

    let name = members.necessary("type", |name| TypeName::read(name.as_text()?))?;
    let field_type = match name {
        TypeName::Text => FieldType::Text,
        TypeName::TextArea => FieldType::TextArea,
        TypeName::Email => FieldType::Email,
        TypeName::Number => FieldType::Number,
        TypeName::Boolean => FieldType::Boolean,
        TypeName::DateTime if has_time => FieldType::DateTime,
        TypeName::DateTime => FieldType::Date,
        TypeName::File => FieldType::File,
        TypeName::Select => {
            let options =
                options.ok_or_else(|| format!("{place} is a selection without `options`"))?;
            if has_many {
                FieldType::SelectMany(options)
            } else {
                FieldType::SelectOne(options)
            }
        }
        TypeName::Signature if hidden => return Err(format!("{place} is a hidden signature")),
        TypeName::Signature => FieldType::Signature {
            statement: statement
                .ok_or_else(|| format!("{place} is a signature without `statement`"))?,
        },
    };

    let field = Field {
        id: members.necessary("id", filled)?,
        field_type,
        label: members.optional("label", text)?,
        placeholder: members.optional("placeholder", text)?,
        description: members.optional("description", text)?,
        required: members
            .optional("required", Value::as_bool)?
            .unwrap_or(true),
        hidden,
    };
    Ok((order_key, field))
}

fn read_options(options: &[Value], place: &str) -> Result<Vec<Choice>, Broken> {
    let mut values = HashSet::new();
    let mut choices = Vec::new();
    for option in options {
        let members = Members::of(option, "an option of the form")?;
        let choice = Choice {
            value: members.necessary("value", filled)?,
            label: members.necessary("label", text)?,
        };
        if !values.insert(choice.value.clone()) {
            return Err(format!("{place} has two options with the same `value`"));
        }
        choices.push(choice);
    }
    Ok(choices)
}
