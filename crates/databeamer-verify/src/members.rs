//! Reads the members of a JSON object with the types that the format gives.

use crate::json::{Object, Value};

/// A rule that the content breaks. It never holds text of the file.
pub(crate) type Broken = String;

/// The members of one object, with the name of that object for a reason.
#[derive(Clone, Copy)]
pub(crate) struct Members<'a> {
    object: &'a Object,
    place: &'a str,
}

impl<'a> Members<'a> {
    /// Reads `value` as an object. `place` names it in a reason.
    pub(crate) fn of(value: &'a Value, place: &'a str) -> Result<Self, Broken> {
        value
            .as_object()
            .map(|object| Self { object, place })
            .ok_or_else(|| format!("{place} is not an object"))
    }

    pub(crate) fn from_object(object: &'a Object, place: &'a str) -> Self {
        Self { object, place }
    }

    /// Refuses each member that is not in `known`.
    pub(crate) fn only(self, known: &[&str]) -> Result<Self, Broken> {
        if self.unknown(known).next().is_some() {
            return Err(format!("{} has an unknown member", self.place));
        }
        Ok(self)
    }

    /// Returns the names of the members that are not in `known`.
    pub(crate) fn unknown(self, known: &[&str]) -> impl Iterator<Item = &'a str> {
        self.object
            .keys()
            .map(String::as_str)
            .filter(move |name| !known.contains(name))
    }

    /// Reads a member with `read`, or returns nothing when it is absent.
    pub(crate) fn optional<T>(
        self,
        name: &str,
        read: impl FnOnce(&'a Value) -> Option<T>,
    ) -> Result<Option<T>, Broken> {
        self.object
            .get(name)
            .map(|value| read(value).ok_or_else(|| self.wrong(name)))
            .transpose()
    }

    /// Reads a member with `read`. The member must be there.
    pub(crate) fn necessary<T>(
        self,
        name: &str,
        read: impl FnOnce(&'a Value) -> Option<T>,
    ) -> Result<T, Broken> {
        self.optional(name, read)?
            .ok_or_else(|| format!("{} has no `{name}`", self.place))
    }

    fn wrong(self, name: &str) -> Broken {
        format!("`{name}` of {} has a wrong value", self.place)
    }
}

/// Reads a string.
pub(crate) fn text(value: &Value) -> Option<String> {
    value.as_text().map(str::to_owned)
}

/// Reads a string that is not empty.
pub(crate) fn filled(value: &Value) -> Option<String> {
    text(value).filter(|text| !text.is_empty())
}

/// Reads a string that obeys `rule`.
pub(crate) fn text_with(rule: fn(&str) -> bool) -> impl Fn(&Value) -> Option<String> {
    move |value| text(value).filter(|text| rule(text))
}
