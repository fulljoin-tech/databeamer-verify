//! A small JSON parser that obeys the rules for JSON of the format.
//!
//! A general JSON library accepts texts that this format refuses, for example
//! two members with one name. Two programs can then read two different contents
//! from one file. This parser refuses each such text.

use std::collections::BTreeMap;

/// The number of levels of objects and arrays that a text can have.
const MAX_DEPTH: usize = 32;

/// The largest whole number that each JSON program reads exactly: 2^53 - 1.
const MAX_WHOLE: u64 = (1 << 53) - 1;

/// The members of a JSON object. The parser refuses two members with one name.
pub(crate) type Object = BTreeMap<String, Value>;

/// A JSON value. There is no `null`, because the format refuses it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Bool(bool),
    /// The text of a number. It is always the text that RFC 8785 gives.
    Number(String),
    Text(String),
    List(Vec<Value>),
    Object(Object),
}

impl Value {
    pub(crate) fn as_object(&self) -> Option<&Object> {
        match self {
            Self::Object(members) => Some(members),
            _ => None,
        }
    }

    pub(crate) fn as_list(&self) -> Option<&[Self]> {
        match self {
            Self::List(items) => Some(items),
            _ => None,
        }
    }

    pub(crate) fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// Returns a whole number from 0 to 2^53 - 1.
    pub(crate) fn as_whole(&self) -> Option<u64> {
        match self {
            // The text of a number is canonical. So a whole number in this
            // range has digits only.
            Self::Number(text) => text.parse().ok().filter(|number| *number <= MAX_WHOLE),
            _ => None,
        }
    }
}

/// Reads one JSON value from `bytes`.
///
/// # Errors
///
/// Returns the rule that the text breaks.
pub(crate) fn parse(bytes: &[u8]) -> Result<Value, &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "the text is not valid UTF-8")?;
    let mut parser = Parser { rest: text };

    parser.skip_space();
    let value = parser.value(0)?;
    parser.skip_space();

    if parser.rest.is_empty() {
        Ok(value)
    } else {
        Err("there is more text after the JSON value")
    }
}

struct Parser<'a> {
    rest: &'a str,
}

impl Parser<'_> {
    fn skip_space(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t', '\n', '\r']);
    }

    /// Takes `token` when the rest of the text starts with it.
    fn take(&mut self, token: &str) -> bool {
        match self.rest.strip_prefix(token) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    /// `depth` is the number of objects and arrays around this value.
    fn value(&mut self, depth: usize) -> Result<Value, &'static str> {
        if self.take("{") {
            return self.object(deeper(depth)?);
        }
        if self.take("[") {
            return self.list(deeper(depth)?);
        }
        if self.take("\"") {
            return self.text().map(Value::Text);
        }
        if self.take("true") {
            return Ok(Value::Bool(true));
        }
        if self.take("false") {
            return Ok(Value::Bool(false));
        }
        if self.rest.starts_with("null") {
            return Err("a value is null");
        }
        self.number()
    }

    fn object(&mut self, depth: usize) -> Result<Value, &'static str> {
        let mut members = Object::new();

        self.skip_space();
        if self.take("}") {
            return Ok(Value::Object(members));
        }
        loop {
            self.skip_space();
            if !self.take("\"") {
                return Err("a member of an object has no name");
            }
            let name = self.text()?;

            self.skip_space();
            if !self.take(":") {
                return Err("there is no colon after the name of a member");
            }
            self.skip_space();
            let value = self.value(depth)?;
            if members.insert(name, value).is_some() {
                return Err("an object has two members with the same name");
            }

            self.skip_space();
            if self.take("}") {
                return Ok(Value::Object(members));
            }
            if !self.take(",") {
                return Err("an object has no comma or closing brace");
            }
        }
    }

    fn list(&mut self, depth: usize) -> Result<Value, &'static str> {
        let mut items = Vec::new();

        self.skip_space();
        if self.take("]") {
            return Ok(Value::List(items));
        }
        loop {
            self.skip_space();
            items.push(self.value(depth)?);

            self.skip_space();
            if self.take("]") {
                return Ok(Value::List(items));
            }
            if !self.take(",") {
                return Err("an array has no comma or closing bracket");
            }
        }
    }

    /// Reads the rest of a string, after its first quotation mark.
    fn text(&mut self) -> Result<String, &'static str> {
        let mut text = String::new();
        loop {
            let mut characters = self.rest.chars();
            let character = characters.next().ok_or("a string has no end")?;
            self.rest = characters.as_str();

            match character {
                '"' => return Ok(text),
                '\\' => text.push(self.escape()?),
                '\0'..='\u{1f}' => return Err("a string has a control character"),
                _ => text.push(character),
            }
        }
    }

    /// Reads the rest of an escape, after its backslash.
    fn escape(&mut self) -> Result<char, &'static str> {
        let mut characters = self.rest.chars();
        let character = characters.next().ok_or("a string has no end")?;
        self.rest = characters.as_str();

        match character {
            '"' | '\\' | '/' => Ok(character),
            'b' => Ok('\u{8}'),
            'f' => Ok('\u{c}'),
            'n' => Ok('\n'),
            'r' => Ok('\r'),
            't' => Ok('\t'),
            'u' => self.unicode_escape(),
            _ => Err("a string has an unknown escape"),
        }
    }

    fn unicode_escape(&mut self) -> Result<char, &'static str> {
        const HALF: &str = "an escape gives half of a surrogate pair";

        let first = self.four_digits()?;
        if !(0xd800..=0xdfff).contains(&first) {
            return char::from_u32(first).ok_or(HALF);
        }

        // Two escapes together give one character above U+FFFF.
        if first > 0xdbff || !self.take("\\u") {
            return Err(HALF);
        }
        let second = self.four_digits()?;
        if !(0xdc00..=0xdfff).contains(&second) {
            return Err(HALF);
        }
        char::from_u32(0x1_0000 + ((first - 0xd800) << 10) + (second - 0xdc00)).ok_or(HALF)
    }

    fn four_digits(&mut self) -> Result<u32, &'static str> {
        const WRONG: &str = "an escape does not have four hexadecimal digits";

        let (digits, rest) = self.rest.split_at_checked(4).ok_or(WRONG)?;
        // `from_str_radix` also accepts a plus sign.
        if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(WRONG);
        }
        self.rest = rest;
        u32::from_str_radix(digits, 16).map_err(|_| WRONG)
    }

    fn number(&mut self) -> Result<Value, &'static str> {
        let end = self
            .rest
            .find(|character: char| !matches!(character, '0'..='9' | '+' | '-' | '.' | 'e' | 'E'))
            .unwrap_or(self.rest.len());
        let (text, rest) = self
            .rest
            .split_at_checked(end)
            .ok_or("a value is not JSON")?;
        let number: f64 = text.parse().map_err(|_| "a value is not JSON")?;

        // One number has one text: the text of ECMAScript, which RFC 8785 uses.
        // This also refuses each text that is a number for Rust and not for
        // JSON, for example `+1` or `01`.
        if !number.is_finite() || ryu_js::Buffer::new().format_finite(number) != text {
            return Err("a number does not have the text of RFC 8785");
        }
        self.rest = rest;
        Ok(Value::Number(text.to_owned()))
    }
}

fn deeper(depth: usize) -> Result<usize, &'static str> {
    if depth < MAX_DEPTH {
        Ok(depth + 1)
    } else {
        Err("the objects and arrays are more than 32 levels deep")
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn refused(text: &str) -> &'static str {
        parse(text.as_bytes()).expect_err(text)
    }

    #[test]
    fn reads_each_kind_of_value() {
        let value = parse(b" {\"a\": [1, -2.5, true, false, \"x\"], \"b\": {}} \n").unwrap();

        let members = value.as_object().unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!(
            members["a"],
            Value::List(vec![
                Value::Number("1".into()),
                Value::Number("-2.5".into()),
                Value::Bool(true),
                Value::Bool(false),
                Value::Text("x".into()),
            ])
        );
    }

    #[test]
    fn refuses_two_members_with_one_name() {
        let reason = "an object has two members with the same name";
        assert_eq!(refused(r#"{"a":1,"a":1}"#), reason);
        assert_eq!(refused(r#"{"a":1,"\u0061":2}"#), reason);
        assert_eq!(refused(r#"[{"b":{"a":1,"b":2,"a":3}}]"#), reason);
    }

    #[test]
    fn refuses_other_texts() {
        for text in [
            "",
            " ",
            "null",
            "[null]",
            "nul",
            "tru",
            "{",
            "[",
            "[1",
            "[1,]",
            "[,1]",
            "[1 2]",
            "{\"a\"}",
            "{\"a\":}",
            "{\"a\":1,}",
            "{a:1}",
            "{\"a\" 1}",
            "{\"a\":1 \"b\":2}",
            "'a'",
            "\"a",
            "\"\u{1}\"",
            "\"\n\"",
            "\"\\x\"",
            "\"\\u12\"",
            "\"\\u+123\"",
            "\"\\u12é4\"",
            "1 1",
            "{}{}",
            "{} x",
            "\u{feff}{}",
            "\u{a0}1",
            "NaN",
            "Infinity",
            "-",
            "//a\n1",
        ] {
            refused(text);
        }
        assert!(parse(b"\"\xff\"").is_err());
    }

    #[test]
    fn reads_escapes() {
        let value = parse(br#""\"\\\/\b\f\n\r\t\u00e9\ud83d\ude00""#).unwrap();
        assert_eq!(value.as_text(), Some("\"\\/\u{8}\u{c}\n\r\té😀"));
    }

    #[test]
    fn refuses_half_of_a_surrogate_pair() {
        for text in [
            r#""\ud83d""#,
            r#""\ude00""#,
            r#""\ud83dx""#,
            r#""\ud83d\n""#,
            r#""\ud83d\u0041""#,
            r#""\ud83d\ud83d""#,
            r#""\ude00\ud83d""#,
        ] {
            assert_eq!(refused(text), "an escape gives half of a surrogate pair");
        }
    }

    #[test]
    fn limits_the_depth() {
        let nested = |levels: usize| format!("{}{}", "[".repeat(levels), "]".repeat(levels));
        assert!(parse(nested(32).as_bytes()).is_ok());
        assert_eq!(
            refused(&nested(33)),
            "the objects and arrays are more than 32 levels deep"
        );
        refused(&"[".repeat(2_000_000));
        refused(&"{\"a\":".repeat(300_000));
    }

    #[test]
    fn accepts_one_text_for_each_number() {
        // The first group is from appendix B of RFC 8785.
        for text in [
            "0",
            "5e-324",
            "-5e-324",
            "1.7976931348623157e+308",
            "-1.7976931348623157e+308",
            "9007199254740992",
            "-9007199254740992",
            "295147905179352830000",
            "9.999999999999997e+22",
            "1e+23",
            "1.0000000000000001e+23",
            "999999999999999700000",
            "999999999999999900000",
            "1e+21",
            "9.999999999999997e-7",
            "0.000001",
            "333333333.3333332",
            "333333333.33333325",
            "-0.0000033333333333333333",
            "1424953923781206.2", // end of the group
            // Two texts are equally close to this number. The last digit is even.
            "974728836547066.2",
            "42.5",
            "0.01",
            "100",
            "1e-7",
            "123456789012345680000",
        ] {
            assert_eq!(parse(text.as_bytes()), Ok(Value::Number(text.into())));
        }
        for text in [
            "-0",
            "0.0",
            "1.0",
            "1.50",
            "1e2",
            "1E2",
            "1e21",
            "1e+2",
            "01",
            "+1",
            ".5",
            "1.",
            "0.0000001",
            "1e400",
            "-1e400",
            "9007199254740993",
            "0.1000000000000000055",
            "1e",
            "1000000000000000000000",
            "974728836547066.3",
            "--1",
            "1-",
            "0x10",
            "1_0",
        ] {
            refused(text);
        }
    }

    #[test]
    fn whole_numbers_stop_at_the_largest_exact_one() {
        let whole = |text: &str| parse(text.as_bytes()).unwrap().as_whole();
        assert_eq!(whole("0"), Some(0));
        assert_eq!(whole("9007199254740991"), Some(9_007_199_254_740_991));
        assert_eq!(whole("9007199254740992"), None);
        assert_eq!(whole("-1"), None);
        assert_eq!(whole("1.5"), None);
        assert_eq!(whole("1e+21"), None);
        assert_eq!(whole("\"1\""), None);
    }

    /// Compares a value with the value of a general JSON library.
    fn same(ours: &Value, theirs: &serde_json::Value) -> bool {
        match (ours, theirs) {
            (Value::Bool(a), serde_json::Value::Bool(b)) => a == b,
            (Value::Text(a), serde_json::Value::String(b)) => a == b,
            (Value::Number(a), serde_json::Value::Number(b)) => a.parse::<f64>().ok() == b.as_f64(),
            (Value::List(a), serde_json::Value::Array(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b))
            }
            (Value::Object(a), serde_json::Value::Object(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .all(|(name, a)| b.get(name).is_some_and(|b| same(a, b)))
            }
            _ => false,
        }
    }

    fn any_json() -> impl Strategy<Value = serde_json::Value> {
        let leaf = prop_oneof![
            any::<bool>().prop_map(serde_json::Value::from),
            any::<i32>().prop_map(serde_json::Value::from),
            any::<String>().prop_map(serde_json::Value::from),
        ];
        leaf.prop_recursive(6, 60, 6, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..6).prop_map(serde_json::Value::from),
                prop::collection::btree_map(any::<String>(), inner, 0..6)
                    .prop_map(|members| members.into_iter().collect()),
            ]
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4000))]

        #[test]
        fn reads_what_a_general_library_writes(value in any_json()) {
            for text in [value.to_string(), serde_json::to_string_pretty(&value).unwrap()] {
                prop_assert!(same(&parse(text.as_bytes()).unwrap(), &value));
            }
        }

        /// The texts have many JSON tokens, so the parser accepts a part of them.
        #[test]
        fn accepts_nothing_that_a_general_library_refuses(
            text in r#"([\[\]{},: ]|"[a-c]?"|"\\u00[46][1-3]"|true|false|null|-?[0-9.e+]{1,4}){0,12}"#
        ) {
            if let Ok(ours) = parse(text.as_bytes()) {
                prop_assert!(same(&ours, &serde_json::from_str(&text).unwrap()));
            }
        }

        #[test]
        fn never_panics(bytes in prop::collection::vec(any::<u8>(), 0..200)) {
            let _ = parse(&bytes);
        }
    }
}
