//! Rules for texts: names that a person can see, identifiers and dates.

/// Tells if a character is in the list of invisible characters of the format.
fn is_invisible(character: char) -> bool {
    matches!(
        u32::from(character),
        0x0000..=0x0020
            | 0x007f..=0x00a0
            | 0x00ad
            | 0x034f
            | 0x061c
            | 0x115f
            | 0x1160
            | 0x1680
            | 0x17b4
            | 0x17b5
            | 0x180b..=0x180f
            | 0x2000..=0x200f
            | 0x2028..=0x202f
            | 0x205f..=0x206f
            | 0x2800
            | 0x3000
            | 0x3164
            | 0xfe00..=0xfe0f
            | 0xfeff
            | 0xffa0
            | 0xfff9..=0xfffb
            | 0xe0000..=0xe0fff
    )
}

/// Tells if a character has the Unicode category `Cc`, `Cf`, `Zl` or `Zp`.
fn is_control_or_format(character: char) -> bool {
    character.is_control()
        || matches!(
            u32::from(character),
            0x00ad
                | 0x0600..=0x0605
                | 0x061c
                | 0x06dd
                | 0x070f
                | 0x0890..=0x0891
                | 0x08e2
                | 0x180e
                | 0x200b..=0x200f
                | 0x2028..=0x202e
                | 0x2060..=0x2064
                | 0x2066..=0x206f
                | 0xfeff
                | 0xfff9..=0xfffb
                | 0x110bd
                | 0x110cd
                | 0x13430..=0x1343f
                | 0x1bca0..=0x1bca3
                | 0x1d173..=0x1d17a
                | 0xe0001
                | 0xe0020..=0xe007f
        )
}

/// Tells if a person can see one character of a text or more.
pub(crate) fn has_visible_character(text: &str) -> bool {
    !text.chars().all(is_invisible)
}

/// Writes a text of the file so that a report can show it safely.
///
/// A signer can write any text in a payload of their own. So each character
/// that a person cannot see, or that changes how other text looks, becomes an
/// escape such as `\u{202e}`. A space and a line break stay the same. A report
/// must also make clear which lines belong to the text.
///
/// ```
/// assert_eq!(databeamer_verify::escape("Rob\u{202e}in"), "Rob\\u{202e}in");
/// ```
#[must_use]
pub fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        let stays = matches!(character, ' ' | '\n')
            || !(is_invisible(character) || is_control_or_format(character));
        if stays {
            escaped.push(character);
        } else {
            escaped.extend(character.escape_unicode());
        }
    }
    escaped
}

/// Tells if a text is a UUID in lowercase.
pub(crate) fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        })
}

/// Tells if a text is a ULID: 128 bits in the base 32 of Crockford.
pub(crate) fn is_ulid(text: &str) -> bool {
    text.len() == 26
        && text.starts_with(|first: char| matches!(first, '0'..='7'))
        && text.bytes().all(|byte| {
            matches!(byte, b'0'..=b'9' | b'A'..=b'H' | b'J' | b'K' | b'M' | b'N' | b'P'..=b'T' | b'V'..=b'Z')
        })
}

/// Tells if a text is a date that exists, as `YYYY-MM-DD`.
pub(crate) fn is_date(text: &str) -> bool {
    let Some([year, month, day]) = numbers(text, "dddd-dd-dd") else {
        return false;
    };
    let is_leap_year = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year => 29,
        2 => 28,
        _ => return false,
    };
    year >= 1 && (1..=days).contains(&day)
}

/// Tells if a text is a date and a time that exist, as `YYYY-MM-DDThh:mm`.
pub(crate) fn is_date_time(text: &str) -> bool {
    text.split_once('T').is_some_and(|(date, time)| {
        is_date(date)
            && numbers(time, "dd:dd").is_some_and(|[hour, minute]| hour < 24 && minute < 60)
    })
}

/// Reads the numbers of a text with a fixed form. In `form`, `d` is an ASCII
/// digit, and each other character is itself.
fn numbers<const N: usize>(text: &str, form: &str) -> Option<[u32; N]> {
    let fits = text.len() == form.len()
        && text
            .bytes()
            .zip(form.bytes())
            .all(|(byte, form)| match form {
                b'd' => byte.is_ascii_digit(),
                _ => byte == form,
            });
    if !fits {
        return None;
    }

    let numbers: Vec<u32> = text
        .split(|character: char| !character.is_ascii_digit())
        .filter_map(|digits| digits.parse().ok())
        .collect();
    numbers.try_into().ok()
}

#[cfg(test)]
mod tests {
    use unicode_general_category::{GeneralCategory, get_general_category};

    use super::*;

    #[test]
    fn escapes_each_control_and_format_character() {
        for character in '\0'..=char::MAX {
            let is_in_category = matches!(
                get_general_category(character),
                GeneralCategory::Control
                    | GeneralCategory::Format
                    | GeneralCategory::LineSeparator
                    | GeneralCategory::ParagraphSeparator
            );
            assert_eq!(
                is_control_or_format(character),
                is_in_category,
                "{character:?}"
            );
        }
    }

    #[test]
    fn escapes_only_what_a_person_cannot_see() {
        let text = "Zoë 👍 日本\nline";
        assert_eq!(escape(text), text);
        assert_eq!(
            escape("a\u{1b}[2Jb\rc\u{3164}"),
            "a\\u{1b}[2Jb\\u{d}c\\u{3164}"
        );
        assert_eq!(escape("\u{e0041}\u{2066}"), "\\u{e0041}\\u{2066}");
    }

    #[test]
    fn a_name_needs_a_visible_character() {
        for text in ["", " ", "\u{a0}\u{200b}\t", "\u{3164}", "\u{e0fff}\u{fe0f}"] {
            assert!(!has_visible_character(text), "{text:?}");
        }
        for text in ["R", " . ", "\u{200b}é", "日"] {
            assert!(has_visible_character(text), "{text:?}");
        }
    }

    #[test]
    fn dates_exist() {
        for text in [
            "2026-12-21",
            "0001-01-01",
            "9999-12-31",
            "2024-02-29",
            "2000-02-29",
        ] {
            assert!(is_date(text), "{text}");
        }
        for text in [
            "0000-01-01",
            "2026-13-01",
            "2026-00-10",
            "2026-01-00",
            "2026-01-32",
            "2026-04-31",
            "2026-02-29",
            "1900-02-29",
            "26-12-21",
            "2026-1-21",
            "2026/12/21",
            "2026-12-21 ",
            "+026-12-21",
            "２026-12-21",
            "2026-12-21T10:00",
            "",
        ] {
            assert!(!is_date(text), "{text}");
        }
    }

    #[test]
    fn times_exist() {
        for text in ["2026-12-21T00:00", "2026-12-21T23:59"] {
            assert!(is_date_time(text), "{text}");
        }
        for text in [
            "2026-12-21T24:00",
            "2026-12-21T10:60",
            "2026-12-21T1:00",
            "2026-12-21 10:00",
            "2026-12-21T10:00Z",
            "2026-12-21T10:00:00",
            "2026-12-21",
            "2026-02-30T10:00",
        ] {
            assert!(!is_date_time(text), "{text}");
        }
    }

    #[test]
    fn identifiers_have_one_form() {
        assert!(is_uuid("3f0c1c9e-5a5b-4f0e-9d57-0a4f6a1b2c3d"));
        for text in [
            "3F0C1C9E-5a5b-4f0e-9d57-0a4f6a1b2c3d",
            "3f0c1c9e5a5b4f0e9d570a4f6a1b2c3d",
            "3f0c1c9e-5a5b-4f0e-9d57-0a4f6a1b2c3",
            "3f0c1c9e-5a5b-4f0e-9d57_0a4f6a1b2c3d",
            "",
        ] {
            assert!(!is_uuid(text), "{text}");
        }

        assert!(is_ulid("01KDJ4Q6Z8W3T5V7X9YABCDEFG"));
        for text in [
            "81KDJ4Q6Z8W3T5V7X9YABCDEFG",
            "01KDJ4Q6Z8W3T5V7X9YABCDEFI",
            "01KDJ4Q6Z8W3T5V7X9YABCDEFL",
            "01KDJ4Q6Z8W3T5V7X9YABCDEFO",
            "01KDJ4Q6Z8W3T5V7X9YABCDEFU",
            "01kdj4q6z8w3t5v7x9yabcdefg",
            "01KDJ4Q6Z8W3T5V7X9YABCDEF",
            "",
        ] {
            assert!(!is_ulid(text), "{text}");
        }
    }
}
