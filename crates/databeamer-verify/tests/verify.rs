//! Checks whole files: the example, files that must be refused, and files that
//! need a later verifier. The tests sign each file with the public test keys.

#![allow(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "a test fails with a panic, also in its helper functions"
)]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use databeamer_verify::{
    Answer, FieldType, FileHasher, MAX_FILE_BYTES, Outcome, Signer, Submission, Unlock, verify,
};
use ed25519_dalek::Signer as _;
use ml_dsa::MlDsa65;
use serde_json::{Value, json};

const EXAMPLE: &[u8] = include_bytes!("../../../format/example.json");
const RECEIPT: &[u8] = include_bytes!("../../../format/example-receipt.txt");
const ED25519_HEADER: &str = r#"{"alg":"EdDSA","typ":"databeamer-submission+jws"}"#;
const ML_DSA_65_HEADER: &str = r#"{"alg":"ML-DSA-65","typ":"databeamer-submission+jws"}"#;

/// The secret keys of the example, from the format text.
struct TestKeys {
    ed25519: ed25519_dalek::SigningKey,
    ml_dsa_65: ml_dsa::SigningKey<MlDsa65>,
}

impl TestKeys {
    fn new() -> Self {
        let seed = |start: u8| {
            std::array::from_fn::<u8, 32, _>(|index| start + u8::try_from(index).unwrap())
        };
        Self {
            ed25519: ed25519_dalek::SigningKey::from_bytes(&seed(0x00)),
            ml_dsa_65: ml_dsa::SigningKey::from_seed(&seed(0x20).into()),
        }
    }

    /// Makes one member of `signatures`.
    fn sign(&self, header: &str, payload: &str) -> Value {
        let protected = encode(header.as_bytes());
        let message = format!("{protected}.{payload}");
        let signature = if header.contains("ML-DSA") {
            let key = self.ml_dsa_65.expanded_key();
            let signature = key.sign_deterministic(message.as_bytes(), b"").unwrap();
            encode(&signature.encode())
        } else {
            encode(&self.ed25519.sign(message.as_bytes()).to_bytes())
        };
        json!({ "protected": protected, "signature": signature })
    }

    /// Makes a file with two correct signatures over any payload bytes.
    fn file(&self, payload: &[u8]) -> Value {
        let payload = encode(payload);
        json!({
            "signatures": [
                self.sign(ED25519_HEADER, &payload),
                self.sign(ML_DSA_65_HEADER, &payload),
            ],
            "payload": payload,
        })
    }
}

fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn example_payload() -> Value {
    let file: Value = serde_json::from_slice(EXAMPLE).unwrap();
    let bytes = URL_SAFE_NO_PAD
        .decode(file["payload"].as_str().unwrap())
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// Signs the example with a change in its payload and checks the file.
fn verify_with(change: impl FnOnce(&mut Value)) -> Outcome {
    let mut payload = example_payload();
    change(&mut payload);
    verify_value(&TestKeys::new().file(payload.to_string().as_bytes()))
}

fn verify_value(file: &Value) -> Outcome {
    verify(file.to_string().as_bytes())
}

#[track_caller]
fn valid(outcome: Outcome) -> Submission {
    match outcome {
        Outcome::Valid(submission) => *submission,
        other => panic!("the file must be valid: {other:?}"),
    }
}

#[track_caller]
fn not_valid(outcome: &Outcome, step: u8) {
    assert!(
        matches!(outcome, Outcome::NotValid(failure) if failure.step == step),
        "the file must be not valid in step {step}: {outcome:?}"
    );
}

#[track_caller]
fn not_supported(outcome: &Outcome, step: u8) {
    assert!(
        matches!(outcome, Outcome::NotSupported(failure) if failure.step == step),
        "the file must be not supported in step {step}: {outcome:?}"
    );
}

/// Removes a member of an object.
fn remove(value: &mut Value, name: &str) {
    value.as_object_mut().unwrap().remove(name).unwrap();
}

fn field(payload: &mut Value, index: usize) -> &mut Value {
    &mut payload["form"]["definition"]["fields"][index]
}

/// Changes the value of an answer.
fn answer(payload: &mut Value, index: usize) -> &mut Value {
    &mut payload["answers"][index]["value"]
}

/// Gives a field another type and an answer.
fn set_type(payload: &mut Value, index: usize, change: &Value, value: Value) {
    for (name, member) in change.as_object().unwrap() {
        field(payload, index)[name] = member.clone();
    }
    *answer(payload, index) = value;
}

#[test]
fn the_example_is_valid() {
    let submission = valid(verify(EXAMPLE));

    let commitment = format!("{:02x?}", submission.commitment).replace(['[', ']', ',', ' '], "");
    assert_eq!(
        commitment,
        "34a4cbb8963bffd25dfd45297879da64a0ef94fe2e8566c8c63507f1ad2394ea\
         56e32e4c6891a70a4f25775d988b4e99900b4e1605a56c69d471d8a4d458f042"
    );
    assert_eq!(submission.request.title, "Declaration of travel costs");
    assert_eq!(
        submission.request.requester_name.as_deref(),
        Some("Sam Example")
    );
    assert_eq!(submission.request.workspace, None);
    assert_eq!(
        submission.form_version_id.as_deref(),
        Some("b6a4f6de-6f0b-4a53-8a0c-6c1f7f3f1a10")
    );
    assert_eq!(
        submission.signer,
        Signer::Email {
            email: "robin@example.com".into()
        }
    );
    assert_eq!(submission.signed_at, 1_798_416_000);
    assert_eq!(submission.unknown_form_members, [""; 0]);

    let answers: Vec<_> = submission
        .entries
        .iter()
        .map(|entry| entry.answer.clone())
        .collect();
    assert_eq!(answers[0], Some(Answer::Date("2026-12-21".into())));
    assert_eq!(answers[1], Some(Answer::Number("42.5".into())));
    assert_eq!(answers[2], Some(Answer::Text("NL-204".into())));
    assert_eq!(answers[3], None);
    assert_eq!(
        answers[5],
        Some(Answer::Signature {
            typed_name: "Robin Example".into(),
            drawn: None
        })
    );
    let hidden: Vec<_> = submission
        .entries
        .iter()
        .map(|entry| entry.field.hidden)
        .collect();
    assert_eq!(hidden, [false, false, true, false, false, false]);
}

#[test]
fn the_test_keys_make_the_example_again() {
    let example: Value = serde_json::from_slice(EXAMPLE).unwrap();
    let payload = URL_SAFE_NO_PAD
        .decode(example["payload"].as_str().unwrap())
        .unwrap();
    assert_eq!(TestKeys::new().file(&payload), example);
}

#[test]
fn a_given_file_agrees_with_its_hash_and_size() {
    let submission = valid(verify(EXAMPLE));
    let find = |parts: &[&[u8]]| {
        let mut hasher = FileHasher::default();
        for part in parts {
            hasher.update(part);
        }
        let digest = hasher.finish();
        submission
            .entries_with_file(&digest)
            .map(|entry| entry.field.id.clone())
            .collect::<Vec<_>>()
    };

    assert_eq!(find(&[RECEIPT]), ["f5"]);
    assert_eq!(find(&[&RECEIPT[..7], &RECEIPT[7..]]), ["f5"]);
    assert_eq!(find(&[RECEIPT, b"x"]), [""; 0]);
    assert_eq!(find(&[]), [""; 0]);
}

/// No single change of a character gives another valid file.
#[test]
fn each_character_counts() {
    let example: Value = serde_json::from_slice(EXAMPLE).unwrap();
    let file = example.to_string().into_bytes();
    valid(verify(&file));

    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    std::thread::scope(|scope| {
        for start in 0..threads {
            let mut file = file.clone();
            scope.spawn(move || {
                for index in (start..file.len()).step_by(threads) {
                    let original = file[index];
                    file[index] = if original == b'A' { b'B' } else { b'A' };
                    assert!(
                        !matches!(verify(&file), Outcome::Valid(_)),
                        "character {index}"
                    );
                    file[index] = original;
                }
            });
        }
    });
}

#[test]
fn step_1_checks_the_file() {
    let example = String::from_utf8(EXAMPLE.to_vec()).unwrap();
    let largest = format!("{example}{}", " ".repeat(MAX_FILE_BYTES - example.len()));
    valid(verify(largest.as_bytes()));
    not_valid(&verify(format!("{largest} ").as_bytes()), 1);

    not_valid(&verify(b""), 1);
    not_valid(&verify(b"[]"), 1);
    not_valid(&verify(b"{}"), 1);
    not_valid(&verify(format!("\u{feff}{example}").as_bytes()), 1);
    not_valid(&verify(format!("{example}{{}}").as_bytes()), 1);
    not_valid(
        &verify(example.replacen('{', r#"{"payload":"e30","#, 1).as_bytes()),
        1,
    );

    let mut file: Value = serde_json::from_str(&example).unwrap();
    file["payload"] = json!(format!("{}=", file["payload"].as_str().unwrap()));
    not_valid(&verify_value(&file), 1);
    file["payload"] = json!(1);
    not_valid(&verify_value(&file), 1);

    // An empty text is base64url, so the next step refuses it.
    file["payload"] = json!("");
    not_valid(&verify_value(&file), 2);
}

#[test]
fn step_2_checks_the_text_of_the_payload() {
    let keys = TestKeys::new();
    let payload = example_payload().to_string();
    let refused = |text: &str| not_valid(&verify_value(&keys.file(text.as_bytes())), 2);

    refused("");
    refused("[]");
    refused(&format!("{payload}x"));
    refused(&payload.replacen('{', r#"{"level":"simple","#, 1));
    refused(&payload.replace("42.5", "42.50"));
    refused(&payload.replace("42.5", "null"));
    refused(&payload.replace("42.5", &format!("{}{}", "[".repeat(31), "]".repeat(31))));
}

#[test]
fn step_3_separates_later_files_from_wrong_ones() {
    not_supported(&verify_with(|payload| payload["version"] = json!(2)), 3);
    not_supported(&verify_with(|payload| payload["version"] = json!(0)), 3);
    not_supported(
        &verify_with(|payload| payload["level"] = json!("advanced")),
        3,
    );
    // A later version comes before a wrong level.
    not_supported(
        &verify_with(|payload| {
            payload["version"] = json!(2);
            payload["level"] = json!(7);
        }),
        3,
    );

    not_valid(&verify_with(|payload| remove(payload, "version")), 3);
    not_valid(&verify_with(|payload| remove(payload, "level")), 3);
    not_valid(
        &verify_with(|payload| payload["level"] = json!("Simple")),
        3,
    );
    for version in [
        json!("1"),
        json!(1.5),
        json!(-1),
        json!(9_007_199_254_740_992_u64),
    ] {
        not_valid(&verify_with(|payload| payload["version"] = version), 3);
    }

    // An advanced file has other members in its signatures.
    let mut payload = example_payload();
    payload["level"] = json!("advanced");
    let mut file = TestKeys::new().file(payload.to_string().as_bytes());
    file["signatures"][0]["header"] = json!({ "etsiU": [] });
    not_supported(&verify_value(&file), 3);
}

#[test]
fn step_4_checks_the_members_of_the_file() {
    let file = || TestKeys::new().file(example_payload().to_string().as_bytes());
    let refused = |change: &dyn Fn(&mut Value)| {
        let mut file = file();
        change(&mut file);
        not_valid(&verify_value(&file), 4);
    };

    refused(&|file| file["extra"] = json!(1));
    refused(&|file| remove(file, "signatures"));
    refused(&|file| file["signatures"] = json!({}));
    refused(&|file| file["signatures"] = json!([]));
    refused(&|file| drop(file["signatures"].as_array_mut().unwrap().pop()));
    refused(&|file| {
        let third = file["signatures"][0].clone();
        file["signatures"].as_array_mut().unwrap().push(third);
    });
    refused(&|file| file["signatures"][1]["header"] = json!({}));
    refused(&|file| remove(&mut file["signatures"][1], "protected"));
    refused(&|file| file["signatures"][0]["signature"] = json!(1));
    refused(&|file| file["signatures"][0] = json!("x"));
}

#[test]
fn step_5_accepts_only_the_two_headers() {
    let keys = TestKeys::new();
    let payload = encode(example_payload().to_string().as_bytes());
    let with = |first: &str, second: &str| {
        verify_value(&json!({
            "payload": payload,
            "signatures": [keys.sign(first, &payload), keys.sign(second, &payload)],
        }))
    };

    valid(with(ED25519_HEADER, ML_DSA_65_HEADER));
    valid(with(ML_DSA_65_HEADER, ED25519_HEADER));

    not_valid(&with(ED25519_HEADER, ED25519_HEADER), 5);
    not_valid(&with(ML_DSA_65_HEADER, ML_DSA_65_HEADER), 5);
    // Each of these signatures is correct for its own header.
    for header in [
        r#"{"typ":"databeamer-submission+jws","alg":"EdDSA"}"#,
        r#"{"alg":"EdDSA","typ":"databeamer-submission+jws" }"#,
        r#"{"alg":"Ed25519","typ":"databeamer-submission+jws"}"#,
        r#"{"alg":"EdDSA","typ":"databeamer-submission+jws","iat":1}"#,
        r#"{"alg":"EdDSA"}"#,
        r#"{"alg":"none"}"#,
    ] {
        not_valid(&with(header, ML_DSA_65_HEADER), 5);
    }
}

#[test]
fn step_6_needs_both_signatures() {
    let keys = TestKeys::new();
    let payload = example_payload().to_string();
    let other = keys.file(payload.replace("42.5", "43.5").as_bytes());

    // One correct signature is not sufficient.
    for index in [0, 1] {
        let mut file = keys.file(payload.as_bytes());
        file["signatures"][index] = other["signatures"][index].clone();
        not_valid(&verify_value(&file), 6);
    }

    // The signatures do not agree with their headers.
    let mut file = keys.file(payload.as_bytes());
    let first = file["signatures"][0]["signature"].take();
    file["signatures"][0]["signature"] = file["signatures"][1]["signature"].take();
    file["signatures"][1]["signature"] = first;
    not_valid(&verify_value(&file), 6);

    for text in ["", "AA", "!", "AA=="] {
        for index in [0, 1] {
            let mut file = keys.file(payload.as_bytes());
            file["signatures"][index]["signature"] = json!(text);
            not_valid(&verify_value(&file), 6);
        }
    }

    // The keys are a part of the signed content.
    not_valid(&verify_with(|payload| remove(payload, "keys")), 6);
    not_valid(&verify_with(|payload| payload["keys"] = json!([])), 6);
    for name in ["ed25519", "mlDsa65"] {
        not_valid(
            &verify_with(|payload| remove(&mut payload["keys"], name)),
            6,
        );
        not_valid(
            &verify_with(|payload| payload["keys"][name] = json!("AA")),
            6,
        );
        not_valid(
            &verify_with(|payload| {
                let key = payload["keys"][name].as_str().unwrap().to_owned();
                let first = if key.starts_with('B') { "C" } else { "B" };
                payload["keys"][name] = json!(format!("{first}{}", &key[1..]));
            }),
            6,
        );
    }
}

#[test]
fn step_7_separates_later_forms_from_wrong_ones() {
    let definition = |change: &dyn Fn(&mut Value)| {
        verify_with(|payload| change(&mut payload["form"]["definition"]))
    };

    not_supported(&definition(&|form| form["schemaVersion"] = json!(2)), 7);
    not_supported(
        &definition(&|form| form["fields"][3]["type"] = json!("table")),
        7,
    );
    // A later version comes before a wrong list of fields.
    not_supported(
        &definition(&|form| {
            form["schemaVersion"] = json!(2);
            form["fields"] = json!({});
        }),
        7,
    );

    not_valid(&definition(&|form| remove(form, "schemaVersion")), 7);
    not_valid(&definition(&|form| form["schemaVersion"] = json!("1")), 7);
    not_valid(&definition(&|form| remove(form, "fields")), 7);
    not_valid(&definition(&|form| form["fields"][0] = json!(1)), 7);
    // A field without a type comes before an unknown type.
    not_valid(
        &definition(&|form| {
            form["fields"][0]["type"] = json!("table");
            remove(&mut form["fields"][5], "type");
        }),
        7,
    );
    not_valid(&verify_with(|payload| remove(payload, "form")), 7);
    not_valid(
        &verify_with(|payload| payload["form"]["definition"] = json!([])),
        7,
    );
}

#[test]
fn step_8_checks_the_payload() {
    let refused = |change: &dyn Fn(&mut Value)| not_valid(&verify_with(change), 8);

    refused(&|payload| payload["extra"] = json!(1));
    for name in ["request", "answers", "signer", "signedAt", "nonce"] {
        refused(&|payload| remove(payload, name));
        refused(&|payload| payload[name] = json!(true));
    }
    refused(&|payload| payload["keys"]["extra"] = json!(1));
    refused(&|payload| payload["nonce"] = json!(encode(&[1; 31])));
    refused(&|payload| payload["signedAt"] = json!(-1));
    refused(&|payload| payload["signedAt"] = json!(1.5));

    refused(&|payload| payload["request"]["deadline"] = json!("x"));
    refused(&|payload| payload["request"]["title"] = json!(""));
    refused(&|payload| payload["request"]["message"] = json!(""));
    refused(&|payload| payload["request"]["id"] = json!("3F0C1C9E-5A5B-4F0E-9D57-0A4F6A1B2C3D"));

    refused(&|payload| payload["form"]["extra"] = json!(1));
    refused(&|payload| payload["form"]["versionId"] = json!(""));

    refused(&|payload| payload["signer"]["kind"] = json!("guest"));
    refused(&|payload| payload["signer"]["accountId"] = json!("x"));
    refused(&|payload| payload["signer"] = json!({ "kind": "email" }));
    refused(&|payload| payload["signer"] = json!({ "kind": "open", "email": "a@example.com" }));
    refused(&|payload| payload["signer"] = json!({ "kind": "account" }));

    refused(&|payload| payload["answers"][0]["extra"] = json!(1));
    refused(&|payload| remove(&mut payload["answers"][0], "hidden"));
    refused(&|payload| remove(&mut payload["answers"][0], "field"));
}

#[test]
fn step_8_checks_the_form() {
    let refused = |change: &dyn Fn(&mut Value)| not_valid(&verify_with(change), 8);

    refused(&|payload| payload["form"]["definition"]["fields"] = json!([]));
    refused(&|payload| payload["form"]["definition"]["signatureLevel"] = json!("other"));

    for name in ["id", "orderKey"] {
        refused(&|payload| remove(field(payload, 1), name));
        refused(&|payload| field(payload, 1)[name] = json!(""));
        // Two fields with the same value.
        refused(&|payload| field(payload, 1)[name] = field(payload, 0)[name].clone());
    }
    refused(&|payload| field(payload, 1)["orderKey"] = json!("a 1"));
    refused(&|payload| field(payload, 1)["orderKey"] = json!("é"));

    // A member has its type in each field, also where it has no effect.
    for (name, value) in [
        ("label", json!(1)),
        ("placeholder", json!(false)),
        ("description", json!([])),
        ("required", json!("true")),
        ("hidden", json!(0)),
        ("timePicker", json!("no")),
        ("selectType", json!("many")),
        ("options", json!({})),
        ("options", json!([1])),
        ("options", json!([{ "value": "a" }])),
        ("options", json!([{ "value": "", "label": "A" }])),
        (
            "options",
            json!([{ "value": "a", "label": "A" }, { "value": "a", "label": "B" }]),
        ),
        ("statement", json!("")),
    ] {
        refused(&|payload| field(payload, 3)[name] = value.clone());
    }

    refused(&|payload| field(payload, 3)["type"] = json!("select"));
    refused(&|payload| remove(field(payload, 5), "statement"));
    refused(&|payload| {
        field(payload, 5)["hidden"] = json!(true);
        payload["answers"][5]["hidden"] = json!(true);
    });
}

#[test]
fn step_9_compares_the_answers_with_the_form() {
    let refused = |change: &dyn Fn(&mut Value)| not_valid(&verify_with(change), 9);

    refused(&|payload| payload["answers"].as_array_mut().unwrap().swap(0, 1));
    refused(&|payload| drop(payload["answers"].as_array_mut().unwrap().remove(3)));
    refused(&|payload| {
        let copy = payload["answers"][3].clone();
        payload["answers"].as_array_mut().unwrap().push(copy);
    });
    refused(&|payload| payload["answers"][3]["field"] = json!("f9"));
    // The hidden mark is the proof that the signer did not see the value.
    refused(&|payload| payload["answers"][2]["hidden"] = json!(false));
    refused(&|payload| payload["answers"][0]["hidden"] = json!(true));
    refused(&|payload| payload["form"]["definition"]["signatureLevel"] = json!("advanced"));

    refused(&|payload| remove(&mut payload["answers"][5], "value"));
    refused(&|payload| {
        field(payload, 5)["required"] = json!(false);
        remove(&mut payload["answers"][5], "value");
    });
    refused(&|payload| {
        set_type(
            payload,
            3,
            &json!({ "type": "file" }),
            payload["answers"][4]["value"].clone(),
        );
    });
}

#[test]
fn the_order_key_gives_the_order() {
    // The bytes give the order: "Z" is before "a".
    let submission = valid(verify_with(|payload| {
        field(payload, 5)["orderKey"] = json!("Zz");
        payload["answers"].as_array_mut().unwrap().rotate_right(1);
    }));
    assert!(matches!(
        submission.entries[0].field.field_type,
        FieldType::Signature { .. }
    ));

    not_valid(
        &verify_with(|payload| field(payload, 5)["orderKey"] = json!("Zz")),
        9,
    );
}

#[test]
#[expect(clippy::too_many_lines, reason = "it is one table of values")]
fn each_type_has_its_own_values() {
    let options = json!([{ "value": "a", "label": "First" }, { "value": "b", "label": "Second" }]);
    let one = json!({ "type": "select", "options": options });
    let many = json!({ "type": "select", "selectType": "multiple", "options": options });
    let png = |bytes: &[u8]| {
        let image = base64::engine::general_purpose::STANDARD.encode(bytes);
        json!({ "typedName": "R", "drawn": format!("data:image/png;base64,{image}") })
    };
    let file = |name: &str, value: Value| {
        let mut file = example_payload()["answers"][4]["value"].clone();
        file[name] = value;
        file
    };
    let signature = json!({ "type": "signature", "statement": "I agree." });

    let cases = [
        (
            json!({ "type": "text" }),
            vec![json!("x"), json!(" ")],
            vec![json!(""), json!(1)],
        ),
        (
            json!({ "type": "email" }),
            vec![json!("a@example.com")],
            vec![json!(""), json!([])],
        ),
        (
            json!({ "type": "number" }),
            vec![json!(0), json!(-1.5)],
            vec![json!("1"), json!(true)],
        ),
        (
            json!({ "type": "boolean" }),
            vec![json!(true), json!(false)],
            vec![json!("true"), json!(1)],
        ),
        (
            one,
            vec![json!("b")],
            vec![json!("c"), json!("First"), json!(["a"]), json!("")],
        ),
        (
            many,
            vec![json!(["b"]), json!(["b", "a"])],
            vec![
                json!([]),
                json!(["a", "a"]),
                json!(["a", "c"]),
                json!("a"),
                json!([1]),
            ],
        ),
        (
            json!({ "type": "datetime" }),
            vec![json!("2024-02-29")],
            vec![json!("2026-02-29"), json!("2026-12-21T10:00"), json!(1)],
        ),
        (
            json!({ "type": "datetime", "timePicker": true }),
            vec![json!("2026-12-21T23:59")],
            vec![
                json!("2026-12-21"),
                json!("2026-12-21T24:00"),
                json!("2026-12-21T10:00Z"),
            ],
        ),
        (
            json!({ "type": "file" }),
            vec![file("fileId", json!("019b64c1b5d47e0a9c3f2d6e8a1b4c7e"))],
            vec![
                file("fileId", json!("x")),
                file("extra", json!(1)),
                file("size", json!(-1)),
                file("name", json!("")),
                file("sha512", json!("AA")),
                json!("receipt.txt"),
            ],
        ),
        (
            signature,
            vec![json!({ "typedName": "R" }), png(b"\x89PNG\r\n\x1a\nrest")],
            vec![
                json!({ "typedName": "\u{200b} \u{3164}" }),
                json!({ "typedName": "R", "extra": 1 }),
                json!({ "typedName": "R", "drawn": "https://example.com/a.png" }),
                json!({ "typedName": "R", "drawn": "data:image/svg+xml;base64,AA==" }),
                png(b"<svg>"),
                json!({}),
                json!("R"),
            ],
        ),
    ];
    for (kind, good, bad) in cases {
        for value in good {
            valid(verify_with(|payload| set_type(payload, 3, &kind, value)));
        }
        for value in bad {
            not_valid(
                &verify_with(|payload| set_type(payload, 3, &kind, value)),
                9,
            );
        }
    }
}

#[test]
fn a_selection_gives_the_label_of_the_option() {
    let submission = valid(verify_with(|payload| {
        let form = json!({ "type": "select", "options": [{ "value": "a", "label": "First" }] });
        set_type(payload, 3, &form, json!("a"));
    }));
    let Some(Answer::Choices(choices)) = &submission.entries[3].answer else {
        panic!("the answer must be a selection");
    };
    assert_eq!(choices[0].label, "First");
}

#[test]
fn a_form_can_come_with_the_submission() {
    let submission = valid(verify_with(|payload| {
        remove(&mut payload["form"], "versionId");
    }));
    assert_eq!(submission.form_version_id, None);
}

#[test]
fn each_kind_of_signer_is_valid() {
    let id = "3f0c1c9e-5a5b-4f0e-9d57-0a4f6a1b2c3d";
    let signer = |signer: Value| valid(verify_with(|payload| payload["signer"] = signer)).signer;

    assert_eq!(signer(json!({ "kind": "open" })), Signer::Open);
    assert_eq!(
        signer(json!({ "kind": "account", "accountId": id })),
        Signer::Account {
            account_id: id.into(),
            unlock: None,
            recovery_phrase: None
        }
    );
    assert_eq!(
        signer(json!({
            "kind": "account", "accountId": id, "unlock": "passkey", "recoveryPhrase": true
        })),
        Signer::Account {
            account_id: id.into(),
            unlock: Some(Unlock::Passkey),
            recovery_phrase: Some(true)
        }
    );
}

#[test]
fn unknown_members_of_the_form_are_reported() {
    let submission = valid(verify_with(|payload| {
        payload["form"]["definition"]["theme"] = json!({ "a": 1 });
        field(payload, 0)["tooltip"] = json!("x");
        field(payload, 3)["options"] = json!([{ "value": "a", "label": "A", "icon": "x" }]);
    }));
    assert_eq!(
        submission.unknown_form_members,
        ["icon", "theme", "tooltip"]
    );
}

/// The names without an effect are known in the definition and in a field. An
/// option has only `value` and `label`.
#[test]
fn a_known_name_is_not_known_in_an_option() {
    let submission = valid(verify_with(|payload| {
        payload["form"]["definition"]["min"] = json!(0);
        field(payload, 0)["version"] = json!(2);
        field(payload, 3)["options"] = json!([{ "value": "a", "label": "A", "id": "x" }]);
    }));
    assert_eq!(submission.unknown_form_members, ["id"]);
}

#[test]
fn a_selection_without_options_has_no_answer() {
    let kind = json!({ "type": "select", "options": [] });
    let with_answer = |answer: Value| verify_with(|payload| set_type(payload, 3, &kind, answer));

    not_valid(&with_answer(json!("a")), 9);
    valid(verify_with(|payload| {
        set_type(payload, 3, &kind, Value::Null);
        payload["answers"][3]
            .as_object_mut()
            .unwrap()
            .remove("value");
    }));
}

/// A client does not show these members, so nobody may read them as signed text.
#[test]
fn a_member_without_effect_is_not_in_the_field() {
    let submission = valid(verify_with(|payload| {
        field(payload, 3)["statement"] = json!("I accept the penalty.");
        field(payload, 3)["options"] = json!([{ "value": "a", "label": "A" }]);
    }));
    assert_eq!(submission.entries[3].field.field_type, FieldType::TextArea);
}

/// The signer chooses the content, so each check must stay fast and small.
#[test]
fn many_selections_are_checked_quickly() {
    let check = |options: Value, selected: Vec<String>| {
        let kind = json!({ "type": "select", "selectType": "multiple", "options": options });
        let start = std::time::Instant::now();
        let outcome = verify_with(|payload| set_type(payload, 3, &kind, json!(selected)));
        (outcome, start.elapsed())
    };
    let options = |count: usize| -> Value {
        (0..count)
            .map(|index| json!({ "value": index.to_string(), "label": "" }))
            .collect()
    };

    // One long label that is selected many times: 13 GB of copies.
    let label = json!([{ "value": "a", "label": "x".repeat(40_000) }]);
    let (outcome, first) = check(label, vec!["a".to_owned(); 330_000]);
    not_valid(&outcome, 9);

    // Many options, each selected one time: 1.6 billion comparisons.
    let selected = (0..40_000).rev().map(|index| index.to_string()).collect();
    let (outcome, second) = check(options(40_000), selected);
    valid(outcome);

    for time in [first, second] {
        assert!(time.as_secs() < 10, "the check took {time:?}");
    }
}
