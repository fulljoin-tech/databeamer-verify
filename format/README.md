# Signed Submission Format

Status: accepted on 2026-12-28. No release of Databeamer uses this format yet.

This text defines the file that proves a signed submission. A person can write
a verifier from this text and the specifications that it names, without code of
Databeamer.

| File | Content |
| --- | --- |
| [file.schema.json](./file.schema.json) | JSON Schema of the file |
| [payload.schema.json](./payload.schema.json) | JSON Schema of the payload |
| [example.json](./example.json) | A complete signed file |
| [example-receipt.txt](./example-receipt.txt) | The file that is attached in the example |

A schema cannot express each rule. When a schema and this text differ, this text
applies, and the difference is an error that we must correct.

## Terms

| Term | Meaning |
| --- | --- |
| Signer | The person who fills in the form and signs |
| Client | The program that the signer uses to sign |
| Reader | A person with access to the submission in Databeamer |
| Verifier | A program that checks a file with these rules, without a server |
| base64url | The encoding of RFC 4648, section 5, without padding |

## The file

The file is one JSON Web Signature (RFC 7515) in the general JSON
serialization. It has two signatures over one payload.

```json
{
  "payload": "<base64url of the payload bytes>",
  "signatures": [
    { "protected": "<header 1>", "signature": "<Ed25519 signature>" },
    { "protected": "<header 2>", "signature": "<ML-DSA-65 signature>" }
  ]
}
```

Both signatures are necessary. **A file with one valid signature is not valid.**

Each protected header has fixed bytes. The verifier compares the text in
`protected` with these two values, and it accepts no other text:

| Header bytes | `protected` |
| --- | --- |
| `{"alg":"EdDSA","typ":"databeamer-submission+jws"}` | `eyJhbGciOiJFZERTQSIsInR5cCI6ImRhdGFiZWFtZXItc3VibWlzc2lvbitqd3MifQ` |
| `{"alg":"ML-DSA-65","typ":"databeamer-submission+jws"}` | `eyJhbGciOiJNTC1EU0EtNjUiLCJ0eXAiOiJkYXRhYmVhbWVyLXN1Ym1pc3Npb24randzIn0` |

The message that a key signs is the JWS signing input: the text of `protected`,
a full stop, and the text of `payload`. The two headers differ, so the two keys
sign different messages.

| | Ed25519 | ML-DSA-65 |
| --- | --- | --- |
| Specification | RFC 8032 (pure), RFC 8037 | FIPS 204 (pure, empty context), RFC 9964 |
| Public key | 32 bytes | 1952 bytes |
| Signature | 64 bytes | 3309 bytes |

A client writes the Ed25519 signature first. A verifier accepts both orders and
finds the algorithm of a signature in its header.

### Rules for JSON

These rules apply to the file and to the payload. Their purpose is that two
programs can never read two different contents from one file.

- The bytes are valid UTF-8 without a byte order mark. They hold one JSON value
  (RFC 8259), and only white space can follow it.
- An object never has two members with the same name, at each depth. The
  comparison uses the names after the escapes are decoded.
- An escape never gives half of a surrogate pair.
- A number has the text that RFC 8785, section 3.2.2.3, gives. So `1.0`, `1e2`
  and `-0` are refused.
- Objects and arrays are at most 32 levels deep. The outermost object is level 1.
- No value is `null`.
- The file has at most 16 MiB (16,777,216 bytes). A verifier checks each file up to
  this size. A client or a server can have a lower limit for the files that it makes
  or accepts.

base64url text has no padding, no other characters, and zero in its unused bits.
The step that reads a text checks this: step 1 for `payload`, step 6 for the keys
and the signatures, step 8 for `nonce`, and step 9 for the hash of a file. An
empty text is the base64url of no bytes. So an empty `payload` fails at step 2,
because a payload of zero bytes holds no JSON value.

An object has only the members that this text names. The definition of the form,
its fields and the options of a field are the only exceptions. This is not a rule
for JSON: steps 1 and 2 of the check accept an unknown member, and steps 4 and 8
refuse it. So a file of a later `version` or level shows as "not supported" and not
as "not valid". Each later `version` and level keeps the rules for JSON and the size
limit.

## The payload

The payload is one JSON object in UTF-8. The client writes it one time. The bytes
that it signs are the bytes that it stores. No party parses the payload and
writes it again.

| Member | Type | Content |
| --- | --- | --- |
| `version` | number | `1` |
| `level` | string | `simple`. The value `advanced` is reserved |
| `request` | object | The request, as the client showed it |
| `form` | object | The form, as the client showed it |
| `answers` | array | One entry for each field of the form |
| `signer` | object | Who the signer says they are |
| `keys` | object | Both public keys of the signer |
| `signedAt` | number | Unix time in whole seconds, from 0 to 2^53 - 1, on the clock of the signer |
| `nonce` | string | 32 bytes from a cryptographic random generator, base64url |

The nonce makes the commitment safe to show. Without it, a party could guess an
answer and compare the hash.

### `request`

| Member | Necessary | Content |
| --- | --- | --- |
| `id` | Yes | ID of the request (UUID in lowercase) |
| `title` | Yes | Title of the request |
| `requesterName` | No | Name of the person who asks |
| `requesterEmail` | No | Mailbox of the person who asks |
| `organization` | No | Name of the organization that asks |
| `workspace` | No | Name of the workspace that asks |
| `message` | No | The message of the request to the signer |

Each value is a string that is not empty. The client writes each fact of this
table that it shows to the signer, and leaves out each one that it does not show.
The signature does not cover other text on the page, for example the deadline.

### `form`

| Member | Necessary | Content |
| --- | --- | --- |
| `versionId` | No | ID of the form version of the request (UUID in lowercase) |
| `definition` | Yes | The complete form |

`versionId` is absent only when the request has no form of its own. The client of
the signer then supplied the definition with the submission. A verifier cannot
check the reason, so it accepts a payload with and without it, and the report shows
which one it is. All other rules stay the same.

The verifier uses these members of the definition:

| Member | Type | When it is absent |
| --- | --- | --- |
| `schemaVersion` | The number `1` | Not valid |
| `signatureLevel` | `simple` or `advanced` | `simple` |
| `fields` | A list with one field or more | Not valid |

Each field has these members:

| Member | Type | When it is absent |
| --- | --- | --- |
| `id` | A string that is not empty | Not valid |
| `type` | A field type of the table in "`answers`" | Not valid |
| `orderKey` | One or more characters from `U+0021` to `U+007E` | Not valid |
| `label`, `placeholder`, `description` | A string | The form shows no such text |
| `required` | A boolean | `true` |
| `hidden` | A boolean | `false` |
| `timePicker`, for `datetime` | A boolean | `false` |
| `selectType`, for `select` | `single` or `multiple` | `single` |
| `options`, for `select` | A list of `{ "value", "label" }`, both strings. The list can be empty | Not valid |
| `statement`, for `signature` | A string that is not empty | Not valid |

A member of this table has its type in each field, also in a field where it has no
effect. The form obeys these rules too:

- No two fields have the same `id` or the same `orderKey`.
- In one field, no option has an empty `value`, and no two options have the same
  `value`.
- No signature field is hidden.

The client shows each `label`, `placeholder`, `description` and `statement` of a
field that is not hidden, also when the field has an answer. An input that hides its
placeholder is not sufficient: the client then shows that text beside the input. A
member that has no effect in the type of its field, for example `statement` in a
`text` field, is not such a text. An option whose `label` has no visible character
shows its `value`.

Some members are known and have no effect on the check: `version`, `name`,
`defaultValue`, `min`, `max`, `step`, `slider`, `range`, `mustBeTrue`,
`defaultToday`, `acceptedTypes`, `allowDrawn` and the `id` of the definition. They
are known in the definition and in each field, but not in an option. An option has
only `value` and `label` as known members.

The definition, a field and an option can have other members. The verifier does not
refuse them, and the report shows their names. No form shows the `name` of a field,
so a client never shows it as a question.

### `answers`

The array has exactly one entry for each field of the form. The entries have the
order in which a form shows its fields: from the lowest `orderKey` to the highest,
compared as ASCII bytes.

| Member | Necessary | Content |
| --- | --- | --- |
| `field` | Yes | The `id` of the field |
| `hidden` | Yes | `true` when the client did not show the field to the signer |
| `value` | No | The answer. It is absent when the field has no answer |

An empty text and an empty list are not answers. The client then leaves out
`value`.

The type of the field gives the type of the value:

| Field type | Value |
| --- | --- |
| `text`, `textarea`, `email` | A string |
| `number` | A number |
| `boolean` | `true` or `false` |
| `select`, `selectType` `single` | The `value` of the option, as a string |
| `select`, `selectType` `multiple` | A list of the `value` of one option or more, each one time |
| `datetime`, `timePicker` is `false` | A date, `YYYY-MM-DD` |
| `datetime`, `timePicker` is `true` | A date and a time, `YYYY-MM-DDThh:mm` |
| `file` | `{ "fileId", "name", "size", "sha512" }` |
| `signature` | `{ "typedName", "drawn" }`, where `drawn` is optional |

**Hidden fields.** A form can hold a field that the signer does not see, with a
value that the creator chose. The signature covers that value. The mark `hidden`
makes this visible, so that nobody can say that the signer saw it. The mark is
beside the value, because a later form can hide a field with a rule. The
definition alone does not then show what the signer saw. A signature field is
never hidden.

**Dates.** The form shows a date or a clock time without a time zone. The value
is the same date and time, without a time zone. The client does not write UTC,
because the signer did not see a time zone. The digits are ASCII digits, the date
exists in the Gregorian calendar from year 0001 to 9999, and the time is from
`00:00` to `23:59`.

**Files.** `fileId` is 128 bits as 32 lowercase hexadecimal characters. `name` is
the name that the client showed, and it is not empty.
`size` is the number of bytes, from 0 to 2^53 - 1, and `sha512` is the SHA-512 hash
in base64url, both before encryption. A file ID is in one entry only.

**Signatures.** `typedName` has one character or more that is not in the list of
invisible characters. The list has these code points: `0000` to `0020`, `007F` to
`00A0`, `00AD`, `034F`, `061C`, `115F`, `1160`, `1680`, `17B4`, `17B5`, `180B` to
`180F`, `2000` to `200F`, `2028` to `202F`, `205F` to `206F`, `2800`, `3000`,
`3164`, `FE00` to `FE0F`, `FEFF`, `FFA0`, `FFF9` to `FFFB` and `E0000` to `E0FFF`.
`drawn` is a PNG image as a data URL. It has the prefix `data:image/png;base64,`,
then base64 with padding (RFC 4648, section 4) and zero in its unused bits. The
first eight bytes of the image are the PNG signature.

### `signer`

| `kind` | Signer | Other members |
| --- | --- | --- |
| `account` | The holder of an account | `accountId` (necessary), `unlock`, `recoveryPhrase` |
| `email` | A person with a link that was sent to a mailbox | `email` (necessary) |
| `open` | A person with the public link | None |

`accountId` is the ID of the account (UUID in lowercase). `email` is a string that
is not empty.

`unlock` is `pin` or `passkey`: the factor that the signer used to confirm.
`recoveryPhrase` is `true` when the key of the session came from the recovery
phrase. Both are optional for the level `simple`.

### `keys`

`ed25519` and `mlDsa65` are the two public keys, in base64url.

## The commitment

The commitment is the SHA-512 hash of the payload bytes, before base64url. The
server stores it, and the PDF shows it as lowercase hexadecimal text. It joins a
file to a submission. It does not cover the headers or the signatures.

## How a client signs

1. Check the answers against the form. Refuse a number when the text that the
   payload would hold does not have the exact value that the signer typed.
2. Check that the file will not be larger than 16 MiB, or than a lower limit of the
   server. Then upload the attached files and calculate the SHA-512 hash of each one.
3. Build the payload and write it one time as bytes.
4. Give the bytes and the key pair to the signing function. That function makes
   both headers and both signatures. It never returns one signature alone.
5. Check the file with the rules of the verifier. If the check fails, stop.
6. Encrypt the file as a part of the submission. Send the commitment to the
   server and write it in the signed audit entry.

Before step 4, the client tells the signer if the form has hidden fields with a
value. The copy of the signer shows those values.

## How a verifier checks

The result is `valid`, `not valid` or `not supported`. The verifier does the steps
in this order and stops at the first failure.

| Step | Check | Result of a failure |
| --- | --- | --- |
| 1 | The file obeys the size limit and the JSON rules, and `payload` is base64url | Not valid |
| 2 | The payload bytes obey the JSON rules and hold an object | Not valid |
| 3 | `version` is `1` and `level` is `simple` | See below |
| 4 | The file has exactly the members `payload` and `signatures`, and two signatures with exactly `protected` and `signature`, both strings | Not valid |
| 5 | One `protected` text is header 1, and the other is header 2 | Not valid |
| 6 | The signature with header 1 is valid under `keys.ed25519`, and the one with header 2 is valid under `keys.mlDsa65` | Not valid |
| 7 | `schemaVersion` of the form is `1`, and the verifier knows each field type | See below |
| 8 | The payload obeys each rule of "The payload" that is not a rule of step 9 | Not valid |
| 9 | The rules for the form and the answers, below | Not valid |

Step 3 has this order, and the first line that applies gives the result:

1. `version` is absent or is not a whole number from 0 to 2^53 - 1: not valid.
2. `version` is another number than `1`: not supported.
3. `level` is `advanced`: not supported.
4. `level` is absent or is not `simple`: not valid.

Step 7 has this order:

1. `form`, its `definition` or `schemaVersion` is absent or has the wrong type, or
   `schemaVersion` is not a whole number from 0 to 2^53 - 1: not valid.
2. `schemaVersion` is another number than `1`: not supported.
3. `fields` is not a list of objects, or a field has no `type` that is a string: not
   valid.
4. A `type` is a string that the verifier does not know: not supported.

Step 8 checks of `answers` only that it is a list of objects, that each object has
the members of the table in "`answers`" and no others, and that `field` is a string
and `hidden` is a boolean.

The rules of step 9:

- `answers` has one entry for each field, in the correct order, and no other
  entry.
- Each value has the type that its field asks for, and it obeys the rules for that
  type in "`answers`". Each value of a selection is the `value` of an option of its
  field.
- `hidden` of an entry is equal to `hidden` of its field.
- `signatureLevel` of the form is equal to `level`.
- One signature field or more has a value. Each signature field that is
  `required` has a value.
- No file ID is in two entries.

The verifier does not check the other limits of the form, for example a maximum or
a `required` field of another type. The client checks these before the signature.

**Strict Ed25519.** Libraries differ on unusual keys and signatures. So this
format gives one rule. The verifier refuses:

- a public key or a value `R` that is not the canonical encoding of its point;
- a public key or a value `R` of small order;
- a value `S` that is not less than the group order `L`.

It checks the equation without the cofactor: `[S]B = R + [k]A`. The value `k` is the
SHA-512 value of RFC 8032, reduced modulo `L`.

### Attached files

A person can give an attached file to the verifier. The verifier calculates its
SHA-512 hash and its size. The file agrees with each entry that has the same two
values. When there is no such entry, the report says that the given file is not in
this submission. The verifier ignores the name of the given file.

## What the report states

A result `valid` proves one thing: the holder of both keys signed this content.
The report must also state what the file does not prove.

| Part | What the report states |
| --- | --- |
| Signatures | Valid, not valid or not supported, with the step that failed |
| Commitment | The hash, to compare with the PDF or with Databeamer |
| Signer | "Stated in the file, not checked", with the kind and the account ID or the mailbox |
| Request | "Stated in the file, not checked", with the title, the message and who asked. A fact that is absent shows as "not in the file" |
| Time of signing | "Clock of the signer, not checked" |
| Form | The label, the description, the placeholder and each statement, "as the program of the signer wrote them, not compared with Databeamer" |
| Origin of the form | "Stated in the file, not checked", with `versionId`. When it is absent: "The file says that this form was supplied with the submission" |
| Typed name | "Typed by the signer, not checked", and if there is a drawing |
| Answers | The value, with the label of the option for a selection. "No answer", with a warning when the field is `required`. "The limits of the form were not checked" |
| Hidden fields | "Not shown to the signer", at each such field |
| Unknown members | The names of the members of the form that the verifier does not know |
| Attached files | For each entry: a given file agrees, or no given file agrees. For each given file without an entry: "Not in this submission" |
| Withdrawal | "This file does not show if the submission was withdrawn later", always |

A signer can write any text in a payload of their own. So the report shows each
invisible character of the list in "`answers`" as an escape, except the space
`U+0020` and the line break `U+000A`. It does the same for each other character of
the Unicode categories `Cc`, `Cf`, `Zl` and `Zp`. It never runs or opens content
of the file.

## What Databeamer compares

A reader in Databeamer has the record of the server. The client compares it with
the payload, and shows the signature as not valid when one of these differs:

- the commitment and both public keys;
- `request.id`;
- `form.versionId`, also when only the payload or only the record has a form
  version;
- the definition of that form version, when there is one;
- the kind of signer, with the account ID or the mailbox;
- the set of attached files.

`request.id` must also be the ID of the request that the reader opened. When the
client loaded two submissions with the same commitment, it shows each of them as
not valid.

The client compares the parsed values of the definition, and the order of the
members has no effect.

For a signer with an account, the client also compares the keys with the record of
the device. A difference there is a warning, because the signer can have made new
keys. The account of the reader is the exception. The device has the keys of that
account itself, so with other keys the signature shows as not valid. This includes a
signature that the reader made before they got new keys. The evidence file of that
signature stays valid. When the device has no record of the account, the client
says so.

The title, the message and the names in `request` can change after the signature.
So a difference there is not a failure. The client shows the signed text, and it
gives a warning when the title or the message is not the current one. For a
signer with an account, it also gives a warning when the request has a message and
the payload has none.

## The level `advanced`

The rules for this level follow in a later part of this text. These items are
reserved for it: the value `advanced`, the protected headers `iat`, `x5c` and
`x5t#S256`, and the member `header` of a signature with `etsiU` for timestamps.
For that level `unlock` and `recoveryPhrase` are necessary, and `iat` is equal to
`signedAt`.

A verifier that knows only the level `simple` reports `not supported` for such a
file. It does not try the rules of the level `simple`.

## Changes after the first real signature

| Change | What it needs |
| --- | --- |
| A new member, or a new meaning of a member | A new `version` |
| The level `advanced`, as reserved above | This text and a new release of the verifier |
| A new field type, or a rule that hides a field | A new `schemaVersion` of the form, its rules in this text, and a new release of the verifier |
| A new member of the form that does not change what a value means | Nothing. An older verifier shows its name as not known |

A verifier keeps the rules of each `version` and each `schemaVersion` that a real
signature used.

## The example

`example.json` is a file of a signer with an email link. The form has a date, a
number, a hidden text, a remark without an answer, a file and a signature. This is
a part of its payload, with line breaks for the reader:

```json
{
  "version": 1,
  "level": "simple",
  "request": {
    "id": "3f0c1c9e-5a5b-4f0e-9d57-0a4f6a1b2c3d",
    "title": "Declaration of travel costs",
    "requesterName": "Sam Example",
    "requesterEmail": "sam@example.com",
    "organization": "Example Ltd"
  },
  "answers": [
    { "field": "f1", "hidden": false, "value": "2026-12-21" },
    { "field": "f2", "hidden": false, "value": 42.5 },
    { "field": "f3", "hidden": true, "value": "NL-204" },
    { "field": "f4", "hidden": false },
    {
      "field": "f5",
      "hidden": false,
      "value": {
        "fileId": "019b64c1b5d47e0a9c3f2d6e8a1b4c7d",
        "name": "receipt.txt",
        "size": 42,
        "sha512": "…"
      }
    },
    { "field": "f6", "hidden": false, "value": { "typedName": "Robin Example" } }
  ],
  "signer": { "kind": "email", "email": "robin@example.com" },
  "signedAt": 1798416000
}
```

The commitment of the example is:

```text
34a4cbb8963bffd25dfd45297879da64a0ef94fe2e8566c8c63507f1ad2394ea
56e32e4c6891a70a4f25775d988b4e99900b4e1605a56c69d471d8a4d458f042
```

The example uses public test values. Never use them for a real signature. The seed
of the Ed25519 key is the bytes `00` to `1f`. The seed of the ML-DSA-65 key is the
bytes `20` to `3f`. The nonce is the bytes `40` to `5f`. The ML-DSA-65 signature
uses the deterministic variant of FIPS 204, so each person can make the same file.

OpenSSL 4.1.0 made both signatures. The Rust libraries `ed25519-dalek` 3.0.0
(strict check) and `ml-dsa` 0.1.2 accepted them.

## Alternatives

- **A list of names of hidden fields.** The list and the answers can then
  disagree. A mark in each entry cannot be absent without a refusal.
- **Answers as an object with the names of the fields.** Today a form can have two
  fields with one name, and one answer is then lost. The ID of a field is unique.
- **A separate list of files.** The list and the answers can disagree, and the
  verifier needs a rule to compare them.
- **Refuse each member of the form that the verifier does not know.** Each small
  addition to the form builder then needs a new release of each verifier.
- **Accept a form with an unknown field type.** The verifier cannot say what the
  value means, so `valid` promises too much.
- **Compare parsed headers.** Fixed bytes need no parser and leave no room for an
  extra header.
