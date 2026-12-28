# databeamer-verify

[Databeamer](https://databeamer.eu) can ask a person to sign the answers in a
form. The result is one file that proves the signature. This repository has the
public description of that file and a program that checks it. The program uses no
connection and no account.

| Path | Content |
| --- | --- |
| [format/](./format/README.md) | The Signed Submission Format, its schemas and an example |
| [crates/databeamer-verify](./crates/databeamer-verify) | The check, as a Rust library |
| [crates/databeamer-verify-cli](./crates/databeamer-verify-cli) | The command `databeamer-verify` |

No release of Databeamer uses this format yet.

## Check a file

You need [Rust](https://rustup.rs). There is no ready-made program yet.

```sh
cargo run --release -- format/example.json format/example-receipt.txt
```

The first file is the signed submission. Each next file is optional. The report
says if it is one of the attached files.

| Exit status | Result |
| --- | --- |
| 0 | The file is valid |
| 1 | The file is not valid |
| 2 | The file needs another version of this program |
| 3 | The command is wrong, or a file cannot be read |

## What the result means

A valid file proves one thing: the holder of both keys signed this content. It
does not prove who that person is or when they signed. The report shows these
facts as "stated in the file, not checked".

## How it is built

- Two signatures protect the content: Ed25519 and ML-DSA-65. A file with one
  valid signature is not valid.
- The cryptography comes from the libraries `ed25519-dalek`, `ml-dsa` and `sha2`
  of the Rust community. The code here adds the stricter rules of the format.
- The library has its own small JSON parser, because the format refuses texts that
  other parsers accept, such as two members with one name.

To run the same checks as CI:

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check
```

## Report a security problem

Do not open a public issue. Use
[Report a vulnerability](https://github.com/fulljoin-tech/databeamer-verify/security/advisories/new).

## License

[Apache License 2.0](./LICENSE)
