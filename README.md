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

Download the archive for your computer from the
[releases](https://github.com/fulljoin-tech/databeamer-verify/releases) and
unpack it. It has the program and an example.

| Computer | Archive |
| --- | --- |
| Windows | `databeamer-verify-<version>-x86_64-pc-windows-msvc.zip` |
| Mac with an Apple chip | `databeamer-verify-<version>-aarch64-apple-darwin.tar.gz` |
| Mac with an Intel chip | `databeamer-verify-<version>-x86_64-apple-darwin.tar.gz` |
| Linux | `databeamer-verify-<version>-x86_64-unknown-linux-musl.tar.gz` |
| Linux on ARM | `databeamer-verify-<version>-aarch64-unknown-linux-musl.tar.gz` |

Open a terminal in the new directory:

```sh
./databeamer-verify example.json example-receipt.txt
```

The first file is the signed submission. Each next file is optional. The report
says if it is one of the attached files.

| Exit status | Result |
| --- | --- |
| 0 | The file is valid |
| 1 | The file is not valid |
| 2 | The file needs another version of this program |
| 3 | The command is wrong, or a file cannot be read |

### Check the program itself

A false program can say that a false signature is valid. GitHub keeps a proof
that an archive comes from the release workflow of this repository. Check it with
the [GitHub CLI](https://cli.github.com) before you unpack the archive:

```sh
gh attestation verify <archive> --repo fulljoin-tech/databeamer-verify
```

Apple and Microsoft did not sign the program. So Windows shows a warning when you
start it, and macOS stops it. On a Mac, remove the mark of the download after the
check above:

```sh
xattr -d com.apple.quarantine databeamer-verify
```

### Build the program yourself

You need [Rust](https://rustup.rs).

```sh
cargo run --release -- format/example.json format/example-receipt.txt
```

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

## Make a release

1. Change `version` in `Cargo.toml` in a pull request, also in `Cargo.lock`, and
   merge it.
2. Push the tag `v<version>` on that commit of `main`.
3. The workflow [release.yml](./.github/workflows/release.yml) builds and tests
   the programs and makes a draft release. It refuses a tag that is not the
   version of the program or not on `main`.
4. Check the draft and publish it.

## Report a security problem

Do not open a public issue. Use
[Report a vulnerability](https://github.com/fulljoin-tech/databeamer-verify/security/advisories/new).

## License

[Apache License 2.0](./LICENSE)
