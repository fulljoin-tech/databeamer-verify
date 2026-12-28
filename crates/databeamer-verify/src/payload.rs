//! The content of the payload: step 8.

use crate::answers::RawEntry;
use crate::form::Definition;
use crate::json::{Object, Value};
use crate::members::{Broken, Members, filled, text_with};
use crate::signature::base64url_array;
use crate::text::is_uuid;

/// The request, as the file states it. The file does not prove these facts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The ID of the request.
    pub id: String,
    /// The title of the request.
    pub title: String,
    /// The name of the person who asks.
    pub requester_name: Option<String>,
    /// The mailbox of the person who asks.
    pub requester_email: Option<String>,
    /// The name of the organization that asks.
    pub organization: Option<String>,
    /// The name of the workspace that asks.
    pub workspace: Option<String>,
    /// The message of the request to the signer.
    pub message: Option<String>,
}

/// Who the signer says they are. The file does not prove it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signer {
    /// The holder of an account.
    Account {
        /// The ID of the account.
        account_id: String,
        /// How the signer confirmed the signature.
        unlock: Option<Unlock>,
        /// If the key of the session came from the recovery phrase.
        recovery_phrase: Option<bool>,
    },
    /// A person with a link that was sent to a mailbox.
    Email {
        /// The mailbox.
        email: String,
    },
    /// A person with the public link.
    Open,
}

/// The factor that a signer with an account used to confirm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unlock {
    /// The PIN of the account.
    Pin,
    /// A passkey.
    Passkey,
}

/// Both public keys of the signer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keys {
    /// The Ed25519 key (RFC 8032).
    pub ed25519: [u8; 32],
    /// The ML-DSA-65 key (FIPS 204).
    pub ml_dsa_65: Box<[u8; 1952]>,
}

/// The payload after step 8. The keys are not here, because step 6 reads them.
pub(crate) struct Content<'a> {
    pub(crate) request: Request,
    pub(crate) form_version_id: Option<String>,
    pub(crate) definition: Definition,
    pub(crate) unknown_form_members: Vec<String>,
    pub(crate) answers: Vec<RawEntry<'a>>,
    pub(crate) signer: Signer,
    pub(crate) signed_at: u64,
}

impl<'a> Content<'a> {
    pub(crate) fn read(payload: &'a Object) -> Result<Self, Broken> {
        let payload = Members::from_object(payload, "the payload").only(&[
            "version", "level", "request", "form", "answers", "signer", "keys", "signedAt", "nonce",
        ])?;
        Members::of(payload.necessary("keys", Some)?, "`keys`")?.only(&["ed25519", "mlDsa65"])?;
        payload.necessary("nonce", |nonce| base64url_array::<32>(nonce.as_text()?))?;

        let form = Members::of(payload.necessary("form", Some)?, "`form`")?
            .only(&["versionId", "definition"])?;
        let mut definition = Definition::read(form.necessary("definition", Some)?)?;

        Ok(Self {
            request: read_request(payload.necessary("request", Some)?)?,
            form_version_id: form.optional("versionId", text_with(is_uuid))?,
            unknown_form_members: std::mem::take(&mut definition.unknown)
                .into_iter()
                .collect(),
            definition,
            answers: RawEntry::read_all(payload.necessary("answers", Value::as_list)?)?,
            signer: read_signer(payload.necessary("signer", Some)?)?,
            signed_at: payload.necessary("signedAt", Value::as_whole)?,
        })
    }
}

fn read_request(value: &Value) -> Result<Request, Broken> {
    let request = Members::of(value, "`request`")?.only(&[
        "id",
        "title",
        "requesterName",
        "requesterEmail",
        "organization",
        "workspace",
        "message",
    ])?;
    Ok(Request {
        id: request.necessary("id", text_with(is_uuid))?,
        title: request.necessary("title", filled)?,
        requester_name: request.optional("requesterName", filled)?,
        requester_email: request.optional("requesterEmail", filled)?,
        organization: request.optional("organization", filled)?,
        workspace: request.optional("workspace", filled)?,
        message: request.optional("message", filled)?,
    })
}

fn read_signer(value: &Value) -> Result<Signer, Broken> {
    let signer = Members::of(value, "`signer`")?;
    match signer.necessary("kind", Value::as_text)? {
        "account" => {
            let signer = signer.only(&["kind", "accountId", "unlock", "recoveryPhrase"])?;
            Ok(Signer::Account {
                account_id: signer.necessary("accountId", text_with(is_uuid))?,
                unlock: signer.optional("unlock", |factor| match factor.as_text()? {
                    "pin" => Some(Unlock::Pin),
                    "passkey" => Some(Unlock::Passkey),
                    _ => None,
                })?,
                recovery_phrase: signer.optional("recoveryPhrase", Value::as_bool)?,
            })
        }
        "email" => {
            let signer = signer.only(&["kind", "email"])?;
            Ok(Signer::Email {
                email: signer.necessary("email", filled)?,
            })
        }
        "open" => signer.only(&["kind"]).map(|_| Signer::Open),
        _ => Err("`kind` of `signer` is not a kind of signer of this format".to_owned()),
    }
}
