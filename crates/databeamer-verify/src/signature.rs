//! The two signatures: their fixed headers and the check of each one.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519Key};
use ml_dsa::signature::Verifier as _;
use ml_dsa::{MlDsa65, Signature as MlDsaSignature, VerifyingKey as MlDsaKey};

/// base64url of `{"alg":"EdDSA","typ":"databeamer-submission+jws"}`.
pub(crate) const ED25519_HEADER: &str =
    "eyJhbGciOiJFZERTQSIsInR5cCI6ImRhdGFiZWFtZXItc3VibWlzc2lvbitqd3MifQ";

/// base64url of `{"alg":"ML-DSA-65","typ":"databeamer-submission+jws"}`.
pub(crate) const ML_DSA_65_HEADER: &str =
    "eyJhbGciOiJNTC1EU0EtNjUiLCJ0eXAiOiJkYXRhYmVhbWVyLXN1Ym1pc3Npb24randzIn0";

/// The group order `L` of Ed25519, 2^252 + 27742317777372353535851937790883648493,
/// with the lowest byte first.
const GROUP_ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// Reads base64url. It refuses padding, other characters and unused bits that
/// are not zero.
pub(crate) fn base64url(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).ok()
}

/// Reads base64url with exactly `N` bytes.
pub(crate) fn base64url_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    base64url(text)?.try_into().ok()
}

/// Checks an Ed25519 signature with the strict rule of the format.
///
/// [`Ed25519Key::verify_strict`] refuses a key or a value `R` of small order,
/// compares the bytes of `R` and uses the equation without the cofactor. Two
/// rules are here, because the library does not always check them:
///
/// - It accepts a key that is not the canonical encoding of its point.
/// - It does not compare `S` with the group order when another crate in the
///   same build turns on its feature `legacy_compatibility`.
pub(crate) fn ed25519_is_valid(key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(public_key) = Ed25519Key::from_bytes(key) else {
        return false;
    };
    let key_is_canonical = public_key.to_edwards().compress().as_bytes() == key;

    let signature = Ed25519Signature::from_bytes(signature);
    let scalar_is_reduced = signature
        .s_bytes()
        .iter()
        .rev()
        .lt(GROUP_ORDER.iter().rev());

    key_is_canonical && scalar_is_reduced && public_key.verify_strict(message, &signature).is_ok()
}

/// Checks an ML-DSA-65 signature: FIPS 204, pure, with an empty context.
pub(crate) fn ml_dsa_65_is_valid(key: &[u8; 1952], message: &[u8], signature: &[u8; 3309]) -> bool {
    let key = MlDsaKey::<MlDsa65>::decode(&(*key).into());
    MlDsaSignature::<MlDsa65>::decode(&(*signature).into())
        .is_some_and(|signature| key.verify(message, &signature).is_ok())
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::constants::{ED25519_BASEPOINT_TABLE, EIGHT_TORSION};
    use curve25519_dalek::{EdwardsPoint, Scalar};
    use ed25519_dalek::{Signer as _, SigningKey};
    use sha2::{Digest as _, Sha512};

    use super::*;

    const MESSAGE: &[u8] = b"message";

    #[test]
    fn headers_are_the_fixed_bytes() {
        assert_eq!(
            base64url(ED25519_HEADER).unwrap(),
            br#"{"alg":"EdDSA","typ":"databeamer-submission+jws"}"#
        );
        assert_eq!(
            base64url(ML_DSA_65_HEADER).unwrap(),
            br#"{"alg":"ML-DSA-65","typ":"databeamer-submission+jws"}"#
        );
    }

    #[test]
    fn base64url_has_one_text_for_each_value() {
        assert_eq!(base64url("AQ"), Some(vec![1]));
        assert_eq!(base64url("-_8"), Some(vec![0xfb, 0xff]));
        for text in ["AQ==", "AR", "A", "+/8", "A Q", "AQ\n"] {
            assert_eq!(base64url(text), None, "{text}");
        }
    }

    #[test]
    fn accepts_a_normal_signature() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let signature = key.sign(MESSAGE).to_bytes();
        let public_key = key.verifying_key().to_bytes();

        assert!(ed25519_is_valid(&public_key, MESSAGE, &signature));
        assert!(!ed25519_is_valid(&public_key, b"other", &signature));
        assert!(!ed25519_is_valid(&[8; 32], MESSAGE, &signature));
    }

    #[test]
    fn refuses_a_scalar_that_is_not_reduced() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let mut signature = key.sign(MESSAGE).to_bytes();

        // S + L gives the same point, so only the comparison with L refuses it.
        let mut carry = 0;
        for (byte, order) in signature[32..].iter_mut().zip(GROUP_ORDER) {
            let sum = u16::from(*byte) + u16::from(order) + carry;
            *byte = sum.to_le_bytes()[0];
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        assert!(!ed25519_is_valid(
            &key.verifying_key().to_bytes(),
            MESSAGE,
            &signature
        ));
    }

    #[test]
    fn group_order_is_the_order_of_the_library() {
        let mut largest = GROUP_ORDER;
        largest[0] -= 1;
        assert_eq!(Scalar::from_canonical_bytes(largest).unwrap(), -Scalar::ONE);
        assert!(bool::from(
            Scalar::from_canonical_bytes(GROUP_ORDER).is_none()
        ));
    }

    /// The value `k` of RFC 8032 for a key and a value `R`.
    fn challenge(r: &EdwardsPoint, key: &EdwardsPoint) -> Scalar {
        let hash = Sha512::new()
            .chain_update(r.compress().as_bytes())
            .chain_update(key.compress().as_bytes())
            .chain_update(MESSAGE)
            .finalize();
        Scalar::from_bytes_mod_order_wide(&hash.into())
    }

    fn signature_bytes(r: &EdwardsPoint, s: Scalar) -> [u8; 64] {
        let mut signature = [0; 64];
        signature[..32].copy_from_slice(r.compress().as_bytes());
        signature[32..].copy_from_slice(s.as_bytes());
        signature
    }

    #[test]
    fn refuses_points_of_small_order() {
        let secret = Scalar::from(12_345_u64);
        let nonce = Scalar::from(67_890_u64);
        let key = &secret * ED25519_BASEPOINT_TABLE;
        let r = &nonce * ED25519_BASEPOINT_TABLE;

        for small in EIGHT_TORSION {
            // With the neutral point as the key, this signature obeys the equation.
            let signature = signature_bytes(&r, nonce);
            assert!(!ed25519_is_valid(
                small.compress().as_bytes(),
                MESSAGE,
                &signature
            ));

            // With the neutral point as `R`, this one does.
            let signature = signature_bytes(&small, challenge(&small, &key) * secret);
            assert!(!ed25519_is_valid(
                key.compress().as_bytes(),
                MESSAGE,
                &signature
            ));
        }
    }

    #[test]
    fn uses_the_equation_without_the_cofactor() {
        let secret = Scalar::from(12_345_u64);
        let nonce = Scalar::from(67_890_u64);
        let key = &secret * ED25519_BASEPOINT_TABLE;
        let r = &nonce * ED25519_BASEPOINT_TABLE;
        let sign = |r: &EdwardsPoint| signature_bytes(r, nonce + challenge(r, &key) * secret);

        assert!(ed25519_is_valid(
            key.compress().as_bytes(),
            MESSAGE,
            &sign(&r)
        ));
        // A check with the cofactor accepts each of these.
        for small in &EIGHT_TORSION[1..] {
            let signature = sign(&(r + small));
            assert!(!ed25519_is_valid(
                key.compress().as_bytes(),
                MESSAGE,
                &signature
            ));
        }
    }

    #[test]
    fn refuses_a_key_that_is_not_canonical() {
        // The largest encoded values of y are p + 0 to p + 18, the same points
        // as 0 to 18. Nobody knows a secret key for these points, so this test
        // compares the encodings.
        let mut decoded = 0;
        for low in 0xed..=0xff {
            for high in [0x7f, 0xff] {
                let mut key = [0xff; 32];
                key[0] = low;
                key[31] = high;
                if let Ok(point) = Ed25519Key::from_bytes(&key) {
                    decoded += 1;
                    assert_ne!(point.to_edwards().compress().as_bytes(), &key);
                }
                assert!(!ed25519_is_valid(&key, MESSAGE, &[0; 64]));
            }
        }
        assert!(
            decoded > 8,
            "the library decodes keys that are not canonical"
        );
    }
}
