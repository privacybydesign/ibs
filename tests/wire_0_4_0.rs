//! Holds this crate to the keys and signatures ibs 0.4.0 wrote.
//!
//! PostGuard's `pg-core` stores these types through their serde implementation, in bincode's
//! version-1 layout: signatures in every container, the public key and the user signing keys
//! in what the PKG hands out and keeps on disk. PostGuard promises those containers stay
//! readable (`COMPATIBILITY.md` in `privacybydesign/postguard`). The encoding is not written
//! down in this crate. It is whatever `curve25519-dalek`'s serde support produces for a point
//! and a scalar, so a dependency bump can change it while every test here still passes,
//! because writing and reading change together.
//!
//! The vector below was written by ibs 0.4.0 from crates.io, on `curve25519-dalek` 4 and
//! `sha3` 0.10: a master public key, a user signing key for `alice@example.com`, and that
//! key's signature over `header` followed by `payload`.

#![cfg(feature = "serde")]

use ibs::gg::{Identity, PublicKey, Signature, Signer, UserSecretKey, Verifier};
use ibs::gg::{PK_BYTES, SIG_BYTES, USK_BYTES};

const PUBLIC_KEY: &[&str] = &["b2c9173fc6e809dc9166b8e5a03b42d1e2650e82866181215d9a7fe75ac12400"];

const USER_SIGNING_KEY: &[&str] = &[
    "e21dbce4c0410a986dfcece2f968f2d898536f6d8cc296debc26a373ee32650f",
    "1aa2f172b5286af84da9586f4f6f3fffb38e45956c6886826ed429884b00a60f",
    "18cfe3debfc85e80d4a66a8be182342e13d3d23b8b65573783f9094fb084770b",
];

const SIGNATURE: &[&str] = &[
    "f01c8efff6eedb41754e17871bd444b7a0f7d2866a578bfb325f812f379b7432",
    "caa7b8767ddb9a4f984de0e52059992a9044b6fdc55be9a8fdba0c5f4114c106",
    "1aa2f172b5286af84da9586f4f6f3fffb38e45956c6886826ed429884b00a60f",
];

fn unhex(parts: &[&str]) -> Vec<u8> {
    let hex: String = parts.concat();
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("a hex digit"))
        .collect()
}

/// bincode's version-1 layout, which is what pg-core reads and writes these types in.
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8], what: &str) -> T {
    bincode_next::serde::decode_from_slice(bytes, bincode_next::config::legacy())
        .unwrap_or_else(|e| panic!("{what} written by ibs 0.4.0 no longer decodes: {e}"))
        .0
}

fn encode<T: serde::Serialize>(value: &T) -> Vec<u8> {
    bincode_next::serde::encode_to_vec(value, bincode_next::config::legacy()).unwrap()
}

#[test]
fn a_signature_made_by_0_4_0_still_verifies() {
    let pk: PublicKey = decode(&unhex(PUBLIC_KEY), "a public key");
    let sig: Signature = decode(&unhex(SIGNATURE), "a signature");
    let id = Identity::from("alice@example.com");

    assert!(
        Verifier::new()
            .chain(b"header")
            .chain(b"payload")
            .verify(&pk, &sig, &id),
        "a signature made by ibs 0.4.0 no longer verifies. The hash, the identity derivation \
         or the group arithmetic changed, and every signed PostGuard container with it",
    );
    assert!(
        !Verifier::new()
            .chain(b"header")
            .chain(b"another payload")
            .verify(&pk, &sig, &id),
        "the 0.4.0 signature verifies over a message it was not made for",
    );
}

#[test]
fn keys_and_signatures_are_written_as_0_4_0_wrote_them() {
    let (pk_bytes, usk_bytes, sig_bytes) =
        (unhex(PUBLIC_KEY), unhex(USER_SIGNING_KEY), unhex(SIGNATURE));

    // No length prefix and no framing: a point or a scalar is its 32 bytes.
    assert_eq!(pk_bytes.len(), PK_BYTES);
    assert_eq!(usk_bytes.len(), USK_BYTES);
    assert_eq!(sig_bytes.len(), SIG_BYTES);

    let pk: PublicKey = decode(&pk_bytes, "a public key");
    let usk: UserSecretKey = decode(&usk_bytes, "a user signing key");
    let sig: Signature = decode(&sig_bytes, "a signature");

    assert_eq!(
        encode(&pk),
        pk_bytes,
        "the public key is written differently"
    );
    assert_eq!(
        encode(&usk),
        usk_bytes,
        "the user signing key is written differently"
    );
    assert_eq!(
        encode(&sig),
        sig_bytes,
        "the signature is written differently"
    );
}

#[test]
fn a_signing_key_issued_by_0_4_0_still_signs() {
    let pk: PublicKey = decode(&unhex(PUBLIC_KEY), "a public key");
    let usk: UserSecretKey = decode(&unhex(USER_SIGNING_KEY), "a user signing key");
    let id = Identity::from("alice@example.com");

    let sig = Signer::new()
        .chain(b"a new message")
        .sign(&usk, &mut rand::rng());

    assert!(
        Verifier::new()
            .chain(b"a new message")
            .verify(&pk, &sig, &id),
        "a user signing key issued under ibs 0.4.0 no longer produces signatures that verify \
         under the master public key it was issued for",
    );
}
