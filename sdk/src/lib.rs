//! The SDK of the Falcon-512 verifier for Vector accounts.
//!
//! The identity is the public key prepared, so that verifying does not redo
//! its NTT. A signature is the compressed form, zero-padded to
//! [`SIGNATURE_LEN`], over `"vector:" || digest`.
#![cfg_attr(not(feature = "client"), no_std)]

use pinocchio::error::ProgramError;
use solana_address::declare_id;
use solana_falcon512::{
    Falcon512Pubkey, FALCON_512_PREPARED_PUBKEY_LEN, FALCON_512_PUBKEY_LEN,
    FALCON_512_SIGNATURE_LEN,
};
#[cfg(feature = "client")]
use {solana_address::Address, vector_signer::SignError};

#[cfg(feature = "idl")]
codama::codama_program!(name = "vector-falcon512");
declare_id!("Fa1con512JSkR6QYzxz7Sm3GVs6ETLwoSyexMSrMcHMb");

/// Length of the wire public key.
pub const PUBLIC_KEY_LEN: usize = FALCON_512_PUBKEY_LEN;

/// Length of the identity: the prepared public key.
pub const IDENTITY_LEN: usize = FALCON_512_PREPARED_PUBKEY_LEN;

/// Length of a signature: the compressed form, zero-padded.
pub const SIGNATURE_LEN: usize = FALCON_512_SIGNATURE_LEN;

/// The identity of a wire public key: what its account stores.
pub fn prepare(wire: &[u8; PUBLIC_KEY_LEN]) -> Result<[u8; IDENTITY_LEN], ProgramError> {
    let key = Falcon512Pubkey::<false>::from_bytes(*wire);
    Ok(*key.try_prepare_pubkey()?.as_bytes())
}

/// A Falcon-512 public key, for everything in `vector-signer`, from its wire
/// form. Its private key signs the message: the compressed detached
/// signature, which this pads.
#[cfg(feature = "client")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Falcon512 {
    identity: [u8; IDENTITY_LEN],
}

#[cfg(feature = "client")]
impl TryFrom<&[u8; PUBLIC_KEY_LEN]> for Falcon512 {
    type Error = ProgramError;

    fn try_from(wire: &[u8; PUBLIC_KEY_LEN]) -> Result<Self, ProgramError> {
        Ok(Self {
            identity: prepare(wire)?,
        })
    }
}

#[cfg(feature = "client")]
impl vector_signer::Key for Falcon512 {
    type Update = ();

    fn verifier(&self) -> Address {
        ID
    }

    fn identity(&self) -> Vec<u8> {
        self.identity.to_vec()
    }

    fn update(&self, _: &()) -> Result<Vec<u8>, vector_signer::SignError> {
        Ok(Vec::new())
    }

    fn signature_len(&self) -> usize {
        SIGNATURE_LEN
    }

    /// The compressed form: header `0x39`, a 40-byte nonce, then at least a
    /// byte of `s2`, which this pads with zeros.
    fn encode(&self, _: &[u8], mut signature: Vec<u8>) -> Result<Vec<u8>, SignError> {
        if signature.len() <= 41 || signature.len() > SIGNATURE_LEN || signature[0] != 0x39 {
            return Err("not a compressed Falcon-512 signature".into());
        }
        signature.resize(SIGNATURE_LEN, 0);
        Ok(signature)
    }
}

/// `Verify`, the program's one instruction, as the IDL has it:
/// `vector_signer::execute` builds it. Check that the account's key signed
/// `digest`. Vector's `Advance`, later in the transaction, checks that the
/// digest is that transaction. The data is the signature alone: the key never
/// changes, so the account's `state_len` is 0 and it has no state.
#[allow(dead_code)]
#[cfg_attr(
    feature = "idl",
    derive(codama::CodamaInstruction),
    codama(account(name = "vector", docs = "The vector account, which stores the key")),
    codama(account(
        name = "digest",
        docs = "The digest, as an address: no account is there",
        display(skip = always)
    )),
    codama(display(
        intent = "Verify Falcon-512 signature",
        interpolated_intent = "Verify Falcon-512 signature by vector ${accounts.vector}"
    ))
)]
struct Verify {
    signature: [u8; 666],
}
const _: () = assert!(size_of::<Verify>() == SIGNATURE_LEN);
