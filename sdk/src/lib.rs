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
use vector_signer::{signed, SignError, VectorSigner};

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

/// The signer of a wire public key, for everything in `vector-signer`.
/// `sign` signs the bytes it is given: the compressed detached signature,
/// which this pads.
#[cfg(feature = "client")]
pub fn signer<'a>(
    public_key: &[u8; PUBLIC_KEY_LEN],
    mut sign: impl FnMut(&[u8]) -> Result<Vec<u8>, SignError> + 'a,
) -> Result<VectorSigner<'a>, ProgramError> {
    let identity = prepare(public_key)?;
    Ok(VectorSigner::new(
        ID,
        &identity,
        SIGNATURE_LEN,
        move |digest| {
            let mut signature = sign(&signed(digest))?;
            if signature.len() > SIGNATURE_LEN {
                return Err("the signature is longer than the verifier reads".into());
            }
            signature.resize(SIGNATURE_LEN, 0);
            Ok(signature)
        },
    ))
}

/// `Verify`, the program's one instruction, as the IDL has it:
/// `vector_signer::execute` builds it. Check that the account's key signed
/// `digest`. Vector's `Advance`, later in the transaction, checks that the
/// digest is that transaction. The data is the signature alone.
#[allow(dead_code)]
#[cfg_attr(
    feature = "idl",
    derive(codama::CodamaInstruction),
    codama(account(name = "vector", docs = "The vector account, which stores the key")),
    codama(account(
        name = "digest",
        docs = "The digest, as an address: no account is there"
    )),
    codama(account(name = "next", docs = "The vector account again: the key stays"))
)]
struct Verify {
    signature: [u8; 666],
}
const _: () = assert!(size_of::<Verify>() == SIGNATURE_LEN);
