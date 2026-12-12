//! The Falcon-512 verifier for Vector accounts: its address, its lengths, and
//! the identity of a key.
//!
//! The identity is the public key prepared, so that verifying does not redo
//! its NTT. A signature is the compressed form, zero-padded to
//! [`SIGNATURE_LEN`], over `"vector:" || message`.
#![cfg_attr(not(feature = "client"), no_std)]

use pinocchio::error::ProgramError;
use solana_address::declare_id;
use solana_falcon512::{
    Falcon512Pubkey, FALCON_512_PREPARED_PUBKEY_LEN, FALCON_512_PUBKEY_LEN,
    FALCON_512_SIGNATURE_LEN,
};
#[cfg(feature = "client")]
use solana_vector_sdk::{signed, SignError, VectorSigner};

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

/// The signer of a wire public key, for everything in `solana-vector-sdk`.
/// `sign` signs the bytes it is given: the compressed detached signature,
/// which this pads.
#[cfg(feature = "client")]
pub fn signer<'a>(
    public_key: &[u8; PUBLIC_KEY_LEN],
    mut sign: impl FnMut(&[u8]) -> Result<Vec<u8>, SignError> + 'a,
) -> Result<VectorSigner<'a>, ProgramError> {
    let identity = prepare(public_key)?;
    Ok(VectorSigner::new(ID, &identity, move |message| {
        let mut signature = sign(&signed(message))?;
        if signature.len() > SIGNATURE_LEN {
            return Err("the signature is longer than the verifier reads".into());
        }
        signature.resize(SIGNATURE_LEN, 0);
        Ok(signature)
    }))
}

/// The instruction, as the IDL has it: `solana_vector_sdk::execute` builds it.
#[allow(dead_code)]
#[cfg_attr(feature = "idl", derive(codama::CodamaInstructions))]
#[repr(u8)]
enum Instruction {
    /// Check that the account's key signed `message`. Vector's `Advance`, later
    /// in the transaction, checks that the message is that transaction.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "vector", docs = "The vector account, which stores the key")),
        codama(account(
            name = "message",
            docs = "The message, as an address: no account is there"
        ))
    )]
    Verify { signature: [u8; 666] } = 0,
}
const _: () = assert!(size_of::<Instruction>() == 1 + SIGNATURE_LEN);
