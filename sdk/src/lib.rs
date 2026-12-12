//! The Falcon-512 verifier for Vector accounts: its address, its lengths, and
//! the identity of a key.
//!
//! The identity is the public key prepared, so that verifying does not redo
//! its NTT. A signature is the compressed form, zero-padded to
//! [`SIGNATURE_LEN`], over `"vector:" || message`.
#![no_std]

use pinocchio::error::ProgramError;
use solana_address::declare_id;
use solana_falcon512::{
    Falcon512Pubkey, FALCON_512_PREPARED_PUBKEY_LEN, FALCON_512_PUBKEY_LEN,
    FALCON_512_SIGNATURE_LEN,
};

// A placeholder until the program has its deployment key.
declare_id!("EziKVYLrMyDsHi8TLtKD6LQEkwAEa8eyCrywGJAL2CfJ");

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
