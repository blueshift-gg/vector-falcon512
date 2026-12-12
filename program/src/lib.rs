//! The Falcon-512 verifier for Vector accounts. See [`solana_vector_verifier`].
//!
//! The identity is the prepared public key: the 897-byte wire key with its
//! NTT done, so that verifying does not redo it. The account stores it as
//! its owner gave it, and `Verify` refuses one that is not a key. A signature
//! is the compressed form, zero-padded to 666 bytes, over
//! `"vector:" || message`.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_falcon512::{Falcon512PreparedPubkey, Falcon512Signature};
use solana_vector_verifier::{signed, Entry};

pinocchio::program_entrypoint!(process_instruction);
// Nothing allocates: every buffer is on the stack. An allocation panics.
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

pub use solana_vector_falcon512_sdk::ID;

/// `Verify`, the program's one instruction: see [`solana_vector_verifier::verify`].
pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    solana_vector_verifier::verify(accounts, instruction_data, verify)
}

/// Check that the key `identity` signed `entry`'s message.
pub fn verify(identity: &[u8], entry: &Entry) -> ProgramResult {
    // The key never changes.
    if entry.next_key.is_some() {
        return Err(ProgramError::InvalidInstructionData);
    }
    // Read in place, as 16-bit coefficients: the header keeps the identity
    // aligned. Every coefficient in range, or it is not a key.
    let key = Falcon512PreparedPubkey::<false>::try_from_slice(identity)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    let signature = Falcon512Signature::try_from_slice(entry.signature)
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    if signature.verify_with_prepared(&signed(entry.message), key) {
        Ok(())
    } else {
        Err(ProgramError::MissingRequiredSignature)
    }
}
