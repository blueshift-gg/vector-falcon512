//! Falcon-512: what every verifier has to support, and the signatures, keys
//! and transactions that are refused.
//!
//! The identity is the prepared form of the 897-byte wire public key, which
//! is what the account stores.

use mollusk_svm::{
    program::keyed_account_for_system_program, result::types::TransactionProgramResult, Mollusk,
};
use pqcrypto_falcon::falcon512;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey as _};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_program_error::ProgramError;
use solana_system_interface::instruction::transfer;
use vector_falcon512::{prepare, Falcon512, ID as FALCON512, SIGNATURE_LEN};
use vector_signer::{
    execute, find_vector_pda, signed, Account as Vector, Options, Prepared, SignError,
};
use vector_testing::{
    account_len, build_vector_account, load_vector, outer_signer, process_transaction, unsigned,
    AnyKey, Scheme, NEVER_EXPIRES, NONCE,
};

/// Vector and this verifier, as built.
fn mollusk() -> Mollusk {
    let mut mollusk = Mollusk::new(&FALCON512, "../target/deploy/vector_falcon512_program");
    load_vector(&mut mollusk);
    mollusk
}

/// Sign via PQClean and zero-pad the variable-length detached signature to
/// the wire-format 666 bytes the verifier expects.
fn sign(message: &[u8; 32], sk: &falcon512::SecretKey) -> Vec<u8> {
    let mut signature = falcon512::detached_sign(&signed(message), sk)
        .as_bytes()
        .to_vec();
    assert!(signature.len() <= SIGNATURE_LEN);
    signature.resize(SIGNATURE_LEN, 0);
    signature
}

/// A new key, and the identity of its account.
fn keypair() -> (falcon512::SecretKey, Vec<u8>) {
    let (pk, sk) = falcon512::keypair();
    (
        sk,
        prepare(pk.as_bytes().try_into().unwrap()).unwrap().to_vec(),
    )
}

/// The scenarios every scheme shares, with a new key.
fn scheme() -> Scheme<'static, Falcon512, impl FnMut(&[u8]) -> Result<Vec<u8>, SignError>> {
    let (pk, sk) = falcon512::keypair();
    let wire: &[u8; 897] = pk.as_bytes().try_into().unwrap();
    Scheme {
        name: "falcon512",
        key: Falcon512::try_from(wire).unwrap(),
        update: (),
        sign: move |message: &[u8]| Ok(falcon512::detached_sign(message, &sk).as_bytes().to_vec()),
        mollusk,
    }
}

/// `[verify, advance]`, carrying `signature`.
fn finish(prepared: Prepared, signature: &[u8]) -> [Instruction; 2] {
    prepared.finish(&[signature]).unwrap().try_into().unwrap()
}

/// `[verify, advance]` for `identity` at `NONCE`, signed.
fn signed_advance(identity: &[u8], sk: &falcon512::SecretKey) -> [Instruction; 2] {
    let prepared = unsigned(&FALCON512, identity, SIGNATURE_LEN, &[], NONCE, &[]);
    let signature = sign(&prepared.digest, sk);
    finish(prepared, &signature)
}

#[test]
fn initialize() {
    scheme().initialize();
}

/// An account at `NONCE` with nothing to do but advance.
struct World {
    mollusk: Mollusk,
    sk: falcon512::SecretKey,
    identity: Vec<u8>,
    vector: Address,
    account: Account,
}

impl World {
    fn new() -> Self {
        let mut mollusk = mollusk();
        mollusk.compute_budget.compute_unit_limit = 500_000;
        let (sk, identity) = keypair();
        let (vector, _) = find_vector_pda(&FALCON512, &identity);
        let account = build_vector_account(
            NONCE,
            &FALCON512,
            &identity,
            mollusk.sysvars.rent.minimum_balance(account_len(&identity)),
            &identity,
        );
        Self {
            mollusk,
            sk,
            identity,
            vector,
            account,
        }
    }

    /// The transaction fails at instruction `index` with a bad signature,
    /// and the account is as it was.
    fn assert_refused(&self, instructions: &[&Instruction], index: usize) {
        self.assert_fails(
            instructions,
            index,
            ProgramError::MissingRequiredSignature,
            &[],
        );
    }

    fn assert_fails(
        &self,
        instructions: &[&Instruction],
        index: usize,
        error: ProgramError,
        others: &[(Address, Account)],
    ) {
        let accounts = [&[(self.vector, self.account.clone())], others].concat();
        let result =
            process_transaction(&self.mollusk, instructions.iter().copied(), &accounts, &[]);
        assert_eq!(
            result.program_result,
            TransactionProgramResult::Failure(index, error)
        );
        assert_eq!(result.resulting_accounts, accounts);
    }
}

#[test]
fn advance_empty() {
    scheme().advance_empty();
}

/// A client generated from `idl.json` builds the `Verify` the SDK builds.
#[test]
fn the_idl_is_the_verify_the_sdk_builds() {
    scheme().verify_is_the_idls(include_str!("../../idl.json"));
}

#[test]
fn advance_round_trips_spl_mint_authority() {
    scheme().round_trip_spl();
}

#[test]
fn close_via_advance() {
    scheme().close_via_advance();
}

#[test]
fn withdraw_via_advance() {
    scheme().withdraw_via_advance();
}

#[test]
fn refusals() {
    scheme().refusals();
}

// What the verifier refuses. Rejection of malformed Falcon signatures
// (encoding, padding, header, norm bound) is tested in `solana-falcon512`
// itself, against PQClean.

#[test]
fn verify_refuses_a_signature_of_another_key() {
    let world = World::new();
    let prepared = unsigned(&FALCON512, &world.identity, SIGNATURE_LEN, &[], NONCE, &[]);
    let message = prepared.digest;
    let (other, _) = keypair();
    let [verify, advance] = finish(prepared, &sign(&message, &other));
    world.assert_refused(&[&verify, &advance], 0);
}

#[test]
fn verify_refuses_an_all_zero_signature() {
    let world = World::new();
    let prepared = unsigned(&FALCON512, &world.identity, SIGNATURE_LEN, &[], NONCE, &[]);
    let [verify, advance] = finish(prepared, &[0; SIGNATURE_LEN]);
    world.assert_refused(&[&verify, &advance], 0);
}

/// Nobody signs what a `Verify` holds, so anyone can change it: a byte
/// more or less is no longer a signature.
#[test]
fn verify_refuses_a_signature_of_another_length() {
    let world = World::new();
    let [verify, advance] = signed_advance(&world.identity, &world.sk);
    let mut longer = verify.clone();
    longer.data.push(0);
    let mut shorter = verify;
    shorter.data.pop();
    for verify in [longer, shorter] {
        world.assert_fails(
            &[&verify, &advance],
            0,
            ProgramError::InvalidInstructionData,
            &[],
        );
    }
}

/// `Initialize` stores the key as given, so the verifier checks it every
/// time: an account whose key has a coefficient out of range never verifies.
#[test]
fn verify_refuses_an_account_whose_key_is_not_a_key() {
    let mut world = World::new();
    let mut identity = world.identity.clone();
    let last = identity.len() - 2;
    identity[last..].copy_from_slice(&u16::MAX.to_le_bytes());
    world.vector = find_vector_pda(&FALCON512, &identity).0;
    world.account = build_vector_account(NONCE, &FALCON512, &identity, 10_000_000, &identity);

    let [verify, advance] = signed_advance(&identity, &world.sk);
    world.assert_fails(
        &[&verify, &advance],
        0,
        ProgramError::InvalidAccountData,
        &[],
    );
}

// What `Advance` refuses. In each of these the verifier says yes to a valid
// signature: it is the wrong question, and only `Advance` can tell.

/// A `Verify` of another message, which the key signed: as one from a
/// transaction that failed or expired would be.
#[test]
fn advance_refuses_a_verify_of_another_message() {
    let world = World::new();
    let old = [7; 32];
    let [mut verify, advance] = signed_advance(&world.identity, &world.sk);
    verify.accounts[1].pubkey = old.into();
    verify.data = sign(&old, &world.sk).to_vec();
    world.assert_refused(&[&verify, &advance], 1);
}

#[test]
fn advance_refuses_to_go_without_its_verify() {
    let world = World::new();
    let [_, advance] = signed_advance(&world.identity, &world.sk);
    world.assert_refused(&[&advance], 0);
}

/// The account names another verifier: Falcon's refuses it, though its key
/// signed, and so would `Advance`.
#[test]
fn a_verify_of_a_program_the_account_does_not_name_is_refused() {
    let mut world = World::new();
    let verifier = Address::new_unique();
    world.vector = find_vector_pda(&verifier, &world.identity).0;
    world.account = build_vector_account(
        NONCE,
        &verifier,
        &world.identity,
        10_000_000,
        &world.identity,
    );

    // The Falcon verifier's `Verify`, on this account.
    let prepared = unsigned(&verifier, &world.identity, SIGNATURE_LEN, &[], NONCE, &[]);
    let message = prepared.digest;
    let [mut verify, advance] = prepared
        .finish(&[&sign(&message, &world.sk)])
        .unwrap()
        .try_into()
        .unwrap();
    verify.program_id = FALCON512;
    world.assert_fails(
        &[&verify, &advance],
        0,
        ProgramError::InvalidAccountData,
        &[],
    );
}

/// Signed with a transfer first, and run with it between the `Verify` and
/// the `Advance`: the order of the instructions is signed too.
#[test]
fn advance_refuses_the_instructions_in_another_order() {
    let world = World::new();
    let (system_program, _) = keyed_account_for_system_program();
    let (from, to) = (outer_signer(), Address::new_unique());
    let between = transfer(&from, &to, 1);
    let others = [
        (from, Account::new(1_000_000_000, 0, &system_program)),
        (to, Account::new(1_000_000_000, 0, &system_program)),
    ];

    // Signed as it will run, the transfer before the advance.
    let key = AnyKey {
        verifier: FALCON512,
        identity: world.identity.clone(),
        identity_len: world.identity.len(),
        signature_len: SIGNATURE_LEN,
        state_len: 0,
    };
    // `AnyKey`'s message is the digest itself.
    let approval = Vector::new(key)
        .at(NONCE, vec![])
        .sign_with(|digest| Ok(sign(digest.try_into()?, &world.sk)));
    let options = Options {
        before: std::slice::from_ref(&between),
        ..NEVER_EXPIRES
    };
    let executed = execute(&mut [approval], &from, &[], &options).unwrap();
    let [between, verify, advance] = &executed.instructions[..] else {
        panic!("the transfer, a Verify and the advance");
    };
    world.assert_fails(
        &[verify, between, advance],
        2,
        ProgramError::MissingRequiredSignature,
        &others,
    );
}

/// A `Verify` on another account of the same key and verifier.
#[test]
fn advance_refuses_a_verify_of_another_account() {
    let world = World::new();
    let (_, other) = keypair();
    let twin_address = find_vector_pda(&FALCON512, &other).0;
    // The other account holds the same key, which signed this message: the
    // signature verifies there.
    let prepared = unsigned(&FALCON512, &world.identity, SIGNATURE_LEN, &[], NONCE, &[]);
    let message = prepared.digest;
    let [mut verify, advance] = finish(prepared, &sign(&message, &world.sk));
    verify.accounts[0].pubkey = twin_address;
    let twin = build_vector_account(NONCE, &FALCON512, &other, 10_000_000, &world.identity);
    world.assert_fails(
        &[&verify, &advance],
        1,
        ProgramError::MissingRequiredSignature,
        &[(verify.accounts[0].pubkey, twin)],
    );
}

/// An answer that is not the compressed form, an empty one say, is refused
/// before it is padded into a signature: nothing that follows it signs.
#[test]
fn an_answer_that_is_no_signature_is_refused_before_the_next_key_signs() {
    let key = scheme().key;
    for answer in [vec![], vec![0x39; 41], vec![0; 100]] {
        let approval = Vector::new(key.clone()).at(NONCE, ());
        let signing = approval.sign_with(move |_| Ok(answer.clone()));
        let Err(refused) = execute(&mut [signing], &outer_signer(), &[], &NEVER_EXPIRES) else {
            panic!("an answer that is no signature went in");
        };
        assert!(
            refused.to_string().contains("not a compressed"),
            "{refused}"
        );
    }
}

/// `fixtures/sdk.json`: what the TypeScript package builds for the same key,
/// byte for byte. `VECTOR_WRITE_FIXTURES=1` writes it anew.
#[test]
fn the_typescript_sdk_builds_what_this_one_does() {
    vector_testing::sdk_fixture(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/sdk.json"),
        |public| Falcon512::try_from(<&[u8; 897]>::try_from(public).unwrap()).unwrap(),
        (),
        "null",
        || {
            let (pk, sk) = falcon512::keypair();
            let sign = move |message: &[u8]| {
                Ok(falcon512::detached_sign(message, &sk).as_bytes().to_vec())
            };
            (pk.as_bytes().to_vec(), Box::new(sign))
        },
    );
}

/// Upper bound on `Verify` + `Advance` compute units for an empty advance.
///
/// The Readme reports about 175K CUs; verification is bimodal around ~170.6K
/// and ~180.4K CUs depending on whether SHAKE256 hash-to-point rejection
/// sampling needs an extra Keccak permutation. 200,000 CUs matches Solana's
/// default single-instruction budget and leaves headroom for the rare extra
/// permutation while catching real compute regressions in CI.
const ADVANCE_CU_CEILING: u64 = 200_000;

/// `Verify` + `Advance` stays under the compute-unit ceiling across distinct
/// keys and messages.
#[test]
fn advance_stays_within_cu_ceiling() {
    let mut consumed = Vec::with_capacity(16);
    for i in 1u8..=16 {
        let mut world = World::new();
        let nonce = [i; 32];
        world.account = build_vector_account(
            nonce,
            &FALCON512,
            &world.identity,
            world
                .mollusk
                .sysvars
                .rent
                .minimum_balance(account_len(&world.identity)),
            &world.identity,
        );
        let prepared = unsigned(&FALCON512, &world.identity, SIGNATURE_LEN, &[], nonce, &[]);
        let signature = sign(&prepared.digest, &world.sk);
        let transaction = finish(prepared, &signature);
        let result = process_transaction(
            &world.mollusk,
            &transaction,
            &[(world.vector, world.account.clone())],
            &[],
        );
        assert_eq!(result.program_result, TransactionProgramResult::Success);
        assert!(
            result.compute_units_consumed <= ADVANCE_CU_CEILING,
            "falcon512 advance sample {i} consumed {} CUs, exceeding ceiling {ADVANCE_CU_CEILING}",
            result.compute_units_consumed,
        );
        consumed.push(result.compute_units_consumed);
    }
    consumed.sort_unstable();
    println!(
        "falcon512 advance CU ceiling check (n={}): min={} p50={} max={} ceiling={ADVANCE_CU_CEILING}",
        consumed.len(),
        consumed[0],
        consumed[consumed.len() / 2],
        consumed[consumed.len() - 1],
    );
}
