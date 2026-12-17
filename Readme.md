# Falcon-512 for Vector

A [Vector](https://github.com/blueshift-gg/vector) account controlled by a [Falcon-512](https://falcon-sign.info) key: post-quantum, with the smallest signature of the lattice schemes. Falcon is not a NIST standard yet (FN-DSA is a draft). Verified onchain by [`solana-falcon512`](https://github.com/blueshift-gg/solana-falcon512).

> [!WARNING]
> Unaudited, and not deployed.

| | |
|---|---|
| Program ID | `Fa1con512JSkR6QYzxz7Sm3GVs6ETLwoSyexMSrMcHMb` |
| Identity | 1,024 bytes: the 897-byte public key, prepared |
| Signature | 666 bytes: the compressed form, zero-padded |
| The key signs | `"vector:" \|\| message` |
| Compute units | about 175K, with the `Advance`; it varies with the key and signature |

## Use it

The account stores the key with its number-theoretic transform done. The SDK does that, and pads the signature:

```rust
use vector_falcon512::Falcon512;
use vector_signer::{execute, Account, Options};

let account = Account::new(Falcon512::try_from(&public_key)?);
let executed = execute(
    &mut [account.at(nonce, ()).sign_with(|message| Ok(key.sign(message)))],
    &fee_payer,
    &instructions,
    &Options { valid_until: Some(slot + 150), ..Options::default() },
)?;
```

```ts
import { execute, vector } from "@blueshift-gg/vector";
import { falcon512 } from "@blueshift-gg/vector-falcon512";

const account = vector(falcon512(publicKey));
const { instructions } = await execute({
  signers: [{ ...account.at(nonce), sign: (message) => falcon.sign(message, secretKey) }],
  feePayer,
  instructions: actions,
  validUntil: slot + 150,
});
```

The SDK hands your function exactly the bytes the key signs, and never sees the key.

`account.initialize` creates the account, and everything else that is the same for every verifier is in the [Vector Readme](https://github.com/blueshift-gg/vector#use-it).

## What it refuses

Nothing checks the prepared key when the account is created. `Verify` refuses one with a coefficient out of range, every time, so a wrong one only strands the account of whoever registered it. It can't check that a key came from real key generation.

It has no account of its own, so it refuses a `Verify` with any account after the digest.

The tests sign with [PQClean](https://github.com/PQClean/PQClean)'s reference implementation.

## This repository

```text
program/    the verifier: one `verify` function on vector-interface
sdk/        vector-falcon512: its address, lengths and key. The program takes its ID from here
sdk/ts/     @blueshift-gg/vector-falcon512: the same key in TypeScript, checked against the Rust one by fixtures/sdk.json
idl.json    the IDL, read from the SDK by Codama
```

```sh
cargo build-sbf --arch v3 --manifest-path program/Cargo.toml
cargo test --workspace
```

The tests run this program with Vector's, through Vector's [test harness](https://github.com/blueshift-gg/vector/tree/master/crates/testing).

## License

[MIT](LICENSE)
