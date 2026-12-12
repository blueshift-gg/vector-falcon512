# Falcon-512 for Vector

[![mainnet](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-falcon512/badges/mainnet.json)](https://github.com/blueshift-gg/vector-falcon512/actions/workflows/badges.yml)
[![devnet](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-falcon512/badges/devnet.json)](https://github.com/blueshift-gg/vector-falcon512/actions/workflows/badges.yml)
[![audit](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-falcon512/badges/audit.json)](https://github.com/blueshift-gg/vector-falcon512/actions/workflows/badges.yml)
[![formal verification](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-falcon512/badges/formal-verification.json)](https://github.com/blueshift-gg/vector-falcon512/actions/workflows/badges.yml)

A [Vector](https://github.com/blueshift-gg/vector) account controlled by a [Falcon-512](https://falcon-sign.info) key: post-quantum, with the smallest signature of the lattice schemes. Falcon is not a NIST standard yet (FN-DSA is a draft). Verified onchain by [`solana-falcon512`](https://github.com/blueshift-gg/solana-falcon512).

> [!WARNING]
> Unaudited, and not deployed.

| | |
|---|---|
| Program ID | `Fa1con512JSkR6QYzxz7Sm3GVs6ETLwoSyexMSrMcHMb` |
| Identity | 1,024 bytes: the 897-byte public key, prepared |
| Signature | 666 bytes: the compressed form, zero-padded |
| The key signs | `"vector:" \|\| message` |
| Compute units | about 174K, with the `Advance`; it varies with the key and signature |

## Use it

The account stores the key with its number-theoretic transform done. The SDK does that, and pads the signature:

```rust
use solana_vector_sdk::{execute, Options};

let mut signer = solana_vector_falcon512_sdk::signer(&public_key, |bytes| Ok(key.sign(bytes)))?;
let executed = execute(
    &mut [signer.at(nonce)],
    &fee_payer,
    &instructions,
    &Options { valid_until: Some(slot + 150), ..Options::default() },
)?;
```

```ts
import { execute } from "@blueshift-gg/vector";
import { falcon512Signer } from "@blueshift-gg/vector/falcon512";

const signer = falcon512Signer(publicKey, (bytes) => falcon512.sign(bytes, secretKey));
const { instructions } = await execute({
  signers: [{ signer, nonce }],
  feePayer,
  instructions: actions,
  validUntil: slot + 150,
});
```

The SDK hands your function exactly the bytes the key signs, and never sees the key.

`initialize` creates the account, and everything else that is the same for every verifier is in the [Vector Readme](https://github.com/blueshift-gg/vector#use-it).

## What it refuses

Nothing checks the prepared key when the account is created. `Verify` refuses one with a coefficient out of range, every time, so a wrong one only strands the account of whoever registered it. It can't check that a key came from real key generation.

It refuses a next key: a Falcon account keeps its key.

The tests sign with [PQClean](https://github.com/PQClean/PQClean)'s reference implementation.

## This repository

```text
program/    the verifier: one `verify` function on solana-vector-verifier
sdk/        solana-vector-falcon512-sdk: its address, lengths and signer. The program takes its ID from here
idl.json    the IDL, read from the SDK by Codama
```

```sh
cargo build-sbf --arch v0 --manifest-path program/Cargo.toml
cargo test --workspace

# The exact bytes that are deployed, in Docker.
solana-verify build --library-name vector_falcon512
```

The tests run this program with Vector's, through Vector's [test harness](https://github.com/blueshift-gg/vector/tree/master/crates/testing).

## License

[MIT](LICENSE)
