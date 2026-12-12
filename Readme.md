# Falcon-512 for Vector

A [Vector](https://github.com/blueshift-gg/vector) account controlled by a [Falcon-512](https://falcon-sign.info) key: post-quantum, with the smallest signature of the lattice schemes. Falcon is not a NIST standard yet (FN-DSA is a draft). Verified onchain by [`solana-falcon512`](https://github.com/blueshift-gg/solana-falcon512).

> [!WARNING]
> Unaudited, and not deployed. The program ID is a placeholder.

| | |
|---|---|
| Program ID | `EziKVYLrMyDsHi8TLtKD6LQEkwAEa8eyCrywGJAL2CfJ` |
| Identity | 1,024 bytes: the 897-byte public key, prepared |
| Signature | 666 bytes: the compressed form, zero-padded |
| The key signs | `"vector:" \|\| message` |
| Compute units | about 180K, with the `Advance`; it varies with the key and signature |

## Use it

The account stores the key with its number-theoretic transform done, which the client computes:

```rust
use solana_vector_falcon512_sdk::{prepare, ID as FALCON512, SIGNATURE_LEN};

let identity = prepare(&public_key)?;
let advance = sign_advance_instructions(
    AdvanceSigner::new(&FALCON512, &identity),
    &nonce,
    |message| {
        let mut signature = key.sign(&signed(message));
        signature.resize(SIGNATURE_LEN, 0);
        signature
    },
    &[],
    &[passthrough],
    None,
    None,
);
```

```ts
import { FALCON512, falcon512Identity, signMessageFalcon512 } from "@blueshift-gg/vector/falcon512";

const advance = signAdvanceInstructions(
  { verifier: FALCON512, identity: falcon512Identity(keypair.publicKey), nonce },
  (message) => signMessageFalcon512(keypair, message),
  [],
  [passthrough]
);
```

`passthrough` is what the account does. Creating an account, and everything else that is the same for every verifier, is in the [Vector Readme](https://github.com/blueshift-gg/vector#use-it).

## What it refuses

Nothing checks the prepared key when the account is created. `Verify` refuses one with a coefficient out of range, every time, so a wrong one only strands the account of whoever registered it. It can't check that a key came from real key generation.

It refuses a next key: a Falcon account keeps its key.

The tests sign with [PQClean](https://github.com/PQClean/PQClean)'s reference implementation.

## This repository

```text
program/    the verifier: one `verify` function on solana-vector-verifier
sdk/        solana-vector-falcon512-sdk: its address and lengths, which the program uses too
```

```sh
cargo build-sbf --arch v0 --manifest-path program/Cargo.toml
cargo test --workspace
```

The tests run this program with Vector's, through Vector's [test harness](https://github.com/blueshift-gg/vector/tree/master/crates/testing).

## License

[MIT](LICENSE)
