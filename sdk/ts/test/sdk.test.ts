/**
 * `fixtures/sdk.json`, which the Rust SDK writes and checks: this package
 * builds every byte of it from the same public key and signature.
 */
import { expect, test } from "vitest";
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { readFileSync } from "fs";
import { prepare, vector } from "@blueshift-gg/vector";
import { falcon512 } from "../src/index.js";

const fixture = JSON.parse(readFileSync(new URL("../../../fixtures/sdk.json", import.meta.url), "utf8"));
const bytes = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const json = (ix: TransactionInstruction) => ({
  programId: ix.programId.toBase58(),
  keys: ix.keys.map(({ pubkey, isSigner, isWritable }) => ({ pubkey: pubkey.toBase58(), isSigner, isWritable })),
  data: hex(ix.data),
});
const feePayer = new PublicKey(fixture.feePayer);
const nonce = bytes(fixture.nonce);
/** The fixture never expires. */
const validUntil = 2n ** 64n - 1n;

test("the key, its account and a signed transaction are the Rust SDK's", () => {
  const key = falcon512(bytes(fixture.publicKey));
  expect({
    verifier: key.verifier.toBase58(),
    signatureLength: key.signatureLength,
    identityLength: key.identityLength,
    stateLength: key.stateLength,
    identity: hex(key.identity),
  }).toEqual({
    verifier: fixture.verifier,
    signatureLength: fixture.signatureLength,
    identityLength: fixture.identityLength,
    stateLength: fixture.stateLength,
    identity: fixture.identity,
  });
  const account = vector(key);
  expect(account.address.toBase58()).toBe(fixture.address);
  expect(account.initialize(feePayer).map(json)).toEqual(fixture.initialize);
  const prepared = prepare({ signers: [account.at(nonce, ...([] as const))], feePayer, instructions: [], validUntil });
  expect(hex(prepared.digest)).toBe(fixture.digest);
  expect(hex(prepared.messages[0])).toBe(fixture.message);
  expect(prepared.finish([bytes(fixture.signature)]).map(json)).toEqual(fixture.instructions);
});

test("an answer that is not a compressed signature is refused before it is padded", () => {
  const account = vector(falcon512(bytes(fixture.publicKey)));
  for (const answer of [new Uint8Array(), new Uint8Array(100), bytes(fixture.signature).fill(0x39).subarray(0, 41)]) {
    const prepared = prepare({ signers: [account.at(nonce)], feePayer, instructions: [], validUntil });
    expect(() => prepared.finish([answer])).toThrow("Not a compressed Falcon-512 signature");
  }
});
