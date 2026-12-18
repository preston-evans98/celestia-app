// Run against the public discovery and stake captures in the MetaMask demo.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { bytesToHex, hashTypedData } from "viem";
import { discover, prepare, rotationRequest } from "./wallet.mjs";

const [discovery, stake] = JSON.parse(readFileSync(process.argv[2]));
const provider = { request: async ({ method }) => {
  if (method === "eth_chainId") return discovery.chainId;
  assert.equal(method, "eth_signTypedData_v4");
  return discovery.signature;
} };
const verify = async request => {
  const origin = "http://127.0.0.1:5184";
  const response = await fetch(origin + "/verify", {
    method: "POST", headers: { Origin: origin, "Content-Type": "application/json" },
    body: JSON.stringify(request),
  });
  return response.json();
};
await assert.rejects(discover(provider, discovery.account), /discovery/);
await assert.rejects(discover(provider, discovery.account, () => ({ valid: true, publicKey: "0x00" })), /discovery/);
const wallet = await discover(provider, discovery.account, verify);
const account = { ...wallet, accountNumber: 0n, sequence: 0n, fee: 5000n, gasLimit: 300000n };
const { typedData, finish } = prepare(account, {
  kind: "StakeTIA", amount: 10_000_000n, validator: stake.typedData.message.stakeToValidator,
});
assert.deepEqual(typedData, stake.typedData);
assert.equal(wallet.address, typedData.message.from);
const raw = finish(stake.signature);
assert.throws(() => finish("0x" + "00".repeat(65)));

// Capture the typed proof digest without authorizing any rotation.
let proofDigest;
const capture = { request: async ({ params }) => {
  proofDigest = hashTypedData(JSON.parse(params[1]));
  throw Error("User declined");
} };
await assert.rejects(rotationRequest(capture, wallet, wallet.address, 42n), /User declined/);
console.log(JSON.stringify({ address: wallet.address, digest: hashTypedData(typedData), proofDigest, raw: bytesToHex(raw) }, null, 2));
