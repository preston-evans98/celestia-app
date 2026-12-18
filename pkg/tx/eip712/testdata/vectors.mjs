// Reproducible fixture key only. Never fund it.
import { privateKeyToAccount } from "viem/accounts";
import { bytesToHex, hashTypedData } from "viem";
import { toBech32 } from "@cosmjs/encoding";
import assert from "node:assert/strict";
import { discover, prepare, sign } from "./wallet.mjs";

const secret = new Uint8Array(32).fill(1);
const wallet = privateKeyToAccount(bytesToHex(secret));
const provider = { request: async ({ method, params }) => {
  assert.equal(method, "eth_signTypedData_v4");
  assert.equal(params[0], wallet.address);
  const payload = JSON.parse(params[1]);
  assert.equal(payload.domain.chainId, undefined);
  return wallet.signTypedData(payload);
} };
const { key } = await discover(provider, wallet.address);
const account = { key, accountNumber: 9007199254740993n, sequence: 3n, fee: 1000n, gasLimit: 200000n };
const validator = toBech32("celestiavaloper", new Uint8Array(20).fill(2));
const toValidator = toBech32("celestiavaloper", new Uint8Array(20).fill(3));
const recipient = toBech32("celestia", new Uint8Array(20).fill(4));
// A rotated account retains its own sender even though the key derives another address.
const accountAddress = toBech32("celestia", new Uint8Array(20).fill(5));
const send = { kind: "SendTIA", recipient, amount: 1n };
const rotated = prepare({ ...account, accountAddress }, send).typedData.message;
assert.equal(rotated.from, accountAddress);
assert.notEqual(rotated.transactionHash, prepare(account, send).typedData.message.transactionHash);
assert.throws(() => prepare({ ...account, accountAddress: validator }, send));
const vectors = [];
const prompts = {
  SendTIA: ["Send", "amount", "recipient", "fee", "memo"],
  StakeTIA: ["Stake", "amount", "stakeToValidator", "fee"],
  UnstakeTIA: ["Unstake", "amount", "unstakeFromValidator", "fee"],
  RedelegateTIA: ["Redelegate", "amount", "fromValidator", "toValidator", "fee"],
  ClaimRewards: ["Claim rewards", "rewardsFromValidator", "fee"],
  Vote: ["Vote", "proposal", "choice", "fee"],
};
for (const request of [
  { kind: "SendTIA", amount: 1n, recipient, memo: "Deposit 123", timeoutHeight: 12345n },
  { kind: "StakeTIA", amount: 100000000n, validator },
  { kind: "UnstakeTIA", amount: 123400n, validator },
  { kind: "RedelegateTIA", amount: 9007199254740993n, validator, toValidator },
  { kind: "ClaimRewards", validator },
  { kind: "Vote", proposal: 42n, option: 4 },
]) {
  const { typedData } = prepare({ ...account, ...request }, request);
  const [label, ...fields] = prompts[request.kind];
  const names = ["network", "action", ...fields, "from",
    ...(request.timeoutHeight ? ["expiresAtHeight"] : []), "transactionHash"];
  assert.equal(typedData.message.action, label);
  assert.deepEqual(Object.keys(typedData.message), names);
  assert.deepEqual(typedData.types[request.kind].map(f => f.name), names);
  const raw = await sign(provider, wallet.address, { ...account, ...request }, request);
  const wrongAction = await wallet.signTypedData({
    ...typedData, message: { ...typedData.message, action: label === "Stake" ? "Send" : "Stake" },
  });
  vectors.push({ action: request.kind, digest: hashTypedData(typedData).slice(2),
    wrongActionSignature: wrongAction.slice(2, 130),
    raw: bytesToHex(raw).slice(2) });
}
console.log(JSON.stringify(vectors, null, 2));
