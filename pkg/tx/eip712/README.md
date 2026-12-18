# Native TIA signing with EIP-712

This prototype runs on a fresh v13 `celestiadev` chain and the `test-app`
harness. It does not enable signing on public networks. The wallet signs with
`eth_signTypedData_v4`. The frontend derives the Celestia address, constructs
the transaction and broadcasts the signed protobuf bytes through native RPC.

## Browser example

Bundle [wallet.mjs](testdata/wallet.mjs) and [lean.mjs](testdata/lean.mjs) with the packages
listed below. The example accepts integer micro-TIA and bigint account fields.
Use an account that supports typed signing. A discovery signature derives the
address locally, without an on-chain registration. Clear the cached identity and
outstanding approvals when the selected account or network changes.

For leanSPHINCS, use an experimental LeanAccount v1 wallet and a trusted
discovery verifier. The example uses the
[local demo verifier](https://github.com/preston-evans98/celestia-app/tree/a17bcf73d0f4e44492ec6f2f2bb2fe0aab1f83ed/tools/tia-pq-demo)
from the same origin. The helper checks the verified key and address before
returning them. A secp256k1 wallet uses local key recovery and skips this call.

```js
import { discover, rotationRequest, sign } from "./wallet.mjs";

const [eth] = await ethereum.request({ method: "eth_requestAccounts" });
const verifyLean = async request => {
  const response = await fetch("/verify", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(request),
  });
  if (!response.ok) throw Error("Discovery verification failed");
  return response.json();
};
const current = await discover(ethereum, eth, verifyLean);
const { address } = current;
// Fund this celestia1 address on the devnet before signing.
// Supply live native account data and a fee estimate from your wallet API.
const txBytes = await sign(ethereum, eth, {
  ...current, accountNumber, sequence, fee, gasLimit, timeoutHeight,
}, { kind: "StakeTIA", amount: 10_000_000n, validator });
```

| Action | Request fields after kind |
| --- | --- |
| SendTIA | recipient, amount |
| StakeTIA or UnstakeTIA | validator, amount |
| RedelegateTIA | validator, toValidator, amount |
| ClaimRewards | validator |
| Vote | proposal (bigint), option (1 yes, 2 abstain, 3 no, 4 no with veto) |

For an ADR-034 account, pass the selected original Celestia address as
`accountAddress` alongside `key`. Query that account for its number, sequence
and current key. Check that the discovered key matches the current key before
asking the wallet to sign. Discovery alone derives only the default address
for the key. After rotation, the same key may authorize several accounts.
The SDK checks the current credential on-chain.

Use native Bech32 addresses. Pass an optional printable ASCII `memo` of up to
256 bytes alongside the fee. The prototype accepts one action, one signer,
one positive TIA fee and no extension options, tips or third-party fees.

Broadcast the returned bytes once and track inclusion by the native transaction
hash. A successful synchronous broadcast only indicates mempool admission.
The prompt's `transactionHash` is the SHA-256 commitment to the **unsigned**
Cosmos SignDoc, including the chain ID, account number, body and auth info.
It differs from the hash of the signed transaction. The new mode 713 and original mode 712 both include the
compressed secp256k1 key and a low-S 64-byte signature. The recovery byte is
unnecessary once the key is known.

## What the wallet signs

Mode 713 puts the Celestia network and an explicit action before the operation
details and fee. The optional memo, signer, optional expiry and SignDoc hash
follow. The validator derives the action from the native message. Staking
uses `stakeToValidator`, unstaking uses `unstakeFromValidator`, and reward
withdrawals use `rewardsFromValidator`. Wallets can sort the displayed fields
independently of the EIP-712 encoding order.

Mode 712 remains valid on the development network for compatibility with
existing clients and blocks. Its original signatures are in
[legacy.json](testdata/legacy.json). The browser example emits mode 713 for
secp256k1 and 714 for leanSPHINCS. Discovery has its own typed message.

## Native leanSPHINCS accounts and key rotation

A new account uses the first 20 bytes of SHA-256 of the raw 36-byte key,
encoded with the `celestia` Bech32 prefix. Fund it directly on the devnet.
The first spend establishes the public key. No secp256k1 account is needed.

To change an existing account, keep its original address. Ask the new
wallet to sign an `AcceptCelestiaKey` proof committing to the ADR-034 chain ID,
account number, address, key type and replacement public key. Then ask the
current wallet to authorize the complete transaction, including that proof.
Compare the full new key in the prompt with the key from the new wallet.

```js
const next = await discover(newProvider, newEth, verifyLean);
const request = await rotationRequest(newProvider, next, accountAddress, accountNumber);
const rotationBytes = await sign(ethereum, eth, {
  ...current, accountAddress, accountNumber, sequence, fee, gasLimit, timeoutHeight,
}, request);
```

Broadcast once and check the execution result. An invalid proof can cost a
fee even if the key stays unchanged. Refresh the active key and sequence
before signing again. Both secp256k1 and leanSPHINCS can authorize rotation
to leanSPHINCS. The prototype excludes PQ multisig and validator keys.

Mode 714 carries a 4-byte big-endian EVM chain ID and 20-byte EVM address
followed by the 5,735-byte MetaMask v1 envelope. The supported wallet
domains use chain IDs `1337` and `0x2a0f1895`. Celestia verifies possession
of the active Cosmos key without querying Ethereum or tracking its account
policy. Each PQ verification costs 25,000 gas on this devnet, plus the
ordinary transaction byte costs. A PQ-to-PQ rotation verifies twice.

## Reproduce the signing fixtures

In a temporary directory containing the example .mjs files, run the following
commands. Compare the result with [vectors.json](testdata/vectors.json).
The fixture key is public and must never hold funds.

```sh
npm install --ignore-scripts viem@2.48.11 cosmjs-types@0.11.0 @cosmjs/encoding@0.39.0 @noble/hashes@2.2.0
node vectors.mjs > vectors.json
```

For the PQ fixture, run the linked local demo verifier and use its public
discovery and stake captures. Compare the output with [lean.json](testdata/lean.json).

```sh
node lean-vector.mjs /path/to/tia-pq-demo/testdata/metamask.json > lean.json
```

Run `go test ./pkg/tx/eip712 ./app/test -run 'TestWallet|TestEIP712|TestLeanSPHINCS'`
from the repository root.
Test prompts with the intended wallet extensions before deploying a frontend.
