# Native TIA signing with EIP-712

This prototype runs on a fresh v13 `celestiadev` chain and the `test-app`
harness. It does not enable signing on public networks. The wallet only needs
`eth_signTypedData_v4`. The frontend derives the Celestia address, constructs
the transaction and broadcasts the signed protobuf bytes through native RPC.

## Browser example

Use [wallet.mjs](testdata/wallet.mjs) with a browser bundler and the packages
listed below. The example accepts integer micro-TIA and bigint account fields.
Use an account that supports typed signing. A discovery signature derives the
address locally, without an on-chain registration. Clear the cached identity and
outstanding approvals when the selected account changes.

```js
import { discover, sign } from "./wallet.mjs";

const [eth] = await ethereum.request({ method: "eth_requestAccounts" });
const { key, address } = await discover(ethereum, eth);
// Fund this celestia1 address on the devnet before signing.
// Supply live native account data and a fee estimate from your wallet API.
const txBytes = await sign(ethereum, eth, {
  key, accountNumber, sequence, fee, gasLimit, timeoutHeight,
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
The SDK checks the current credential on-chain. This signing mode supports
secp256k1 keys only.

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
[legacy.json](testdata/legacy.json). The browser example emits only mode 713
for transactions. Address discovery uses its own unchanged typed message.

## Reproduce the signing fixtures

In a temporary directory containing both example modules, run the following
commands. Compare the result with [vectors.json](testdata/vectors.json).
The fixture key is public and must never hold funds.

```sh
npm install --ignore-scripts viem@2.48.11 cosmjs-types@0.11.0 @cosmjs/encoding@0.39.0 @noble/hashes@2.2.0
node vectors.mjs > vectors.json
```

Run `go test ./pkg/tx/eip712 ./app/test -run 'TestWallet|TestEIP712'` from the
repository root. The fixtures use a local viem signer through a mock provider.
Test prompts with the intended wallet extensions before deploying a frontend.
