# TIA typed signing with leanSPHINCS

This standalone experiment checks whether a wallet can present readable TIA actions and return a leanSPHINCS signature that Go can verify offline. It stops before broadcast. No Celestia validator or Cosmos SDK changes are required to run it.

## Run locally

From the repository root, run the following commands.

```sh
cd tools/tia-pq-demo
npm ci --ignore-scripts
npm run build
GOWORK=off go run .
```

Open [the local demo](http://127.0.0.1:5184/). Choose **Try test wallet**, then **Discover address**. Pick an action, review the prompt and choose **Sign & verify**. The server creates a disposable signing key at startup. Restarting it changes the address. Never fund the example addresses.

For the optional **Connect wallet** path, use an isolated test profile. In the [experimental MetaMask build](https://github.com/MetaMask/metamask-extension/pull/48556) tested on Frame PQ (chain 1337), an upgraded Ethereum account with ECDSA disabled signed discovery and all six actions. A fresh leanSPHINCS account displayed the prompt but failed to sign. This observation is specific to the [experimental signing implementation](https://github.com/MetaMask/core/pull/11981). Avoid changing any real wallet's signing policy.

## What the experiment verifies

1. Discovery signs a purpose, Ethereum address and Celestia network. The response reveals a 36-byte public key. The illustrative Celestia address uses the first 20 bytes of SHA-256 of this key.
2. The browser constructs a Cosmos SignDoc for send, stake, unstake, redelegate, claim rewards or vote. It includes the SHA-256 digest of the SignDoc in the readable EIP-712 message. Mode 714, the leanSPHINCS public key type URL and zero account number and sequence are placeholders.
3. The wallet wraps the typed digest in LeanAccount v1 AccountMessage(bytes32 hash), bound to the EVM chain ID and account address. The devnet-0 profile right-pads the result to 36 bytes before signing.
4. Go checks the typed schema, computes both hashes, parses the envelope and verifies the signature and derived address. The envelope contains a version byte, 20-byte verifier, 32-byte Keccak public key hash, 36-byte public key and 5,646-byte signature.

Verification proves possession of the presented key. It does not check Ethereum authorization, retrieve Celestia account state or independently reconstruct the SignDoc from a transaction. The demo has no indexer dependency.

Run the checks from this directory. The [fixtures](testdata/metamask.json) contain public discovery and staking responses from the disposable extension session.

```sh
npm test
GOWORK=off go test ./...
GOWORK=off go vet ./...
```

## Proposed integration

The [architecture](architecture.mmd) and [transaction sequence](transaction.mmd) show the proposed path beyond the demo. The indexer supplies portfolio data and account discovery. Chain state determines the active key or multisig policy.

The [existing devnet implementation](../../pkg/tx/eip712/README.md) uses the [app's verifier hook](../../app/ante/sigverify.go) for a single secp256k1 signer. To extend it, gate the mode before cache lookup, bound input size and verification gas, and verify typed signatures against the active credential for the actual Celestia sender. Reconstruct the typed prompt from the transaction and carry the EVM wrapper context alongside the signature. A multisig must bind the selected members and modes before signing, enforce the bitmap and threshold, and verify each supplied signature in member order. Native members retain SDK verification. Adding a leanSPHINCS credential requires its own key registration and verifier even when ML-DSA is available.

```mermaid
sequenceDiagram
    autonumber
    participant I as Wallet indexer
    participant F as TIA frontend
    participant W as Ethereum wallet
    participant A as Celestia RPC + ante
    participant V as Signature verifier
    participant S as SDK state

    F->>I: Look up accounts and multisig memberships
    I-->>F: Balances, staking positions and history
    F->>A: Query current key, account number and sequence
    A-->>F: Account state and signing policy
    Note over F: Fix participants, fee and SignDoc
    F->>W: eth_signTypedData_v4 for each typed signer
    W-->>F: Public key and wrapped PQ signature
    Note over F,W: Local demo stops after Go verification

    rect rgb(240, 234, 255)
        F->>A: Broadcast native Cosmos TxRaw
        A->>S: Read active key or multisig policy
        S-->>A: Authoritative key and sequence
        A->>A: Check activation, bounds, fees and gas
        A->>V: SigVerificationDecorator calls verifier hook
        opt Multisig
            V->>V: Check threshold, bitmap and member order
        end
        loop Each supplied signature
            alt EIP-712 mode
                V->>V: Rebuild TIA digest and wallet wrapper
                V->>V: Verify with authorized signer key
            else Native mode
                V->>V: Use SDK verification
            end
        end
        V-->>A: Pass or reject the entire transaction
    end
    Note over A,S: Only execute included transactions that pass ante
    A->>S: Execute native messages and commit results
    S-->>I: Index committed events and account updates
    I-->>F: Refresh transaction status and portfolio
```
