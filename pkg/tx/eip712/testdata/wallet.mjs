// Browser example. Supply the compressed key from account discovery and
// current native account data. Amounts are integer micro-TIA, never floats.
import { changeProof, envelope, leanAddress, leanKey, rotate } from "./lean.mjs";
import { fromBech32, toBech32 } from "@cosmjs/encoding";
import { ripemd160 } from "@noble/hashes/legacy.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, formatUnits, hashTypedData, hexToBytes, recoverPublicKey } from "viem";
import { publicKeyToAddress } from "viem/accounts";
import { MsgSend } from "cosmjs-types/cosmos/bank/v1beta1/tx";
import { MsgDelegate, MsgUndelegate, MsgBeginRedelegate } from "cosmjs-types/cosmos/staking/v1beta1/tx";
import { MsgWithdrawDelegatorReward } from "cosmjs-types/cosmos/distribution/v1beta1/tx";
import { MsgVote } from "cosmjs-types/cosmos/gov/v1/tx";
import { PubKey } from "cosmjs-types/cosmos/crypto/secp256k1/keys";
import { AuthInfo, SignDoc, TxBody, TxRaw } from "cosmjs-types/cosmos/tx/v1beta1/tx";

const encode = (codec, fields) => codec.encode(codec.fromPartial(fields)).finish();
const pack = (codec, fields) => ({ typeUrl: codec.typeUrl, value: encode(codec, fields) });
const tia = n => formatUnits(n, 6) + " TIA";
const network = "celestiadev";
const domain = { name: "Celestia", version: "1" };
const signedActionMode = 713;
const EIP712Domain = [{ name: "name", type: "string" }, { name: "version", type: "string" }];
const address = key => toBech32("celestia", ripemd160(sha256(key)));

// A distinct primary type prevents a discovery signature authorizing a payment.
export async function discover(provider, ethereumAddress, verifyLean) {
  const typedData = {
    domain, primaryType: "DiscoverCelestiaAccount",
    types: { EIP712Domain, DiscoverCelestiaAccount: [
      { name: "purpose", type: "string" }, { name: "account", type: "address" }, { name: "network", type: "string" },
    ] },
    message: { purpose: "Derive my Celestia address", account: ethereumAddress, network },
  };
  const signature = await provider.request({
    method: "eth_signTypedData_v4", params: [ethereumAddress, JSON.stringify(typedData)],
  });
  if (signature.length === 11472) {
    const lean = { chainId: await provider.request({ method: "eth_chainId" }), account: ethereumAddress };
    const { key } = envelope(signature, lean);
    // A commitment to the supplied key alone does not prove possession.
    const verified = await verifyLean?.({ ...lean, typedData, signature });
    if (verified?.valid !== true || verified.publicKey?.toLowerCase() !== bytesToHex(key) ||
        verified.address !== leanAddress(key)) throw Error("Invalid leanSPHINCS discovery proof");
    return { key, lean, address: verified.address };
  }
  const pub = await recoverPublicKey({ hash: hashTypedData(typedData), signature });
  if (publicKeyToAddress(pub).toLowerCase() !== ethereumAddress.toLowerCase()) throw Error("Wallet account changed");
  const raw = hexToBytes(pub);
  const key = raw.slice(0, 33);
  key[0] = 2 + (raw[64] & 1);
  return { key, address: address(key) };
}

function coin(n) {
  if (typeof n !== "bigint" || n <= 0n) throw Error("Expected positive integer micro-TIA");
  return { denom: "utia", amount: n.toString() };
}

function action(from, { kind, amount, recipient, validator, toValidator, proposal, option }) {
  const delegation = { delegatorAddress: from, validatorAddress: validator };
  switch (kind) {
    case "SendTIA":
      return [pack(MsgSend, { fromAddress: from, toAddress: recipient, amount: [coin(amount)] }),
        { action: "Send", amount: tia(amount), recipient }];
    case "StakeTIA":
      return [pack(MsgDelegate, { ...delegation, amount: coin(amount) }),
        { action: "Stake", amount: tia(amount), stakeToValidator: validator }];
    case "UnstakeTIA":
      return [pack(MsgUndelegate, { ...delegation, amount: coin(amount) }),
        { action: "Unstake", amount: tia(amount), unstakeFromValidator: validator }];
    case "RedelegateTIA":
      return [pack(MsgBeginRedelegate, { delegatorAddress: from, validatorSrcAddress: validator,
        validatorDstAddress: toValidator, amount: coin(amount) }),
        { action: "Redelegate", amount: tia(amount), fromValidator: validator, toValidator }];
    case "ClaimRewards":
      return [pack(MsgWithdrawDelegatorReward, delegation), { action: "Claim rewards", rewardsFromValidator: validator }];
    case "Vote": {
      const choice = ["", "Yes", "Abstain", "No", "No with veto"][option];
      if (!choice || typeof option !== "number") throw Error("Invalid vote");
      return [pack(MsgVote, { voter: from, proposalId: proposal, option }), { action: "Vote", proposal: proposal.toString(), choice }];
    }
    default: throw Error("Unsupported wallet action");
  }
}

// Ask the new wallet to prove possession. The current wallet signs the
// returned action through sign(), using the original account's state.
export async function rotationRequest(provider, { key, lean }, address, accountNumber) {
  const typed = changeProof(network, domain, EIP712Domain, address, accountNumber, key);
  const signature = await provider.request({
    method: "eth_signTypedData_v4", params: [lean.account, JSON.stringify(typed)],
  });
  return { kind: "RotateCelestiaKey", newKey: key, proof: envelope(signature, lean, key).signature };
}

export function prepare({ key, lean, accountAddress, accountNumber, sequence, fee, gasLimit, timeoutHeight = 0n, memo = "" }, request) {
  if (!lean && (key.length !== 33 || ![2, 3].includes(key[0]))) throw Error("Expected compressed key");
  if (memo.length > 256 || /[^ -~]/.test(memo)) throw Error("Invalid memo");
  // ADR-034 retains the selected account address when its key changes.
  const from = accountAddress === undefined ? (lean ? leanAddress(key) : address(key)) : accountAddress;
  const { prefix, data } = fromBech32(from, 90);
  if (prefix !== "celestia" || ![20, 32].includes(data.length) || from !== toBech32(prefix, data)) {
    throw Error("Invalid Celestia account address");
  }
  const [msg, details] = request.kind === "RotateCelestiaKey" ? rotate(from, request) : action(from, request);
  const bodyBytes = encode(TxBody, { messages: [msg], memo, timeoutHeight });
  const authInfoBytes = encode(AuthInfo, {
    signerInfos: [{ publicKey: lean ? leanKey(key) : pack(PubKey, { key }), modeInfo: { single: { mode: lean ? 714 : signedActionMode } }, sequence }],
    fee: { amount: [coin(fee)], gasLimit },
  });
  const doc = encode(SignDoc, { bodyBytes, authInfoBytes, chainId: network, accountNumber });
  const message = { network, ...details, fee: tia(fee), ...(memo && { memo }), from };
  if (timeoutHeight) message.expiresAtHeight = timeoutHeight.toString();
  message.transactionHash = bytesToHex(sha256(doc));
  const primaryType = request.kind;
  const typedData = {
    domain, primaryType, message,
    types: {
      EIP712Domain,
      [primaryType]: Object.keys(message).map(name => ({ name, type: name === "transactionHash" ? "bytes32" : "string" })),
    },
  };
  function finish(signature) {
    if (lean) return encode(TxRaw, { bodyBytes, authInfoBytes, signatures: [envelope(signature, lean, key).signature] });
    const sig = hexToBytes(signature);
    if (sig.length !== 65 || ![0, 1, 27, 28].includes(sig[64])) throw Error("Invalid wallet signature");
    return encode(TxRaw, { bodyBytes, authInfoBytes, signatures: [sig.slice(0, 64)] });
  }
  return { typedData, finish };
}

export async function sign(provider, ethereumAddress, account, request) {
  const { typedData, finish } = prepare(account, request);
  return finish(await provider.request({
    method: "eth_signTypedData_v4", params: [ethereumAddress, JSON.stringify(typedData)],
  }));
}
