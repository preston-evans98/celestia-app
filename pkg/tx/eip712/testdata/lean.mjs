// Experimental MetaMask LeanAccount envelope for the Celestia devnet.
import { fromBech32, toBech32 } from "@cosmjs/encoding";
import { sha256 } from "@noble/hashes/sha2.js";
import { BinaryWriter } from "cosmjs-types/binary";
import { bytesToHex, concat, hexToBytes, keccak256, numberToBytes } from "viem";

const keyURL = "/cosmos.crypto.leansphincs.PubKey";
const verifier = "0x0167c3c9cd3bcebe23660b1cff2899e2b4557b6d87";
const bytes = text => new TextEncoder().encode(text);
const prefix = value => BinaryWriter.create().bytes(value).finish();

export function leanKey(key) {
  if (key.length !== 36) throw Error("Expected a 36-byte leanSPHINCS key");
  return { typeUrl: keyURL, value: BinaryWriter.create().uint32(10).bytes(key).finish() };
}

export function leanAddress(key) {
  leanKey(key);
  return toBech32("celestia", sha256(key).slice(0, 20));
}

// The account and chain are EVM domain inputs, separate from the Celestia sender.
export function envelope(signature, { chainId, account }, expectedKey) {
  if (!/^0x[0-9a-fA-F]{11470}$/.test(signature) || !signature.toLowerCase().startsWith(verifier) ||
      !/^0x[0-9a-fA-F]{40}$/.test(account) || ![1337, 0x2a0f1895].includes(Number(chainId))) {
    throw Error("Unexpected leanSPHINCS response or wallet context");
  }
  const raw = hexToBytes(signature);
  const key = raw.slice(53, 89);
  if (keccak256(key) !== bytesToHex(raw.slice(21, 53)) || (expectedKey && bytesToHex(key) !== bytesToHex(expectedKey))) {
    throw Error("Unexpected wallet key");
  }
  return { key, signature: concat([numberToBytes(Number(chainId), { size: 4 }), hexToBytes(account), raw]) };
}

// Reproduce ADR-034 ChangePubKeySignBytes. A possession proof is separate
// from the transaction that the current credential must authorize.
export function changeProof(network, domain, EIP712Domain, address, accountNumber, key) {
  const { prefix: hrp, data } = fromBech32(address, 90);
  if (hrp !== "celestia" || ![20, 32].includes(data.length) || address !== toBech32(hrp, data)) throw Error("Invalid account");
  leanKey(key);
  const proof = concat([bytes("cosmos-sdk/MsgChangePubKey"), prefix(bytes(network)),
    numberToBytes(accountNumber, { size: 8 }), prefix(data), prefix(bytes(keyURL)), prefix(key)]);
  return {
    domain, primaryType: "AcceptCelestiaKey",
    types: { EIP712Domain, AcceptCelestiaKey: [
      { name: "network", type: "string" }, { name: "action", type: "string" },
      { name: "account", type: "string" }, { name: "proofHash", type: "bytes32" },
    ] },
    message: { network, action: "Accept account key", account: address, proofHash: bytesToHex(sha256(proof)) },
  };
}

export function rotate(from, { newKey, proof }) {
  const { typeUrl, value } = leanKey(newKey);
  if (proof.length !== 5759 || bytesToHex(proof.slice(77, 113)) !== bytesToHex(newKey)) throw Error("Invalid proof");
  const any = BinaryWriter.create().uint32(10).string(typeUrl).uint32(18).bytes(value).finish();
  const msg = BinaryWriter.create().uint32(10).string(from).uint32(18).bytes(any).uint32(26).bytes(proof).finish();
  return [{ typeUrl: "/cosmos.auth.v1beta1.MsgChangePubKey", value: msg },
    { action: "Rotate to leanSPHINCS", newPublicKey: bytesToHex(newKey) }];
}
