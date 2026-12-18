import { fromBech32, toBech32 } from '@cosmjs/encoding';
import { sha256 } from '@noble/hashes/sha2.js';
import { AuthInfo, SignDoc, TxBody } from 'cosmjs-types/cosmos/tx/v1beta1/tx';
import { bytesToHex, hashTypedData, hexToBytes, keccak256 } from 'viem';
import { action, coin, domain, network, EIP712Domain } from '../../pkg/tx/eip712/testdata/wallet.mjs';

// MetaMask/core a2d2d57d5759081c629bfc49fef4d4a092dbbc39
// packages/transaction-controller/src/{sca/config,sca/delegation,utils/pq-algorithm}.ts
export const chains = new Map([['0x539', 'Frame PQ'], ['0x2a0f1895', 'Hegotá devnet-0']]);
const verifier = '67c3c9cd3bcebe23660b1cff2899e2b4557b6d87';
export const demoAccount = '0x' + '1'.repeat(40);

export function discovery(account) {
  return {
    domain, primaryType: 'DiscoverCelestiaAccount',
    types: { EIP712Domain, DiscoverCelestiaAccount: [
      { name: 'purpose', type: 'string' }, { name: 'account', type: 'address' }, { name: 'network', type: 'string' },
    ] },
    message: { purpose: 'Derive my Celestia address', account, network },
  };
}

export function parseAmount(text) {
  if (!/^\d{1,18}(\.\d{1,6})?$/.test(text)) throw Error('Enter up to six decimal places.');
  const [whole, fraction = ''] = text.split('.');
  const amount = BigInt(whole) * 1000000n + BigInt(fraction.padEnd(6, '0'));
  if (amount === 0n) throw Error('Amount must be greater than zero.');
  return amount;
}

export function makeAction({ kind, validator, toValidator, amount, recipient, option, proposal }) {
  if (kind === 'Vote') {
    if (!/^[1-9]\d{0,19}$/.test(proposal) || BigInt(proposal) > 2n ** 64n - 1n) throw Error('Enter a valid proposal number.');
    return { kind, proposal: BigInt(proposal), option: Number(option) };
  }
  if (kind === 'SendTIA') {
    try {
      const { prefix, data } = fromBech32(recipient, 90);
      if (prefix !== 'celestia' || ![20, 32].includes(data.length) || recipient !== recipient.toLowerCase()) throw Error();
    } catch { throw Error('Enter a valid celestia1 address.'); }
  }
  if (kind === 'RedelegateTIA' && validator === toValidator) throw Error('Choose two different validators.');
  return { kind, validator, toValidator, recipient, amount: kind === 'ClaimRewards' ? undefined : parseAmount(amount) };
}

export function describe(from, request) {
  const [msg, details] = action(from, request);
  return { msg, message: { network, ...details, fee: '0.005 TIA', from } };
}

// Proposed, local-only wire format. Bind the actual PQ key and experimental
// mode to a reproducible SignDoc. No TxRaw is assembled or sent.
export function prepare({ address, publicKey }, request) {
  const { msg, message } = describe(address, request);
  const key = hexToBytes(publicKey);
  if (key.length !== 36 || address !== addressFor(key)) throw Error('Credential does not match the demo address.');
  const encode = (codec, fields) => codec.encode(codec.fromPartial(fields)).finish();
  const bodyBytes = encode(TxBody, { messages: [msg] });
  const authInfoBytes = encode(AuthInfo, {
    signerInfos: [{
      publicKey: {
        typeUrl: '/cosmos.crypto.leansphincs.PubKey',
        value: new Uint8Array([0x0a, key.length, ...key]), // protobuf field 1, bytes key
      },
      modeInfo: { single: { mode: 714 } }, sequence: 0n,
    }],
    fee: { amount: [coin(5000n)], gasLimit: 300000n },
  });
  const doc = encode(SignDoc, { bodyBytes, authInfoBytes, chainId: network, accountNumber: 0n });
  message.transactionHash = bytesToHex(sha256(doc));
  return {
    domain, primaryType: request.kind, message,
    types: {
      EIP712Domain,
      [request.kind]: Object.keys(message).map(name => ({ name, type: name === 'transactionHash' ? 'bytes32' : 'string' })),
    },
  };
}

export const addressFor = key => toBech32('celestia', sha256(key).slice(0, 20));

export function parseEnvelope(signature) {
  if (typeof signature !== 'string' || signature.length !== 2 + 2 * (53 + 36 + 5646) ||
      !/^0x[0-9a-f]+$/i.test(signature) || !signature.toLowerCase().startsWith('0x01' + verifier)) {
    throw Error('Expected the experimental MetaMask leanSPHINCS signature. Select a PQ account or use the test wallet.');
  }
  const key = hexToBytes(signature.slice(0, 2) + signature.slice(108, 180));
  if (keccak256(key).slice(2) !== signature.slice(44, 108).toLowerCase()) throw Error('The public key hash does not match.');
  return { publicKey: bytesToHex(key), address: addressFor(key) };
}

export function wrappedDigest({ account, chainId, typedData }) {
  return hashTypedData({
    domain: { name: 'LeanAccount', version: '1', chainId: BigInt(chainId), verifyingContract: account },
    types: { AccountMessage: [{ name: 'hash', type: 'bytes32' }] },
    primaryType: 'AccountMessage', message: { hash: hashTypedData(typedData) },
  });
}
