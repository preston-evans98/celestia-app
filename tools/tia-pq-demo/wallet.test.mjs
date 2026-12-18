import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex, keccak256 } from 'viem';
import { toBech32 } from '@cosmjs/encoding';
import { addressFor, demoAccount, discovery, makeAction, parseAmount, parseEnvelope, prepare, wrappedDigest } from './wallet.mjs';

const key = new Uint8Array(36).fill(3);
const identity = { publicKey: bytesToHex(key), address: addressFor(key) };
const input = {
  kind: 'StakeTIA', amount: '10', validator: toBech32('celestiavaloper', key.slice(0, 20)),
  toValidator: toBech32('celestiavaloper', new Uint8Array(20)), recipient: identity.address,
  proposal: '3', option: '2',
};

test('all six prompts commit to different SignDocs', () => {
  const hashes = new Set();
  for (const kind of ['SendTIA', 'StakeTIA', 'UnstakeTIA', 'RedelegateTIA', 'ClaimRewards', 'Vote']) {
    const { message } = prepare(identity, makeAction({ ...input, kind }));
    assert.equal(message.from, identity.address);
    assert.match(message.transactionHash, /^0x[a-f0-9]{64}$/);
    hashes.add(message.transactionHash);
  }
  assert.equal(hashes.size, 6);
  const stake = prepare(identity, makeAction(input));
  assert.deepEqual(Object.keys(stake.message), ['network', 'action', 'amount', 'stakeToValidator', 'fee', 'from', 'transactionHash']);
  assert.equal(stake.message.amount, '10 TIA');
  assert.throws(() => prepare({ ...identity, address: 'other' }, makeAction(input)));
});

test('input validation preserves integer precision', () => {
  assert.equal(parseAmount('100000000000000001.000001'), 100000000000000001000001n);
  for (const value of ['0', '-1', '.1', '', '1.0000001', '1e2']) assert.throws(() => parseAmount(value));
  assert.throws(() => makeAction({ ...input, kind: 'Vote', proposal: '18446744073709551616' }));
  assert.throws(() => makeAction({ ...input, kind: 'SendTIA', recipient: input.validator }));
  assert.throws(() => makeAction({ ...input, kind: 'RedelegateTIA', validator: input.toValidator }));
});

test('credential extraction checks the exact envelope before server verification', () => {
  const envelope = '0x0167c3c9cd3bcebe23660b1cff2899e2b4557b6d87' + keccak256(key).slice(2) +
    identity.publicKey.slice(2) + '00'.repeat(5646);
  assert.deepEqual(parseEnvelope(envelope), identity);
  for (const value of [envelope + '00', envelope.slice(0, -2), envelope.replace('0167', '0168'),
    envelope.replace(identity.publicKey.slice(2), 'ab'.repeat(36)), '0x' + '00'.repeat(65)]) {
    assert.throws(() => parseEnvelope(value));
  }
});

test('the wrapper binds the account and chain separately from the application digest', () => {
  const req = { account: demoAccount, chainId: '0x539', typedData: discovery(demoAccount) };
  assert.notEqual(wrappedDigest(req), wrappedDigest({ ...req, account: '0x' + '2'.repeat(40) }));
  assert.notEqual(wrappedDigest(req), wrappedDigest({ ...req, chainId: '0x2a0f1895' }));
  assert.notEqual(wrappedDigest(req), wrappedDigest({ ...req, typedData: prepare(identity, makeAction(input)) }));
});
