import { toBech32 } from '@cosmjs/encoding';
import { chains, demoAccount, describe, discovery, makeAction, parseEnvelope, prepare, wrappedDigest } from './wallet.mjs';

const $ = id => document.getElementById(id);
const actions = {
  SendTIA: 'Send', StakeTIA: 'Stake', UnstakeTIA: 'Unstake',
  RedelegateTIA: 'Redelegate', ClaimRewards: 'Rewards', Vote: 'Vote',
};
const labels = {
  stakeToValidator: 'Stake to validator', unstakeFromValidator: 'Unstake from validator',
  rewardsFromValidator: 'Rewards from validator', fromValidator: 'From validator',
  toValidator: 'To validator', transactionHash: 'SignDoc hash',
};
let kind = 'StakeTIA', session, identity, result, preview, busy = false, json = false;

for (let i = 0; i < 54; i++) {
  const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  path.setAttribute('d', 'M 390 ' + (390-i*2) + ' C 690 ' + (20+i*5) + ' 700 ' + (-245+i*11) +
    ' 905 ' + (116+i*3.3) + ' S 1170 ' + (20-i*5) + ' 1240 -70');
  path.setAttribute('stroke', '#dec0ff55');
  path.setAttribute('fill', 'none');
  $('art').append(path);
}

function status(message, style = '') {
  $('status').textContent = message;
  $('status').className = style;
}

function edit() {
  if (result) {
    result = undefined;
    status('Preview changed. Sign to verify the updated message.');
  }
  render();
}

function select(name) {
  kind = name;
  for (const btn of $('actions').children) btn.setAttribute('aria-pressed', btn.dataset.kind === kind);
  $('destination').hidden = kind !== 'SendTIA';
  $('payment').hidden = kind === 'ClaimRewards' || kind === 'Vote';
  $('source').hidden = kind === 'Vote' || kind === 'SendTIA';
  $('target').hidden = kind !== 'RedelegateTIA';
  $('proposalID').hidden = $('vote').hidden = kind !== 'Vote';
  $('validatorLabel').textContent = ({
    StakeTIA: 'Stake to validator', UnstakeTIA: 'Unstake from validator',
    ClaimRewards: 'Rewards from validator', RedelegateTIA: 'From validator',
  })[kind] || 'Validator';
  edit();
}

function render() {
  $('demo').hidden = $('connect').hidden = !!session;
  $('discover').hidden = !session || !!identity;
  $('reset').hidden = !session;
  for (const id of ['demo', 'connect', 'discover', 'reset', 'controls']) $(id).disabled = busy;
  $('network').textContent = session ? (session.provider ? 'MetaMask' : 'Test wallet') + ' · ' + chains.get(session.chainId)
    : 'leanSPHINCS · EIP-712';
  $('intro').textContent = session ? 'Ethereum account · ' + session.account
    : 'Try a temporary key or connect the experimental MetaMask extension.';
  $('address').hidden = !identity;
  $('address').textContent = identity ? 'Demo address · ' + identity.address : '';
  $('result').hidden = $('download').disabled = !result;
  $('resultTitle').textContent = result ? result.typedData.primaryType + ' verified' : '';
  $('key').textContent = identity?.publicKey || '';
  $('digest').textContent = result ? wrappedDigest(result) : '';
  $('fields').replaceChildren();
  $('type').textContent = kind;
  preview = undefined;
  try {
    const request = makeAction({
      kind, validator: $('validator').value, toValidator: $('toValidator').value,
      amount: $('amount').value.trim(), recipient: $('recipient').value.trim(),
      proposal: $('proposal').value, option: $('option').value,
    });
    if (identity) preview = prepare(identity, request);
    const message = preview?.message || describe('Pending discovery', request).message;
    for (const [key, value] of Object.entries(message)) {
      const dt = document.createElement('dt'), dd = document.createElement('dd');
      dt.textContent = labels[key] || key[0].toUpperCase() + key.slice(1);
      dd.textContent = value;
      if (value.startsWith('celestia1') || value.startsWith('celestiavaloper1') || value.startsWith('0x')) dd.className = 'mono';
      $('fields').append(dt, dd);
    }
    $('hint').textContent = identity ? 'This request signs the example shown above. No TIA moves.'
      : session ? 'Discover your address before signing this action.' : 'Connect a wallet to sign this example.';
  } catch (err) { $('hint').textContent = err.message; }
  if (!preview) json = false;
  $('toggle').disabled = !preview;
  $('toggle').textContent = json ? 'Summary' : 'View JSON';
  $('fields').hidden = json;
  $('json').hidden = !json;
  $('json').textContent = json ? JSON.stringify(preview, null, 2) : '';
  $('submit').disabled = busy || !preview;
}

function disconnect() {
  for (const event of ['accountsChanged', 'chainChanged', 'disconnect']) {
    session?.provider?.removeListener?.(event, disconnect);
  }
  session = identity = result = undefined;
  status('Session cleared. Reconnect to start again.');
  render();
}

async function post(path, data) {
  const response = await fetch(path, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data),
  });
  const body = await response.json();
  if (!response.ok) throw Error(body.error || 'Local verifier failed.');
  return body;
}

// Prefer MetaMask when another wallet also injects window.ethereum.
let metamask;
window.addEventListener('eip6963:announceProvider', ({ detail }) => {
  if (detail?.info?.rdns === 'io.metamask') metamask ??= detail.provider;
});
window.dispatchEvent(new Event('eip6963:requestProvider'));

async function connect(test) {
  const provider = test ? null : (metamask ?? window.ethereum);
  if (!test && !provider?.request) throw Error('Open in the MetaMask PQ prototype, or choose Try test wallet.');
  const [account] = test ? [demoAccount] : await provider.request({ method: 'eth_requestAccounts' });
  const chainId = test ? '0x539' : await provider.request({ method: 'eth_chainId' });
  if (!account || !/^0x[0-9a-f]{40}$/i.test(account)) throw Error('Select an Ethereum account.');
  if (!chains.has(chainId)) throw Error('Select Frame PQ or Hegotá devnet-0 in the MetaMask prototype, then reconnect.');
  session = { provider, account, chainId };
  for (const event of ['accountsChanged', 'chainChanged', 'disconnect']) provider?.on?.(event, disconnect);
  status('Discover address requests one signed message to read your public key. No funds move.');
}

async function sign(typedData) {
  const owner = session;
  result = undefined;
  render();
  const { account, chainId, provider } = owner;
  const request = { account, chainId, typedData };
  status(provider ? 'Review the request in your wallet.' : 'Signing with the local test key…');
  const signature = provider
    ? await provider.request({ method: 'eth_signTypedData_v4', params: [account, JSON.stringify(typedData)] })
    : (await post('/demo-sign', request)).signature;
  if (owner !== session) return;
  const { publicKey, address } = parseEnvelope(signature);
  if (identity && identity.publicKey !== publicKey) {
    disconnect();
    throw Error('The signing key changed. Reconnect and discover your address again.');
  }
  const packet = { ...request, signature };
  const checked = await post('/verify', packet);
  if (provider) {
    const [accounts, network] = await Promise.all(['eth_accounts', 'eth_chainId'].map(method => provider.request({ method })));
    if (owner !== session) return;
    if (accounts[0]?.toLowerCase() !== account.toLowerCase() || network !== chainId) return disconnect();
  }
  if (owner !== session) return;
  if (!checked.valid || checked.publicKey !== publicKey || checked.address !== address || checked.digest !== wrappedDigest(request)) {
    throw Error('Verification mismatch. Check the signature and wallet context.');
  }
  identity = { publicKey, address };
  result = packet;
  status(typedData.primaryType === 'DiscoverCelestiaAccount'
    ? 'Address verified. Choose an action to sign.' : typedData.message.action + ' signature verified locally. No transaction was broadcast.', 'success');
}

function bind(id, task) {
  $(id).onclick = async () => {
    busy = true;
    render();
    try { await task(); }
    catch (err) {
      const message = err.code === 4001 ? 'Wallet request cancelled.'
        : /does not support the method signTypedMessage/.test(err.message)
          ? 'This MetaMask build needs a migrated leanSPHINCS test account with ECDSA disabled. A fresh PQ account cannot sign typed data here. Try the test wallet.'
          : err.message;
      status(message, 'error');
    }
    finally { busy = false; render(); }
  };
}

bind('demo', () => connect(true));
bind('connect', () => connect(false));
bind('discover', () => sign(discovery(session.account)));
bind('submit', () => sign(preview));
$('reset').onclick = disconnect;
$('toggle').onclick = () => { json = !json; render(); };
$('download').onclick = () => {
  const blob = new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = result.typedData.primaryType + '.json';
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};

for (const [name, label] of Object.entries(actions)) {
  const btn = document.createElement('button');
  btn.dataset.kind = name;
  btn.textContent = label;
  btn.onclick = () => select(name);
  $('actions').append(btn);
}
for (const [i, name] of ['Orion', 'Lyra'].entries()) {
  const value = toBech32('celestiavaloper', new Uint8Array(20).fill(i + 1));
  for (const id of ['validator', 'toValidator']) $(id).add(new Option(name + ' · …' + value.slice(-7), value));
}
$('toValidator').selectedIndex = 1;
$('recipient').value = toBech32('celestia', new Uint8Array(20).fill(17));
$('controls').oninput = edit;
select('StakeTIA');
