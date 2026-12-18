import { build } from 'esbuild';
import { copyFile, readFile } from 'node:fs/promises';

// Share the native demo's action encodings and labels without exposing its
// secp256k1-only signing path or modifying the protocol fixtures in pkg/tx.
const test = process.argv.includes('--test');
await build({
  entryPoints: [test ? 'wallet.test.mjs' : 'ui.mjs'],
  outfile: test ? '.cache/wallet.test.mjs' : 'dist/ui.js',
  bundle: true,
  platform: test ? 'node' : 'browser',
  format: 'esm',
  minify: !test,
  plugins: [{
    name: 'native-wallet-actions',
    setup(builder) {
      builder.onLoad({ filter: /pkg\/tx\/eip712\/testdata\/wallet\.mjs$/ }, async ({ path }) => ({
        contents: await readFile(path, 'utf8') + '\nexport { action, coin, domain, network, EIP712Domain };',
        resolveDir: process.cwd(),
      }));
    },
  }],
});
if (!test) {
  for (const file of ['index.html', 'style.css', 'celestia.svg']) await copyFile(file, 'dist/' + file);
}
