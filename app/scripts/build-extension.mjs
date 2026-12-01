// Builds the Chrome extension into dist-ext/: the same wallet, served from the
// extension origin, talking to the deployed relayer (VITE_API_BASE in
// .env.extension). Load it unpacked or zip it for the Chrome Web Store.
import { execSync } from 'node:child_process';
import { cpSync, readFileSync, rmSync, writeFileSync } from 'node:fs';

const env = readFileSync('.env.extension', 'utf8');
const api = env.match(/^VITE_API_BASE=(https:\/\/[^\s/]+)\s*$/m)?.[1];
if (!api) throw new Error('.env.extension must set VITE_API_BASE to an https origin');

execSync('npx vite build --mode extension --base ./ --outDir dist-ext --emptyOutDir', { stdio: 'inherit' });
for (const f of ['_headers', 'manifest.webmanifest']) rmSync(`dist-ext/${f}`, { force: true });
// The web app manifest is for the installable site, not the extension.
writeFileSync('dist-ext/index.html', readFileSync('dist-ext/index.html', 'utf8').replace(/\s*<link rel="manifest"[^>]*>/, ''));
for (const f of ['background.js', 'icon-16.png', 'icon-48.png', 'icon-128.png']) cpSync(`extension/${f}`, `dist-ext/${f}`);
writeFileSync('dist-ext/manifest.json', readFileSync('extension/manifest.json', 'utf8').replaceAll('__API_ORIGIN__', api));
console.log(`extension built in dist-ext/ for ${api}`);
