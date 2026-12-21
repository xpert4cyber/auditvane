import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execSync } from 'node:child_process';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const inputUrl = (process.argv[2] || '').trim().replace(/\/+$/, '');
if (!inputUrl || !/^https?:\/\/.+/.test(inputUrl)) {
  console.error('Usage: node scripts/set-domain.mjs https://your-username.github.io/your-repo');
  process.exit(1);
}

const configPath = path.join(ROOT_DIR, '_src', 'site.config.json');
const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));

config.baseUrl = inputUrl;
config.author.url = `${inputUrl}/author/`;

fs.writeFileSync(configPath, JSON.stringify(config, null, 2) + '\n', 'utf8');
console.log(`Updated site.config.json baseUrl -> ${inputUrl}`);

execSync(`node "${path.join(ROOT_DIR, '_src', 'build.mjs')}"`, { stdio: 'inherit' });
