import fs from 'node:fs';
import path from 'node:path';

function parseArgs() {
  const args = new Map();
  for (let i = 2; i < process.argv.length; i += 1) {
    if (process.argv[i].startsWith('--')) {
      const next = process.argv[i + 1];
      if (next && !next.startsWith('--')) {
        args.set(process.argv[i], next);
        i += 1;
      } else {
        args.set(process.argv[i], true);
      }
    }
  }
  return args;
}

const args = parseArgs();
if (args.get('--yes') !== true) {
  console.error('This wipes all registered server users and stored messages.');
  console.error('Stop the chatx server before running it.');
  console.error('Run npm run wipe:server -- --yes to continue.');
  process.exit(1);
}

const configFile = args.get('--config') ?? 'config.json';
const config = JSON.parse(fs.readFileSync(configFile, 'utf8'));
const dataDir = config.server?.dataDir ?? 'data/server';
const usersFile = path.join(dataDir, 'users.json');
const messagesFile = path.join(dataDir, 'messages.json');

fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
fs.writeFileSync(usersFile, JSON.stringify([], null, 2), { mode: 0o600 });
fs.writeFileSync(messagesFile, JSON.stringify([], null, 2), { mode: 0o600 });

console.log(`Cleared server users at ${usersFile}`);
console.log(`Cleared server messages at ${messagesFile}`);
console.log('Restart the chatx server before accepting new clients.');
