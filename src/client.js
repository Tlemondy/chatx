import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { WebSocket } from 'ws';
import {
  createIdentity,
  decryptEnvelope,
  encryptEnvelope,
  loadEncryptedIdentity,
  publicProfile,
  randomId,
  randomInt,
  ready,
  saveEncryptedIdentity
} from './crypto.js';

function parseArgs() {
  const args = new Map();
  for (let i = 2; i < process.argv.length; i += 1) {
    if (process.argv[i].startsWith('--')) {
      args.set(process.argv[i], process.argv[i + 1]);
      i += 1;
    }
  }
  return args;
}

function question(rl, prompt) {
  return new Promise((resolve) => rl.question(prompt, resolve));
}

async function promptHidden(prompt) {
  process.stdout.write(prompt);
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const originalWrite = rl._writeToOutput;
  rl._writeToOutput = function muted(stringToWrite) {
    if (rl.stdoutMuted) rl.output.write(stringToWrite.includes('\n') ? '\n' : '*');
    else originalWrite.call(rl, stringToWrite);
  };
  rl.stdoutMuted = true;
  const answer = await question(rl, '');
  rl.stdoutMuted = false;
  rl.close();
  return answer;
}

async function loadOrCreateIdentity(config, username) {
  const identityFile = path.join(config.identityDir ?? 'data/clients', `${username}.identity.json`);
  if (fs.existsSync(identityFile)) {
    const passphrase = await promptHidden('Identity passphrase: ');
    return loadEncryptedIdentity(identityFile, passphrase);
  }

  const passphrase = await promptHidden('Create identity passphrase: ');
  const confirm = await promptHidden('Confirm identity passphrase: ');
  if (passphrase !== confirm) throw new Error('Passphrases did not match.');
  const identity = createIdentity(username);
  saveEncryptedIdentity(identityFile, identity, passphrase);
  console.log(`Created encrypted identity at ${identityFile}`);
  return identity;
}

function waitForOpen(ws) {
  return new Promise((resolve, reject) => {
    ws.once('open', resolve);
    ws.once('error', reject);
  });
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

let rl = null;

function writeOutput(message, level = 'log') {
  if (!rl) {
    console[level](message);
    return;
  }

  const currentLine = rl.line;
  const currentCursor = rl.cursor;
  readline.clearLine(process.stdout, 0);
  readline.cursorTo(process.stdout, 0);
  process.stdout.write(`${message}\n`);
  rl.prompt(true);
  rl.write(currentLine);
  if (currentCursor < currentLine.length) {
    readline.moveCursor(process.stdout, currentCursor - currentLine.length, 0);
  }
}

const args = parseArgs();
const configFile = args.get('--config') ?? 'config.json';
const username = args.get('--user');
if (!username) {
  console.error('Usage: node src/client.js --config config.json --user alice');
  process.exit(1);
}

await ready();

const config = JSON.parse(fs.readFileSync(configFile, 'utf8')).client;
const serverUrl = config.serverUrl ?? 'wss://127.0.0.1:8443';
if (serverUrl.startsWith('ws://') && config.devModeAllowPlainWs !== true) {
  throw new Error('Refusing unencrypted ws://. Set client.devModeAllowPlainWs=true only for explicit local dev mode.');
}

const identity = await loadOrCreateIdentity(config, username);
const contacts = new Map();
const pendingMessagesBySender = new Map();
const pendingLookupsByUsername = new Map();
const groups = new Map();
let activeTarget = null;

const ws = new WebSocket(serverUrl, {
  rejectUnauthorized: config.tlsRejectUnauthorized !== false
});

ws.on('message', async (raw) => {
  const packet = JSON.parse(raw.toString());

  if (packet.type === 'registered') {
    writeOutput(`Connected as ${identity.username} (${identity.userId})`);
    return;
  }

  if (packet.type === 'lookup' || packet.type === 'lookupId') {
    if (packet.user) {
      contacts.set(packet.user.userId, packet.user);
      contacts.set(packet.user.username, packet.user);
      resolveLookup(packet.user.username, packet.user);
      const pendingMessages = pendingMessagesBySender.get(packet.user.userId) ?? [];
      pendingMessagesBySender.delete(packet.user.userId);
      for (const pending of pendingMessages) {
        ws.emit('message', Buffer.from(JSON.stringify(pending)));
      }
    } else {
      if (packet.username) resolveLookup(packet.username, null);
      writeOutput('User not found.', 'warn');
    }
    return;
  }

  if (packet.type === 'message') {
    let sender = contacts.get(packet.senderId);
    if (!sender) {
      const pending = pendingMessagesBySender.get(packet.senderId) ?? [];
      pending.push(packet);
      pendingMessagesBySender.set(packet.senderId, pending);
      ws.send(JSON.stringify({ type: 'lookupId', userId: packet.senderId }));
      writeOutput(`Received message from unknown sender ID ${packet.senderId}; requested public keys.`, 'warn');
      return;
    }

    try {
      const result = decryptEnvelope({
        ciphertext: packet.ciphertext,
        senderProfile: sender,
        recipientIdentity: identity,
        senderId: packet.senderId,
        recipientId: packet.recipientId
      });

      if (!result.signatureOk) {
        writeOutput(`WARNING: signature verification failed for message from ${packet.senderId} at ${packet.timestamp}`, 'warn');
        return;
      }
      if (result.payload.kind === 'dummy') return;
      if (result.payload.kind === 'group-message') {
        writeOutput(`[${packet.timestamp}] [${result.payload.body.groupName}] ${sender.username}: ${result.payload.body.text}`);
        return;
      }
      writeOutput(`[${packet.timestamp}] ${sender.username}: ${result.payload.body}`);
    } catch (error) {
      writeOutput(`WARNING: could not decrypt or verify message from ${packet.senderId} at ${packet.timestamp}: ${error.message}`, 'warn');
    }
    return;
  }

  if (packet.type === 'error') {
    writeOutput(`Server error: ${packet.error}`, 'warn');
  }
});

await waitForOpen(ws);
ws.send(JSON.stringify({ type: 'register', ...publicProfile(identity) }));

function resolveLookup(username, user) {
  const waiters = pendingLookupsByUsername.get(username) ?? [];
  pendingLookupsByUsername.delete(username);
  for (const resolve of waiters) resolve(user);
}

function lookupUser(name) {
  const cached = contacts.get(name);
  if (cached) return Promise.resolve(cached);

  return new Promise((resolve) => {
    const waiters = pendingLookupsByUsername.get(name) ?? [];
    waiters.push(resolve);
    pendingLookupsByUsername.set(name, waiters);
    if (waiters.length === 1) {
      ws.send(JSON.stringify({ type: 'lookup', username: name }));
    }
  });
}

async function sendEncrypted(recipient, body, kind = 'message') {
  const ciphertext = encryptEnvelope({
    senderIdentity: identity,
    recipientProfile: recipient,
    body,
    kind,
    padding: config.padding
  });
  const send = () => ws.send(JSON.stringify({
    type: 'message',
    senderId: identity.userId,
    recipientId: recipient.userId,
    ciphertext
  }));

  if ((kind === 'message' || kind === 'group-message') && config.messageDelay?.enabled) {
    await delay(randomInt(config.messageDelay.minMs ?? 1000, config.messageDelay.maxMs ?? 5000));
  }
  send();
}

async function createGroup(name, memberNames) {
  const uniqueNames = [...new Set(memberNames)].filter((memberName) => memberName && memberName !== identity.username);
  if (uniqueNames.length === 0) {
    writeOutput('Add at least one other username to the group.', 'warn');
    return;
  }

  const members = [];
  for (const memberName of uniqueNames) {
    const member = await lookupUser(memberName);
    if (!member) {
      writeOutput(`Skipping unknown user: ${memberName}`, 'warn');
      continue;
    }
    members.push(member);
  }

  if (members.length === 0) {
    writeOutput('Group was not created because no members could be resolved.', 'warn');
    return;
  }

  const group = {
    groupId: groups.get(name)?.groupId ?? randomId(),
    name,
    members
  };
  groups.set(name, group);
  activeTarget = { type: 'group', group };
  writeOutput(`Group ${name} set with ${members.map((member) => member.username).join(', ')}`);
}

async function sendGroup(group, text) {
  const body = {
    groupId: group.groupId,
    groupName: group.name,
    text
  };
  for (const member of group.members) {
    await sendEncrypted(member, body, 'group-message');
  }
}

function scheduleCoverTraffic() {
  const cover = config.coverTraffic;
  if (!cover?.enabled || !cover.recipientUsername) return;
  const tick = async () => {
    const recipient = contacts.get(cover.recipientUsername);
    if (recipient) await sendEncrypted(recipient, '', 'dummy');
    setTimeout(tick, randomInt(cover.minMs ?? 30000, cover.maxMs ?? 90000));
  };
  ws.send(JSON.stringify({ type: 'lookup', username: cover.recipientUsername }));
  setTimeout(tick, randomInt(cover.minMs ?? 30000, cover.maxMs ?? 90000));
}

scheduleCoverTraffic();

rl = readline.createInterface({ input: process.stdin, output: process.stdout, prompt: 'chatx> ' });
console.log('Commands: /to username, /group create name user1 user2, /group name, /groups, /lookup username, /quit.');
rl.prompt();

rl.on('line', async (line) => {
  const text = line.trim();
  if (!text) {
    rl.prompt();
    return;
  }
  if (text === '/quit') {
    rl.close();
    ws.close();
    return;
  }
  if (text.startsWith('/lookup ')) {
    const user = await lookupUser(text.slice(8).trim());
    if (user) writeOutput(`Found ${user.username} (${user.userId})`);
    rl.prompt();
    return;
  }
  if (text.startsWith('/to ')) {
    const name = text.slice(4).trim();
    const recipient = await lookupUser(name);
    if (recipient) {
      activeTarget = { type: 'user', recipient };
      writeOutput(`Recipient set to ${recipient.username} (${recipient.userId})`);
    }
    rl.prompt();
    return;
  }
  if (text.startsWith('/group create ')) {
    const parts = text.slice(14).trim().split(/\s+/).filter(Boolean);
    const [name, ...memberNames] = parts;
    if (!name || memberNames.length === 0) {
      writeOutput('Usage: /group create name user1 user2', 'warn');
    } else {
      await createGroup(name, memberNames);
    }
    rl.prompt();
    return;
  }
  if (text === '/groups') {
    if (groups.size === 0) {
      writeOutput('No groups created in this client session.');
    } else {
      for (const group of groups.values()) {
        writeOutput(`${group.name}: ${group.members.map((member) => member.username).join(', ')}`);
      }
    }
    rl.prompt();
    return;
  }
  if (text.startsWith('/group ')) {
    const name = text.slice(7).trim();
    const group = groups.get(name);
    if (!group) {
      writeOutput(`Unknown group: ${name}`, 'warn');
    } else {
      activeTarget = { type: 'group', group };
      writeOutput(`Group set to ${group.name}`);
    }
    rl.prompt();
    return;
  }
  if (!activeTarget) {
    writeOutput('Set a recipient with /to username or a group with /group name.', 'warn');
    rl.prompt();
    return;
  }
  if (activeTarget.type === 'group') {
    await sendGroup(activeTarget.group, text);
  } else {
    await sendEncrypted(activeTarget.recipient, text);
  }
  rl.prompt();
});
