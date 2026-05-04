import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { WebSocket } from 'ws';
import {
  createIdentity,
  decryptEnvelope,
  encryptEnvelope,
  loadEncryptedJson,
  loadEncryptedIdentity,
  publicProfile,
  randomId,
  randomInt,
  ready,
  saveEncryptedJson,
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

async function promptText(prompt) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const answer = await question(rl, prompt);
  rl.close();
  return answer.trim();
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
let promptReady = false;

function activeTargetLabel() {
  if (!activeTarget) return 'no target';
  if (activeTarget.type === 'group') return `group:${activeTarget.group.name}`;
  return `to:${activeTarget.recipient.username}`;
}

function updatePrompt() {
  if (!rl || !identity) return;
  rl.setPrompt(`${identity.username} [${activeTargetLabel()}]> `);
}

function writeOutput(message, level = 'log') {
  if (!rl || !promptReady) {
    console[level](message);
    return;
  }

  readline.clearLine(process.stdout, 0);
  readline.cursorTo(process.stdout, 0);
  process.stdout.write(`${message}\n`);
  updatePrompt();
  rl.prompt(true);
}

function clearSubmittedLine() {
  if (!process.stdout.isTTY) return;
  readline.moveCursor(process.stdout, 0, -1);
  readline.clearLine(process.stdout, 0);
  readline.cursorTo(process.stdout, 0);
}

const args = parseArgs();
const configFile = args.get('--config') ?? 'config.json';

await ready();

const config = JSON.parse(fs.readFileSync(configFile, 'utf8')).client;
const serverUrl = config.serverUrl ?? 'wss://127.0.0.1:8443';
if (serverUrl.startsWith('ws://') && config.devModeAllowPlainWs !== true) {
  throw new Error('Refusing unencrypted ws://. Set client.devModeAllowPlainWs=true only for explicit local dev mode.');
}

let identity = null;
let identityPassphrase = null;
const contacts = new Map();
const pendingMessagesBySender = new Map();
const pendingLookupsByUsername = new Map();
const pendingUsernameChecks = new Map();
const groups = new Map();
let activeTarget = null;

const ws = new WebSocket(serverUrl, {
  rejectUnauthorized: config.tlsRejectUnauthorized !== false
});

ws.on('message', async (raw) => {
  const packet = JSON.parse(raw.toString());

  if (packet.type === 'registered') {
    writeOutput(`Connected as ${identity?.username ?? 'unknown'} (${packet.userId})`);
    return;
  }

  if (packet.type === 'checkUsername') {
    const waiters = pendingUsernameChecks.get(packet.username) ?? [];
    pendingUsernameChecks.delete(packet.username);
    for (const resolve of waiters) resolve(packet.available === true);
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
    if (!identity) return;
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
        writeOutput(`WARNING: signature verification failed for message from ${packet.senderId}`, 'warn');
        return;
      }
      if (result.payload.kind === 'dummy') return;
      if (result.payload.kind === 'group-invite') {
        saveInvitedGroup(result.payload.body, sender);
        return;
      }
      if (result.payload.kind === 'group-message') {
        writeOutput(`[${result.payload.body.groupName}] ${sender.username}: ${result.payload.body.text}`);
        return;
      }
      writeOutput(`${sender.username}: ${result.payload.body}`);
    } catch (error) {
      writeOutput(`WARNING: could not decrypt or verify message from ${packet.senderId}: ${error.message}`, 'warn');
    }
    return;
  }

  if (packet.type === 'error') {
    writeOutput(`Server error: ${packet.error}`, 'warn');
  }
});

await waitForOpen(ws);

function identityFile(username) {
  return path.join(config.identityDir ?? 'data/clients', `${username}.identity.json`);
}

function groupsFile(username) {
  return path.join(config.identityDir ?? 'data/clients', `${username}.groups.json`);
}

function deviceFile() {
  return path.join(config.identityDir ?? 'data/clients', '.device.json');
}

function readDeviceProfile() {
  const file = deviceFile();
  if (!fs.existsSync(file)) return {};
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return {};
  }
}

function saveDeviceProfile(username) {
  const file = deviceFile();
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, JSON.stringify({ lastUsername: username }, null, 2), { mode: 0o600 });
}

function rememberedUsername() {
  const username = readDeviceProfile().lastUsername;
  if (username && fs.existsSync(identityFile(username))) return username;

  const identityDir = config.identityDir ?? 'data/clients';
  if (!fs.existsSync(identityDir)) return null;
  const identityFiles = fs.readdirSync(identityDir).filter((file) => file.endsWith('.identity.json'));
  if (identityFiles.length !== 1) return null;
  return identityFiles[0].slice(0, -'.identity.json'.length);
}

function checkUsernameAvailable(username) {
  return new Promise((resolve) => {
    const waiters = pendingUsernameChecks.get(username) ?? [];
    waiters.push(resolve);
    pendingUsernameChecks.set(username, waiters);
    if (waiters.length === 1) {
      ws.send(JSON.stringify({ type: 'checkUsername', username }));
    }
  });
}

async function loginIdentity(username = null) {
  const selectedUsername = username ?? await promptText('Username: ');
  if (!selectedUsername) throw new Error('Username is required.');
  const file = identityFile(selectedUsername);
  if (!fs.existsSync(file)) {
    throw new Error(`No local identity exists for ${selectedUsername}. Register first.`);
  }

  const passphraseEnvVar = config.passphraseEnvVar ?? 'CHATX_PASSPHRASE';
  const passphrase = process.env[passphraseEnvVar] ?? await promptHidden('Password: ');
  return {
    identity: loadEncryptedIdentity(file, passphrase),
    passphrase
  };
}

async function registerIdentity() {
  const selectedUsername = await promptText('Choose username: ');
  if (!selectedUsername) throw new Error('Username is required.');
  if (fs.existsSync(identityFile(selectedUsername))) {
    throw new Error(`A local identity already exists for ${selectedUsername}. Use login.`);
  }

  const available = await checkUsernameAvailable(selectedUsername);
  if (!available) {
    throw new Error(`Username ${selectedUsername} is already registered.`);
  }

  const passphrase = await promptHidden('Create password: ');
  const confirm = await promptHidden('Confirm password: ');
  if (passphrase !== confirm) throw new Error('Passwords did not match.');

  const newIdentity = createIdentity(selectedUsername);
  saveEncryptedIdentity(identityFile(selectedUsername), newIdentity, passphrase);
  console.log(`Created encrypted identity for ${selectedUsername}`);
  return { identity: newIdentity, passphrase };
}

async function promptAuth() {
  const argUsername = args.get('--user');
  if (argUsername) return loginIdentity(argUsername);

  const autoUsername = rememberedUsername();
  if (autoUsername) {
    console.log(`Using local identity ${autoUsername}.`);
    return loginIdentity(autoUsername);
  }

  while (true) {
    const action = (await promptText('Login or register? [login/register]: ')).toLowerCase();
    if (action === 'login' || action === 'l') return loginIdentity();
    if (action === 'register' || action === 'r') return registerIdentity();
    console.log('Type login or register.');
  }
}

function loadSavedGroups() {
  groups.clear();
  const file = groupsFile(identity.username);
  if (!fs.existsSync(file)) return;

  const saved = loadEncryptedJson(file, identityPassphrase);
  for (const group of saved.groups ?? []) {
    group.members = normalizedGroupMembers(group.members);
    groups.set(group.name, group);
    for (const member of group.members ?? []) {
      contacts.set(member.userId, member);
      contacts.set(member.username, member);
    }
  }
}

function saveGroups() {
  saveEncryptedJson(groupsFile(identity.username), {
    version: 1,
    groups: [...groups.values()]
  }, identityPassphrase);
}

function normalizedGroupMembers(members = []) {
  const normalized = [];
  const seen = new Set();
  for (const member of members) {
    if (!member?.userId || member.userId === identity.userId || seen.has(member.userId)) continue;
    seen.add(member.userId);
    normalized.push(member);
  }
  return normalized;
}

function storeGroup(group) {
  group.members = normalizedGroupMembers(group.members);
  groups.set(group.name, group);
  for (const member of group.members) {
    contacts.set(member.userId, member);
    contacts.set(member.username, member);
  }
  saveGroups();
}

function groupMemberNames(group) {
  return group.members.map((member) => member.username).join(', ');
}

function showGroups() {
  if (groups.size === 0) {
    writeOutput('No saved groups. Create one with /group create name user1 user2');
    return;
  }

  writeOutput('Saved groups:');
  for (const group of groups.values()) {
    const activeMarker = activeTarget?.type === 'group' && activeTarget.group.name === group.name ? ' *' : '';
    writeOutput(`  ${group.name}${activeMarker}: ${groupMemberNames(group)}`);
  }
}

function showHelp() {
  const lines = [
    'Commands:',
    '  /help                         Show this help.',
    '  /clear                        Clear the terminal display locally.',
    '  /login                        Show the logged-in username and current target.',
    '  /whoami                       Alias for /login.',
    '  /lookup username              Fetch and cache a user public profile.',
    '  /to username                  Switch to a direct message target.',
    '  /target                       Show the current send target.',
    '  /group create name user...    Create a local group and send encrypted invites.',
    '  /groupto name                 Switch to a saved group.',
    '  /group name                   Alias for /groupto name.',
    '  /list groups                  List saved groups.',
    '  /groups                       Alias for /list groups.',
    '  /leave name                   Remove a saved group from this device.',
    '  /group leave name             Alias for /leave name.',
    '  /quit                         Close the client.',
    '',
    'Type normally after /to or /groupto to send to the active target.'
  ];
  for (const line of lines) writeOutput(line);
}

function clearScreen() {
  readline.cursorTo(process.stdout, 0, 0);
  readline.clearScreenDown(process.stdout);
  updatePrompt();
}

function saveInvitedGroup(invite, sender) {
  const existing = groups.get(invite.groupName);
  const group = {
    groupId: invite.groupId,
    name: invite.groupName,
    members: invite.members
  };
  storeGroup(group);
  writeOutput(`${existing ? 'Updated' : 'Added'} group ${group.name} from ${sender.username}. Use /groupto ${group.name}`);
}

const session = await promptAuth();
identity = session.identity;
identityPassphrase = session.passphrase;
saveDeviceProfile(identity.username);
loadSavedGroups();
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
  storeGroup(group);
  activeTarget = { type: 'group', group };
  updatePrompt();
  const invite = {
    groupId: group.groupId,
    groupName: group.name,
    members: [publicProfile(identity), ...members]
  };
  for (const member of members) {
    await sendEncrypted(member, invite, 'group-invite');
  }
  writeOutput(`Group ${name} set with ${members.map((member) => member.username).join(', ')}. Invites sent.`);
}

async function sendGroup(group, text) {
  const body = {
    groupId: group.groupId,
    groupName: group.name,
    text
  };
  for (const member of normalizedGroupMembers(group.members)) {
    await sendEncrypted(member, body, 'group-message');
  }
}

function leaveGroup(name) {
  const group = groups.get(name);
  if (!group) {
    writeOutput(`Unknown group: ${name}`, 'warn');
    return;
  }

  groups.delete(name);
  saveGroups();
  if (activeTarget?.type === 'group' && activeTarget.group.name === name) {
    activeTarget = null;
    updatePrompt();
  }
  writeOutput(`Left group ${name} on this device.`);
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
updatePrompt();
console.log(`Logged in as ${identity.username}. Type /help for commands.`);
showGroups();
promptReady = true;
rl.prompt();

rl.on('line', async (line) => {
  const text = line.trim();
  if (!text) {
    rl.prompt();
    return;
  }
  clearSubmittedLine();
  if (text === '/quit') {
    rl.close();
    ws.close();
    return;
  }
  if (text === '/help') {
    showHelp();
    rl.prompt();
    return;
  }
  if (text === '/clear') {
    clearScreen();
    rl.prompt();
    return;
  }
  if (text === '/login' || text === '/whoami') {
    writeOutput(`Logged in as ${identity.username} (${identity.userId}); current target: ${activeTargetLabel()}`);
    rl.prompt();
    return;
  }
  if (text === '/target') {
    writeOutput(`Current target: ${activeTargetLabel()}`);
    rl.prompt();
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
      if (recipient.userId === identity.userId) {
        writeOutput('Cannot send direct messages to yourself.', 'warn');
      } else {
        activeTarget = { type: 'user', recipient };
        updatePrompt();
        writeOutput(`Recipient set to ${recipient.username} (${recipient.userId})`);
      }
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
  if (text === '/groups' || text === '/list groups') {
    showGroups();
    rl.prompt();
    return;
  }
  if (text.startsWith('/group leave ') || text.startsWith('/leave ')) {
    const name = text.startsWith('/group leave ') ? text.slice(13).trim() : text.slice(7).trim();
    if (!name) writeOutput('Usage: /leave groupname', 'warn');
    else leaveGroup(name);
    rl.prompt();
    return;
  }
  if (text.startsWith('/groupto ') || text.startsWith('/group ')) {
    const name = text.startsWith('/groupto ') ? text.slice(9).trim() : text.slice(7).trim();
    const group = groups.get(name);
    if (!group) {
      writeOutput(`Unknown group: ${name}. Use /list groups to see saved groups.`, 'warn');
    } else {
      activeTarget = { type: 'group', group };
      updatePrompt();
      writeOutput(`Group set to ${group.name}`);
    }
    rl.prompt();
    return;
  }
  if (!activeTarget) {
    writeOutput('Set a recipient with /to username or a group with /groupto name.', 'warn');
    rl.prompt();
    return;
  }
  if (activeTarget.type === 'group') {
    await sendGroup(activeTarget.group, text);
    writeOutput(`[${activeTarget.group.name}] ${identity.username}: ${text}`);
  } else {
    await sendEncrypted(activeTarget.recipient, text);
    writeOutput(`${identity.username} -> ${activeTarget.recipient.username}: ${text}`);
  }
  rl.prompt();
});
