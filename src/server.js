import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { WebSocket, WebSocketServer } from 'ws';

function parseArgs() {
  const args = new Map();
  for (let i = 2; i < process.argv.length; i += 2) {
    args.set(process.argv[i], process.argv[i + 1]);
  }
  return args;
}

function readConfig() {
  const args = parseArgs();
  const file = args.get('--config') ?? 'config.json';
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
}

function readJson(file, fallback) {
  if (!fs.existsSync(file)) return fallback;
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function writeJson(file, data) {
  fs.writeFileSync(file, JSON.stringify(data, null, 2), { mode: 0o600 });
}

const config = readConfig().server;
const host = config.host ?? '127.0.0.1';
const port = config.port ?? 8443;
const dataDir = config.dataDir ?? 'data/server';
const keepAliveIntervalMs = config.keepAliveIntervalMs ?? 30000;
const usersFile = path.join(dataDir, 'users.json');
const messagesFile = path.join(dataDir, 'messages.json');
const socketsByUser = new Map();

ensureDir(dataDir);
let users = readJson(usersFile, []);
let messages = readJson(messagesFile, []);

function saveUsers() {
  writeJson(usersFile, users);
}

function saveMessages() {
  writeJson(messagesFile, messages);
}

function findUserByName(username) {
  return users.find((user) => user.username === username);
}

function findUserById(userId) {
  return users.find((user) => user.userId === userId);
}

function publicUser(user) {
  if (!user) return null;
  return {
    userId: user.userId,
    username: user.username,
    encryptionPublicKey: user.encryptionPublicKey,
    signingPublicKey: user.signingPublicKey
  };
}

function deliverPending(userId) {
  const socket = socketsByUser.get(userId);
  if (!socket) return;

  for (const message of messages.filter((item) => item.recipientId === userId && item.status === 'queued')) {
    socket.send(JSON.stringify({ type: 'message', ...message }));
    message.status = 'delivered';
  }
  saveMessages();
}

function handleMessage(socket, raw) {
  let packet;
  try {
    packet = JSON.parse(raw.toString());
  } catch {
    socket.send(JSON.stringify({ type: 'error', error: 'Invalid JSON.' }));
    return;
  }

  if (packet.type === 'register') {
    const existing = findUserById(packet.userId);
    const profile = {
      userId: packet.userId,
      username: packet.username,
      encryptionPublicKey: packet.encryptionPublicKey,
      signingPublicKey: packet.signingPublicKey
    };
    if (existing) {
      Object.assign(existing, profile);
    } else if (findUserByName(packet.username)) {
      socket.send(JSON.stringify({ type: 'error', error: 'Username already exists with a different user ID.' }));
      return;
    } else {
      users.push(profile);
    }

    socket.userId = packet.userId;
    socketsByUser.set(packet.userId, socket);
    saveUsers();
    socket.send(JSON.stringify({ type: 'registered', userId: packet.userId }));
    deliverPending(packet.userId);
    return;
  }

  if (packet.type === 'lookup') {
    socket.send(JSON.stringify({ type: 'lookup', username: packet.username, user: publicUser(findUserByName(packet.username)) }));
    return;
  }

  if (packet.type === 'checkUsername') {
    socket.send(JSON.stringify({
      type: 'checkUsername',
      username: packet.username,
      available: !findUserByName(packet.username)
    }));
    return;
  }

  if (packet.type === 'lookupId') {
    socket.send(JSON.stringify({ type: 'lookupId', userId: packet.userId, user: publicUser(findUserById(packet.userId)) }));
    return;
  }

  if (packet.type === 'message') {
    if (!socket.userId || socket.userId !== packet.senderId) {
      socket.send(JSON.stringify({ type: 'error', error: 'Sender is not registered on this connection.' }));
      return;
    }
    if (typeof packet.ciphertext !== 'string' || typeof packet.senderId !== 'string' || typeof packet.recipientId !== 'string') {
      socket.send(JSON.stringify({ type: 'error', error: 'Invalid message packet.' }));
      return;
    }
    const record = {
      ciphertext: packet.ciphertext,
      senderId: packet.senderId,
      recipientId: packet.recipientId,
      timestamp: new Date().toISOString(),
      status: 'queued'
    };
    messages.push(record);
    saveMessages();

    const recipientSocket = socketsByUser.get(record.recipientId);
    if (recipientSocket) {
      recipientSocket.send(JSON.stringify({ type: 'message', ...record }));
      record.status = 'delivered';
      saveMessages();
    }
    socket.send(JSON.stringify({ type: 'sent', timestamp: record.timestamp, status: record.status }));
    return;
  }

  socket.send(JSON.stringify({ type: 'error', error: `Unknown packet type: ${packet.type}` }));
}

let server;
if (config.tls?.certFile && config.tls?.keyFile) {
  server = https.createServer({
    cert: fs.readFileSync(config.tls.certFile),
    key: fs.readFileSync(config.tls.keyFile)
  });
} else if (config.allowPlainWs === true) {
  server = http.createServer();
  console.warn('DEV MODE: running unencrypted ws://. Do not use this outside local development.');
} else {
  throw new Error('TLS certFile/keyFile are required unless server.allowPlainWs is explicitly true.');
}

const wss = new WebSocketServer({ server });

function markAlive() {
  this.isAlive = true;
}

wss.on('connection', (socket, request) => {
  if (!request.socket.encrypted && config.allowPlainWs !== true) {
    socket.close(1008, 'TLS is required.');
    return;
  }
  socket.isAlive = true;
  socket.on('pong', markAlive);
  socket.on('message', (raw) => handleMessage(socket, raw));
  socket.on('close', () => {
    if (socket.userId && socketsByUser.get(socket.userId) === socket) socketsByUser.delete(socket.userId);
  });
});

const keepAliveTimer = setInterval(() => {
  for (const socket of wss.clients) {
    if (socket.isAlive === false) {
      socket.terminate();
      continue;
    }
    if (socket.readyState !== WebSocket.OPEN) continue;
    socket.isAlive = false;
    socket.ping();
  }
}, keepAliveIntervalMs);

wss.on('close', () => {
  clearInterval(keepAliveTimer);
});

server.listen(port, host, () => {
  const scheme = server instanceof https.Server ? 'wss' : 'ws';
  console.log(`chatx server listening on ${scheme}://${host}:${port}`);
});
