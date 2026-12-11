
const tls = require('tls');
const net = require('net');
const crypto = require('crypto');

const HOST = 'ws.hy2.rogen.us';
const PORT = 443;
const PATH = '/tunnel';
const TOKEN = '7c07707d0f088e9a24463d241faf7ed30b640624ab0019c96573dfd1a54d327a';

// Identifies this egress VPS to server.js so multiple copies of this script
// (one per VPS) can be online at the same time without kicking each other
// off. Set a distinct value per VPS, e.g.: AGENT_ID=vps-hk node index.js
const AGENT_ID = process.env.AGENT_ID || 'default';

let socket = null;
let buffer = Buffer.alloc(0);
let connected = false;
let reconnectTimer = null;
const streams = new Map();

// Heartbeat: without this, an idle tunnel can be silently dropped by NAT/
// firewalls between the agent and the VPS, with nothing noticing until the
// OS eventually reports the TCP connection as closed.
const PING_INTERVAL_MS = 20000;
const PONG_TIMEOUT_MS = 10000;
let pingTimer = null;
let pongTimeout = null;

// Reconnect backoff: avoid hammering the server every 5s if it's actually
// unreachable for a while.
const RECONNECT_BASE_MS = 5000;
const RECONNECT_MAX_MS = 60000;
let reconnectDelay = RECONNECT_BASE_MS;

function startHeartbeat() {
  stopHeartbeat();
  pingTimer = setInterval(() => {
    if (!connected || !socket || socket.destroyed) return;
    sendFrame(9, Buffer.alloc(0));
    if (pongTimeout) clearTimeout(pongTimeout);
    pongTimeout = setTimeout(() => {
      log('No pong received in time, dropping connection');
      if (socket) socket.destroy();
    }, PONG_TIMEOUT_MS);
  }, PING_INTERVAL_MS);
}

function stopHeartbeat() {
  if (pingTimer) clearInterval(pingTimer);
  if (pongTimeout) clearTimeout(pongTimeout);
  pingTimer = null;
  pongTimeout = null;
}

function log(...args) {
  console.log('[SYSTEM SERVICE]', ...args);
}

function wsFrame(opcode, payload) {
  payload = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  const mask = crypto.randomBytes(4);
  let header;

  if (payload.length < 126) {
    header = Buffer.from([0x80 | opcode, 0x80 | payload.length]);
  } else if (payload.length <= 65535) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = 0x80 | 126;
    header.writeUInt16BE(payload.length, 2);
  } else {
    // 64-bit extended length: previously this branch threw, which crashed
    // the whole process (uncaught exception) whenever a single TCP read
    // from a destination socket exceeded 65535 bytes.
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = 0x80 | 127;
    header.writeBigUInt64BE(BigInt(payload.length), 2);
  }

  const masked = Buffer.alloc(payload.length);
  for (let i = 0; i < payload.length; i++) {
    masked[i] = payload[i] ^ mask[i % 4];
  }

  return Buffer.concat([header, mask, masked]);
}

function sendFrame(opcode, data) {
  if (!connected || !socket || socket.destroyed) return;
  socket.write(wsFrame(opcode, data));
}

function sendJSON(obj) {
  sendFrame(1, Buffer.from(JSON.stringify(obj)));
}

function sendData(id, data) {
  const head = Buffer.alloc(4);
  head.writeUInt32BE(id);
  sendFrame(2, Buffer.concat([head, data]));
}

function closeStream(id) {
  const s = streams.get(id);
  if (!s) return;
  streams.delete(id);
  s.destroy();
}

function handleMessage(opcode, payload) {
  if (opcode === 9) {
    sendFrame(10, payload);
    return;
  }

  if (opcode === 10) {
    if (pongTimeout) {
      clearTimeout(pongTimeout);
      pongTimeout = null;
    }
    return;
  }

  if (opcode === 8) {
    socket.end();
    return;
  }

  if (opcode === 1) {
    let msg;
    try {
      msg = JSON.parse(payload.toString());
    } catch {
      return;
    }

    if (msg.type === 'ready') {
      reconnectDelay = RECONNECT_BASE_MS;
      log('Authenticated and connected to VPS2');
      return;
    }

    if (msg.type === 'connect') {
      const id = msg.id;

      if (!Number.isInteger(id) ||
          typeof msg.host !== 'string' ||
          !Number.isInteger(msg.port)) return;

      const s = net.createConnection({
        host: msg.host,
        port: msg.port
      });
      s.setNoDelay(true);
      s.setKeepAlive(true, 20000);

      streams.set(id, s);

      s.on('connect', () => {
        if (streams.get(id) !== s) return;
        sendJSON({ type: 'opened', id });
      });

      s.on('data', data => {
        if (streams.get(id) === s) sendData(id, data);
      });

      s.on('end', () => {
        if (streams.get(id) === s) {
          streams.delete(id);
          sendJSON({ type: 'closed', id });
        }
      });

      s.on('error', err => {
        if (streams.get(id) === s) {
          streams.delete(id);
          sendJSON({
            type: 'error',
            id,
            error: err.message
          });
        }
      });

      s.on('close', () => {
        if (streams.get(id) === s) streams.delete(id);
      });

      return;
    }

    if (msg.type === 'close') {
      closeStream(msg.id);
    }

    return;
  }

  if (opcode === 2) {
    if (payload.length < 4) return;

    const id = payload.readUInt32BE(0);
    const s = streams.get(id);

    if (s && !s.destroyed) {
      s.write(payload.subarray(4));
    }
  }
}

function parseFrames(data) {
  buffer = Buffer.concat([buffer, data]);

  while (buffer.length >= 2) {
    const b1 = buffer[0];
    const b2 = buffer[1];
    const opcode = b1 & 0x0f;
    const masked = (b2 & 0x80) !== 0;
    let length = b2 & 0x7f;
    let offset = 2;

    if (length === 126) {
      if (buffer.length < 4) return;
      length = buffer.readUInt16BE(2);
      offset = 4;
    } else if (length === 127) {
      if (buffer.length < 10) return;
      const bigLength = buffer.readBigUInt64BE(2);
      if (bigLength > 1048576n) {
        socket.destroy();
        return;
      }
      length = Number(bigLength);
      offset = 10;
    }

    let mask;
    if (masked) {
      if (buffer.length < offset + 4) return;
      mask = buffer.subarray(offset, offset + 4);
      offset += 4;
    }

    if (buffer.length < offset + length) return;

    let payload = Buffer.from(buffer.subarray(offset, offset + length));

    if (masked) {
      for (let i = 0; i < payload.length; i++) {
        payload[i] ^= mask[i % 4];
      }
    }

    buffer = buffer.subarray(offset + length);
    handleMessage(opcode, payload);
  }
}

function connect() {
  if (socket && !socket.destroyed) return;

  connected = false;
  buffer = Buffer.alloc(0);

  log('Connecting to VPS2...');

  const s = tls.connect({
    host: HOST,
    port: PORT,
    servername: HOST,
    rejectUnauthorized: true,
    ALPNProtocols: ['http/1.1']
  });

  socket = s;
  let handshakeBuffer = Buffer.alloc(0);
  let upgraded = false;

  s.setNoDelay(true);
  s.setKeepAlive(true, 20000);
  s.setTimeout(20000, () => s.destroy());

  s.on('secureConnect', () => {
    const key = crypto.randomBytes(16).toString('base64');

    s.write(
      `GET ${PATH} HTTP/1.1\r\n` +
      `Host: ${HOST}\r\n` +
      `Upgrade: websocket\r\n` +
      `Connection: Upgrade\r\n` +
      `Sec-WebSocket-Key: ${key}\r\n` +
      `Sec-WebSocket-Version: 13\r\n\r\n`
    );

    s._systemKey = key;
  });

  s.on('data', data => {
    if (!upgraded) {
      handshakeBuffer = Buffer.concat([handshakeBuffer, data]);

      const end = handshakeBuffer.indexOf('\r\n\r\n');
      if (end === -1) return;

      const headers = handshakeBuffer.subarray(0, end).toString();
      const expected = crypto.createHash('sha1')
        .update(s._systemKey + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
        .digest('base64');

      if (!/^HTTP\/1\.1 101\b/.test(headers) ||
          !headers.toLowerCase().includes(
            'sec-websocket-accept: ' + expected.toLowerCase()
          )) {
        log('WebSocket handshake failed:', headers.split('\r\n')[0]);
        s.destroy();
        return;
      }

      upgraded = true;
      connected = true;
      s.setTimeout(0);

      log('WSS connected');

      startHeartbeat();
      sendJSON({ type: 'auth', role: 'agent', token: TOKEN });

      const remaining = handshakeBuffer.subarray(end + 4);
      handshakeBuffer = Buffer.alloc(0);

      if (remaining.length) parseFrames(remaining);
      return;
    }

    parseFrames(data);
  });

  s.on('error', err => {
    log('Connection error:', err.message);
  });

  s.on('close', () => {
    if (socket === s) socket = null;
    connected = false;
    stopHeartbeat();

    for (const [id, stream] of streams) {
      stream.destroy();
    }
    streams.clear();

    const delay = reconnectDelay;
    reconnectDelay = Math.min(reconnectDelay * 2, RECONNECT_MAX_MS);
    log(`Disconnected; reconnecting in ${Math.round(delay / 1000)}s`);

    if (!reconnectTimer) {
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        connect();
      }, delay);
    }
  });
}

connect();
