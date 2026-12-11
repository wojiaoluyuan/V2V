const { spawn } = require('child_process');
const http = require('http');
const net = require('net');
const fs = require('fs');
const path = require('path');

const bin = path.join(__dirname, 'worker');
const publicPort = process.env.PORT || 3000;
const innerPort = 8765;
const token = 'Xw5nB8cT3rJq7LzY2mHd';

try { fs.chmodSync(bin, 0o755); } catch (e) {}

function startCore() {
  const p = spawn(bin, ['server', '-t', token], { stdio: 'ignore' });
  p.on('error', () => {});
  p.on('exit', () => setTimeout(startCore, 3000));
}

const server = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end('<h1>hello</h1>');
});

server.on('upgrade', (req, socket, head) => {
  socket.setNoDelay(true);
  const up = net.connect(innerPort, '127.0.0.1', () => {
    up.setNoDelay(true);
    let raw = `${req.method} ${req.url} HTTP/1.1\r\n`;
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      raw += `${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}\r\n`;
    }
    up.write(raw + '\r\n');
    if (head && head.length) up.write(head);
    socket.pipe(up);
    up.pipe(socket);
  });
  up.on('error', () => socket.destroy());
  socket.on('error', () => up.destroy());
});

server.listen(publicPort, '0.0.0.0');
startCore();
