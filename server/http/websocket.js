/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * Minimal RFC 6455 WebSocket implementation (server side) built on Node
 * crypto/http — no external dependency. Supports text frames from the
 * server, ping/pong, and close handling.
 */
'use strict';

const crypto = require('crypto');
const net = require('net');

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function acceptKey(key) {
  return crypto.createHash('sha1').update(key + GUID).digest('base64');
}

function encodeFrame(payload, opcode = 0x1) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload));
  const len = data.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  header[0] = 0x80 | opcode;
  return Buffer.concat([header, data]);
}

class WSConnection {
  constructor(socket, onClose) {
    this.socket = socket;
    this.onClose = onClose;
    this.closed = false;
    socket.on('data', (buf) => this._onData(buf));
    socket.on('close', () => this._cleanup());
    socket.on('error', () => this._cleanup());
  }
  send(text) {
    if (this.closed) return;
    try { this.socket.write(encodeFrame(text, 0x1)); } catch { this._cleanup(); }
  }
  ping() {
    if (!this.closed) { try { this.socket.write(encodeFrame('', 0x9)); } catch {} }
  }
  close() {
    if (this.closed) return;
    try { this.socket.write(encodeFrame('', 0x8)); } catch {}
    this._cleanup();
    try { this.socket.end(); } catch {}
  }
  _cleanup() {
    if (this.closed) return;
    this.closed = true;
    if (this.onClose) this.onClose(this);
  }
  _onData(buf) {
    // Parse frames; respond to ping (0x9) with pong (0xA), close (0x8) ends.
    let offset = 0;
    while (offset < buf.length) {
      if (buf.length - offset < 2) break;
      const b0 = buf[offset];
      const b1 = buf[offset + 1];
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let pos = offset + 2;
      if (len === 126) { if (buf.length - pos < 2) { offset = buf.length; break; } len = buf.readUInt16BE(pos); pos += 2; }
      else if (len === 127) { if (buf.length - pos < 8) { offset = buf.length; break; } len = Number(buf.readBigUInt64BE(pos)); pos += 8; }
      let maskKey = null;
      if (masked) { if (buf.length - pos < 4) { offset = buf.length; break; } maskKey = buf.slice(pos, pos + 4); pos += 4; }
      const payload = buf.slice(pos, pos + len);
      if (payload.length < len) { offset = buf.length; break; }
      // unmask if needed
      let data = payload;
      if (masked && maskKey) {
        data = Buffer.alloc(payload.length);
        for (let i = 0; i < payload.length; i++) data[i] = payload[i] ^ maskKey[i % 4];
      }
      if (opcode === 0x9) { try { this.socket.write(encodeFrame(data, 0xa)); } catch {} }
      else if (opcode === 0x8) { this.close(); return; }
      // text/binary from client: ignore (server-push only)
      offset = pos + len;
    }
  }
}

function handleUpgrade(req, socket, sessionAdminFn, onConnection) {
  const key = req.headers['sec-websocket-key'];
  if (!key) { socket.destroy(); return; }
  const admin = sessionAdminFn(req);
  // 'public' is returned in public read-only mode; a null/undefined result
  // means unauthenticated in admin mode and is rejected.
  if (!admin) {
    socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
    socket.destroy();
    return;
  }
  const accept = acceptKey(key);
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
  );
  const conn = new WSConnection(socket, null);
  conn.admin = admin === 'public' ? null : admin;
  conn.onClose = () => onConnection && onConnection(conn, true, conn.admin);
  onConnection(conn, false, conn.admin);
  // keep-alive ping every 30s
  const timer = setInterval(() => { if (conn.closed) clearInterval(timer); else conn.ping(); }, 30000);
  if (timer.unref) timer.unref();
}

module.exports = { handleUpgrade, encodeFrame, acceptKey, WSConnection };
