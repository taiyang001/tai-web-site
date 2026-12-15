const http = require('http');
const net = require('net');
const dgram = require('dgram');
const crypto = require('crypto');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = Number(process.env.PORT || 8080);
const UUID = (process.env.NODE_UUID || '').toLowerCase();
const WS_PATH = process.env.WS_PATH || '/ws';
const SUB_TOKEN = process.env.SUB_TOKEN || '';
const NODE_NAME = process.env.NODE_NAME || '免费-欧洲-机房';
let active = 0;
let RELAYS = [];
try { RELAYS = JSON.parse(process.env.RELAYS || '[]'); } catch {}
const relayByPath = new Map(RELAYS.map(r => [r.path, r]));

function uuidBytes(u) {
  const hex = u.replace(/-/g, '');
  return /^[0-9a-f]{32}$/.test(hex) ? Buffer.from(hex, 'hex') : null;
}
const expectedUuid = uuidBytes(UUID);

function safeEqual(a, b) {
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function nodeLink(host, uuid = UUID, path = WS_PATH, name = NODE_NAME) {
  const q = new URLSearchParams({
    encryption: 'none',
    security: 'tls',
    type: 'ws',
    host,
    path,
    sni: host,
  });
  return `vless://${uuid}@${host}:443?${q.toString()}#${encodeURIComponent(name)}`;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/health') {
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
    return res.end('ok\n');
  }
  if (SUB_TOKEN && url.pathname === `/sub/${SUB_TOKEN}`) {
    const rawHost = process.env.PUBLIC_HOST || req.headers['x-forwarded-host'] || req.headers.host || '';
    const host = String(rawHost).split(',')[0].trim().replace(/:\d+$/, '');
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    const extra = (process.env.EXTRA_LINKS || '').split(/[\s,]+/).map(x => x.trim()).filter(Boolean);
    const links = [nodeLink(host), ...RELAYS.map(r => nodeLink(host, r.uuid, r.path, r.name)), ...extra];
    return res.end(Buffer.from(links.join('\n') + '\n').toString('base64') + '\n');
  }
  if (SUB_TOKEN && url.pathname === `/egress/${SUB_TOKEN}`) {
    try {
      const ipRes = await fetch('https://api.ipify.org?format=json', { signal: AbortSignal.timeout(10000) });
      const { ip } = await ipRes.json();
      let geo = null;
      try {
        const geoRes = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, { signal: AbortSignal.timeout(10000) });
        geo = await geoRes.json();
      } catch {}
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
      return res.end(JSON.stringify({ ip, geo }));
    } catch (e) {
      res.writeHead(502, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ error: String(e && e.message || e) }));
    }
  }
  res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
  res.end('<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Tai Web App</title><body style="font-family:system-ui;margin:3rem;line-height:1.7"><h1>Tai Web App</h1><p>个人网页应用，运行正常。</p></body></html>');
});

const wss = new WebSocketServer({ noServer: true, maxPayload: 1024 * 1024 });

function parseHeader(buf, expected = expectedUuid) {
  // Returns null if more bytes are needed, throws on invalid input.
  if (buf.length < 1 + 16 + 1) return null;
  const version = buf[0];
  if (version !== 0) throw new Error('bad version');
  const id = buf.subarray(1, 17);
  if (!expected || !safeEqual(id, expected)) throw new Error('unauthorized');
  const addonLen = buf[17];
  let off = 18 + addonLen;
  if (buf.length < off + 1 + 2 + 1) return null;
  const command = buf[off++];
  const port = buf.readUInt16BE(off); off += 2;
  const addrType = buf[off++];
  let host;
  if (addrType === 1) {
    if (buf.length < off + 4) return null;
    host = [...buf.subarray(off, off + 4)].join('.'); off += 4;
  } else if (addrType === 2) {
    if (buf.length < off + 1) return null;
    const len = buf[off++];
    if (buf.length < off + len) return null;
    host = buf.subarray(off, off + len).toString('utf8'); off += len;
  } else if (addrType === 3) {
    if (buf.length < off + 16) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(off + i).toString(16));
    host = parts.join(':'); off += 16;
  } else {
    throw new Error('bad address type');
  }
  if (!host || !port) throw new Error('bad destination');
  return { version, command, port, host, rest: buf.subarray(off) };
}

wss.on('connection', (ws, req) => {
  const reqPath = new URL(req.url, 'http://localhost').pathname;
  const relay = relayByPath.get(reqPath) || null;
  if (active >= 64) return ws.close(1013, 'busy');
  active++;
  let headerBuf = Buffer.alloc(0);
  let tcp = null;
  let udp = null;
  let destHost = null;
  let destPort = null;
  let udpBuf = Buffer.alloc(0);
  let started = false;
  let closed = false;

  const cleanup = () => {
    if (closed) return;
    closed = true;
    active--;
    if (tcp) tcp.destroy();
    if (udp) { try { udp.close(); } catch {} }
  };
  ws.on('close', cleanup);
  ws.on('error', cleanup);

  function handlePayload(chunk) {
    if (!chunk.length) return;
    if (tcp) return tcp.write(chunk);
    if (udp) {
      udpBuf = Buffer.concat([udpBuf, chunk]);
      while (udpBuf.length >= 2) {
        const len = udpBuf.readUInt16BE(0);
        if (udpBuf.length < 2 + len) break;
        const packet = udpBuf.subarray(2, 2 + len);
        udpBuf = udpBuf.subarray(2 + len);
        udp.send(packet, destPort, destHost);
      }
    }
  }

  ws.on('message', (data, isBinary) => {
    if (!isBinary) return ws.close(1003, 'binary only');
    const chunk = Buffer.isBuffer(data) ? data : Buffer.from(data);
    try {
      if (!started) {
        headerBuf = Buffer.concat([headerBuf, chunk]);
        if (headerBuf.length > 8192) throw new Error('header too large');
        const h = parseHeader(headerBuf, relay ? uuidBytes(relay.uuid) : expectedUuid);
        if (!h) return;
        headerBuf = Buffer.alloc(0);
        started = true;
        destHost = h.host;
        destPort = h.port;
        if (relay && h.command === 1) {
          const up = new WebSocket(`wss://${relay.host}${relay.ws_path}`, { headers: { Host: relay.host } });
          tcp = { write: (d) => { if (up.readyState === WebSocket.OPEN) up.send(d); else up.once('open', () => up.send(d)); }, destroy: () => { try { up.close(); } catch {} } };
          up.on('open', () => {
            const dest = Buffer.from(h.host);
            const isIp = /^\d+\.\d+\.\d+\.\d+$/.test(h.host);
            const addr = isIp ? Buffer.concat([Buffer.from([1]), Buffer.from(h.host.split('.').map(Number))]) : Buffer.concat([Buffer.from([2, dest.length]), dest]);
            const hdr = Buffer.concat([Buffer.from([0]), uuidBytes(relay.out_uuid), Buffer.from([0, 1, (h.port >> 8) & 255, h.port & 255]), addr]);
            up.send(Buffer.concat([hdr, h.rest]));
            if (ws.readyState === ws.OPEN) ws.send(Buffer.from([h.version, 0]));
          });
          let firstUp = true;
          up.on('message', (d) => {
            let out = Buffer.isBuffer(d) ? d : Buffer.from(d);
            if (firstUp) { firstUp = false; out = out.subarray(2); }
            if (out.length && ws.readyState === ws.OPEN) ws.send(out);
          });
          up.on('error', () => ws.close(1011, 'relay failed'));
          up.on('close', () => { if (ws.readyState === ws.OPEN) ws.close(); });
        } else if (h.command === 1) {
          tcp = net.connect({ host: h.host, port: h.port });
          tcp.setNoDelay(true);
          tcp.setTimeout(120000, () => tcp.destroy());
          tcp.once('connect', () => {
            if (ws.readyState === ws.OPEN) ws.send(Buffer.from([h.version, 0]));
          });
          tcp.on('data', (d) => { if (ws.readyState === ws.OPEN) ws.send(d); });
          tcp.on('error', () => ws.close(1011, 'connect failed'));
          tcp.on('close', () => { if (ws.readyState === ws.OPEN) ws.close(); });
          handlePayload(h.rest);
        } else if (h.command === 2) {
          udp = dgram.createSocket(net.isIPv6(h.host) ? 'udp6' : 'udp4');
          if (ws.readyState === ws.OPEN) ws.send(Buffer.from([h.version, 0]));
          udp.on('message', (msg) => {
            if (ws.readyState !== ws.OPEN) return;
            const len = Buffer.alloc(2);
            len.writeUInt16BE(msg.length);
            ws.send(Buffer.concat([len, msg]));
          });
          udp.on('error', () => ws.close(1011, 'udp failed'));
          handlePayload(h.rest);
        } else {
          throw new Error('unsupported command');
        }
        return;
      }
      handlePayload(chunk);
    } catch {
      ws.close(1008, 'unauthorized');
    }
  });
});

server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname !== WS_PATH && !relayByPath.has(url.pathname)) return socket.destroy();
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`listening on ${PORT}`);
});
