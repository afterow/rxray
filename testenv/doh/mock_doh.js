// 最小 DoH(HTTP/2) mock：POST application/dns-message → 转 UDP 给 xdns 服务端 → 原样回写。
// 单条长驻 UDP socket + FIFO 配对：服务端按到达顺序逐条应答，避免每查询一条 socket 造成回包丢失。
const http2 = require('http2');
const dgram = require('dgram');
const fs = require('fs');

const PORT = Number(process.env.DOH_PORT || 8443);
const UP = Number(process.env.DNS_UDP || 39645);
const KEY = process.env.TLS_KEY || '/home/user/rxray/testenv/certs/h3.key';
const CRT = process.env.TLS_CRT || '/home/user/rxray/testenv/certs/h3.crt';

const pending = [];
const u = dgram.createSocket('udp4');

function settle(msg) {
  const now = Date.now();
  while (pending.length && pending[0].deadline < now) { try { pending.shift().stream.close(); } catch (e) {} }
  const p = pending.shift();
  if (!p) { console.log('[doh] orphan resp', msg.length); return; }
  clearTimeout(p.timer);
  console.log('[doh] resp', msg.length);
  if (p.qbuf) { fs.appendFileSync(p.qbuf, JSON.stringify({ q: p.q.toString('base64'), r: msg.toString('base64') }) + '\n'); }
  try {
    p.stream.respond({ ':status': 200, 'content-type': 'application/dns-message' });
    p.stream.end(msg);
  } catch (e) {}
}

u.on('message', settle);
u.bind(0, '127.0.0.1');

const server = http2.createSecureServer({ key: fs.readFileSync(KEY), cert: fs.readFileSync(CRT), allowHTTP1: false });

server.on('stream', (stream, headers) => {
  const path = headers[':path'] || '';
  if (path !== '/dns-query') { stream.respond({ ':status': 404 }); stream.end(); return; }
  const chunks = [];
  stream.on('data', (c) => chunks.push(c));
  stream.on('end', () => {
    const q = Buffer.concat(chunks);
    console.log('[doh] q', q.length, path);
    const entry = { stream, q, qbuf: process.env.DUMP || null, deadline: Date.now() + 3000, timer: null };
    entry.timer = setTimeout(() => {
      const i = pending.indexOf(entry);
      if (i >= 0) pending.splice(i, 1);
      try { stream.close(); } catch (e) {}
    }, 3000);
    pending.push(entry);
    u.send(q, UP, '127.0.0.1');
  });
});

server.on('error', (e) => { console.error('[doh] err', e.message); });
server.listen(PORT, '127.0.0.1', () => console.log('[doh] listening', PORT, '-> udp', UP));
