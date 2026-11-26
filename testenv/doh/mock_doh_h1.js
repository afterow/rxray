// 只支持 HTTP/1.1 的 DoH mock（ALPN 只声明 http/1.1），用于验证客户端回落路径。
const https = require('https');
const dgram = require('dgram');
const fs = require('fs');
const PORT = Number(process.env.DOH_PORT || 8444);
const UP = Number(process.env.DNS_UDP || 39645);
const KEY = process.env.TLS_KEY || '/home/user/rxray/testenv/certs/h3.key';
const CRT = process.env.TLS_CRT || '/home/user/rxray/testenv/certs/h3.crt';
const pending = [];
const u = dgram.createSocket('udp4');
u.on('message', (msg) => {
  const now = Date.now();
  while (pending.length && pending[0].deadline < now) pending.shift();
  const p = pending.shift();
  if (!p) { console.log('[doh1] orphan resp', msg.length); return; }
  console.log('[doh1] resp', msg.length);
  try { p.res.writeHead(200, { 'content-type': 'application/dns-message' }); p.res.end(msg); } catch (e) {}
});
u.bind(0, '127.0.0.1');
const server = https.createServer({ key: fs.readFileSync(KEY), cert: fs.readFileSync(CRT), ALPNProtocols: ['http/1.1'] }, (req, res) => {
  if (req.url !== '/dns-query') { res.writeHead(404); res.end(); return; }
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const q = Buffer.concat(chunks);
    console.log('[doh1] q', q.length, req.httpVersion);
    pending.push({ res, deadline: Date.now() + 3000 });
    u.send(q, UP, '127.0.0.1');
  });
});
let conns = 0;
server.on('secureConnection', () => console.log('[doh1] conn', ++conns));
server.on('error', (e) => console.error('[doh1] err', e.message));
server.listen(PORT, '127.0.0.1', () => console.log('[doh1] listening', PORT, '-> udp', UP));
