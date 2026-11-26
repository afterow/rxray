// 明文 HTTP/1.1 的 DoH mock（验证 http:// 明文路径），把查询转发到 39645 的 xdns 服务端。
const http = require('http');
const dgram = require('dgram');
const PORT = Number(process.env.DOH_PORT || 8445);
const UP = Number(process.env.DNS_UDP || 39645);
const pending = [];
const u = dgram.createSocket('udp4');
u.on('message', (msg) => {
  const p = pending.shift();
  if (!p) { console.log('[dohh] orphan resp', msg.length); return; }
  console.log('[dohh] resp', msg.length);
  try { p.res.writeHead(200, { 'content-type': 'application/dns-message' }); p.res.end(msg); } catch (e) {}
});
u.bind(0, '127.0.0.1');
let conns = 0;
const server = http.createServer((req, res) => {
  if (req.url !== '/dns-query') { res.writeHead(404); res.end(); return; }
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const q = Buffer.concat(chunks);
    console.log('[dohh] q', q.length, req.httpVersion);
    pending.push({ res });
    u.send(q, UP, '127.0.0.1');
  });
});
server.on('connection', () => console.log('[dohh] conn', ++conns));
server.on('error', (e) => console.error('[dohh] err', e.message));
server.listen(PORT, '127.0.0.1', () => console.log('[dohh] listening', PORT, '-> udp', UP));
