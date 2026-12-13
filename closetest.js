// closetest.js — verify POST /api/session/close actually terminates the agent
// and that the session does not come back on the next polls.
//   node closetest.js [baseUrl] [agentId] [password]
const http = require('http');

const BASE = (process.argv[2] || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const ID = process.argv[3] || 't1';
const PW = process.argv[4] || 'ykmansot';
const u = new URL(BASE);

function rq(method, path, body, cookie) {
  return new Promise((resolve, reject) => {
    const headers = { 'ngrok-skip-browser-warning': 'true' };
    if (cookie) headers.Cookie = cookie;
    let payload = null;
    if (body != null) {
      payload = Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
      headers['Content-Type'] = typeof body === 'string' ? 'application/x-www-form-urlencoded' : 'application/json';
      headers['Content-Length'] = payload.length;
    }
    const r = http.request({ host: u.hostname, port: u.port || 80, path, method, headers }, (res) => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() }));
    });
    r.on('error', reject);
    if (payload) r.write(payload);
    r.end();
  });
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

(async () => {
  const login = await rq('POST', '/login', 'pw=' + encodeURIComponent(PW));
  const cookie = ((login.headers['set-cookie'] || [])[0] || '').split(';')[0];
  const list = async () => JSON.parse((await rq('GET', '/api/sessions', null, cookie)).body).sessions.map(s => s.id);
  console.log('before:', await list());
  const c = await rq('POST', '/api/session/close', { session: ID, kill: true }, cookie);
  console.log('close:', c.status, c.body);
  for (const t of [500, 2000, 8000, 20000]) {
    await sleep(t);
    const ids = await list();
    console.log('after +' + t + 'ms:', ids, ids.includes(ID) ? 'STILL LISTED' : 'gone');
  }
})().catch(e => { console.error('FATAL', e.message); process.exit(2); });
