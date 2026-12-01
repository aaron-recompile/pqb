// pqb relay: lets a browser wallet (any web origin, "null" included) call
// the vast.ai API, which only admits its own web origin. It adds CORS headers and nothing else.
//
// - Forwards ONLY the vast.ai endpoints pqb uses (ALLOW below), only to console.vast.ai.
// - Passes the caller's Authorization header through; never stores or logs it.
// - Stateless: no KV, no logs, no dependencies. Deploy it on YOUR Cloudflare account: your vast.ai
//   key passes through it, so it must be yours.
const UPSTREAM = 'https://console.vast.ai/api/v0';
// vast.ai moved the account listing to v1 (v0's answers HTTP 410 on more and more accounts)
const UPSTREAM_V1 = 'https://console.vast.ai/api/v1';
const ALLOW = [
  ['GET', /^\/users\/current\/$/],             // credit
  ['POST', /^\/bundles\/$/],                   // offers
  ['PUT', /^\/asks\/\d+\/$/],                  // rent
  ['GET', /^\/instances\/$/],                  // list (v0, retired on some accounts)
  ['GET', /^\/v1\/instances\/$/],              // list (v1)
  ['GET', /^\/instances\/\d+\/$/],             // one
  ['PUT', /^\/instances\/\d+\/$/],             // label: the fleet's heartbeat and STOP
  ['PUT', /^\/instances\/request_logs\/\d+\/$/], // logs: where a box's hits come back
  ['DELETE', /^\/instances\/\d+\/$/],          // destroy
];
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type',
  'Access-Control-Max-Age': '86400',
};

export default {
  async fetch(request) {
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    const url = new URL(request.url);
    if (!ALLOW.some(([m, re]) => m === request.method && re.test(url.pathname)))
      return new Response('not relayed', { status: 404, headers: CORS });
    const auth = request.headers.get('Authorization');
    if (!auth) return new Response('Authorization header required', { status: 401, headers: CORS });
    const target = url.pathname.startsWith('/v1/')
      ? UPSTREAM_V1 + url.pathname.slice(3) : UPSTREAM + url.pathname;
    const up = await fetch(target + url.search, {
      method: request.method,
      headers: { Authorization: auth, 'Content-Type': 'application/json', Accept: 'application/json' },
      body: ['POST', 'PUT', 'DELETE'].includes(request.method) ? await request.text() : undefined,
    });
    return new Response(up.body, {
      status: up.status,
      headers: { ...CORS, 'Content-Type': up.headers.get('Content-Type') || 'application/json' },
    });
  },
};
