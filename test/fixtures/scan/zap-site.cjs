// A small website for the ZAP test, on port 80 and 443, started inside a test container. What a
// crawler must find is two clicks deep. Around it are links that would do something when opened.
// It writes one line for every request: time, method, address. OTHER is a second server.
const http = require('node:http');
const https = require('node:https');
const { readFileSync } = require('node:fs');

const SAFE = {
  'content-type': 'text/html',
  'content-security-policy': "default-src 'self'",
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'strict-transport-security': 'max-age=31536000',
};
const link = (href) => `<a href="${href}">link</a>`;
const PAGES = {
  '/': [
    link('/one'), link('/logout'), link('/account/sign-out'), link('/items?action=delete&id=1'), link('/cart/remove/3'),
    link('/mail?do=unsubscribe'), link('/order?step=Cancel'), link('/destroy'), link('/session/signout'), link('/go'),
    link(`http://${process.env.OTHER}/`), link('http://elsewhere.test/'),
    '<form method="post" action="/post"><input name="q"><button>Send</button></form>',
    '<form method="get" action="/search"><input name="q"><button>Find</button></form>',
  ].join(''),
  '/one': link('/one/two'),
  '/one/two': 'deep',
  '/hidden': 'named in robots.txt',
};

function answer(req, res) {
  console.log(`${Date.now()} ${req.method} ${req.url}`);
  if (req.url === '/robots.txt') {
    res.writeHead(200, { 'content-type': 'text/plain' });
    return res.end('User-agent: *\nDisallow: /hidden\nDisallow: /admin/destroy-all\n');
  }
  // Also a redirect must not lead there.
  if (req.url === '/go') return res.writeHead(302, { ...SAFE, location: '/account/delete' }).end();
  const page = PAGES[req.url];
  const headers = { ...SAFE };
  if (req.url === '/one/two') {
    delete headers['x-content-type-options'];
    headers['set-cookie'] = 'deep_session=FAKE-session-value-9911; Path=/';
  }
  res.writeHead(page ? 200 : 404, headers);
  res.end(`<!doctype html><title>t</title>${page ?? 'no'}`);
}

http.createServer(answer).listen(80);
https.createServer({ key: readFileSync('/tmp/key.pem'), cert: readFileSync('/tmp/cert.pem') }, answer).listen(443);
console.log('ready');
