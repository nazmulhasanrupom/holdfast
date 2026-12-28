// A stand-in for Wordfence and wordpress.org, and records of the feed as it sends them.
import http from 'node:http';

export const FEED_KEY = 'smtest-feed-key-Qp47';

export function record({ id, slug, type = 'plugin', name = slug, to, from = '*', inclusive = true, fixed = [], cve = null, rating = 'High', score = 8, title, ...rest }) {
  return {
    id,
    title: title ?? `${name} <= ${to} - hole`,
    software: [
      {
        type,
        name,
        slug,
        affected_versions: { [`${from} - ${to}`]: { from_version: from, from_inclusive: true, to_version: to, to_inclusive: inclusive } },
        patched: fixed.length > 0,
        patched_versions: fixed,
      },
    ],
    informational: false,
    description: 'A long text that is not kept.',
    references: ['https://example.com/advisory', `https://www.wordfence.com/threat-intel/vulnerabilities/id/${id}`],
    cvss: { vector: 'CVSS:3.1/AV:N', score, rating },
    cve,
    copyrights: { message: 'This record contains material that is subject to copyright.', defiant: { notice: 'Copyright 2012-2026 Defiant Inc.' } },
    ...rest,
  };
}

export const feedText = (records) => JSON.stringify(Object.fromEntries(records.map((r) => [r.id, r])));

export const FEED = [
  record({ id: 'aaaa-1', slug: 'elementor-pro', name: 'Elementor Pro', to: '4.2.1', fixed: ['4.2.2'], cve: 'CVE-2026-32475', rating: 'Critical', score: 9.8 }),
  record({ id: 'aaaa-2', slug: 'contact-form', to: '2.0', fixed: ['2.1'], cve: 'CVE-2025-11111', rating: 'Medium', score: 5 }),
];

/**
 * state.mode: ok, 401, 429, 500, cut, redirect or html. core: { "6.8/en_US": checksums }.
 * plugins: { "slug/1.0": files }. Every request is noted in state.requests.
 */
export async function startRemote({ feed = FEED, core = {}, plugins = {} } = {}) {
  const state = { mode: 'ok', feed: feedText(feed), core, plugins, requests: [] };
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    state.requests.push({ path: url.pathname, query: url.search, authorization: req.headers.authorization });
    const send = (status, body, headers = {}) => res.writeHead(status, { 'content-type': 'application/json', ...headers }).end(body);
    if (url.pathname.startsWith('/feed')) {
      if (state.mode === 'redirect') return send(302, '', { location: state.to });
      if (state.mode === '401' || req.headers.authorization !== `Bearer ${FEED_KEY}`) return send(401, '{"message":"no"}');
      if (state.mode === '429') return send(429, '');
      if (state.mode === '500') return send(500, '');
      if (state.mode === 'html') return send(200, '<html>hello</html>');
      if (state.mode === 'cut') return send(200, state.feed.slice(0, state.feed.length - 40));
      return send(200, state.feed);
    }
    if (url.pathname === '/core') {
      const list = state.core[`${url.searchParams.get('version')}/${url.searchParams.get('locale')}`];
      return send(200, JSON.stringify({ checksums: list ?? false }));
    }
    const name = /^\/plugins\/(.+)\.json$/.exec(url.pathname)?.[1];
    const files = name && state.plugins[name];
    return files ? send(200, JSON.stringify({ files })) : send(404, 'Not found');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  return {
    state,
    base,
    endpoints: { feed: `${base}/feed`, core: `${base}/core`, plugins: `${base}/plugins/`, gapMs: 0 },
    stop() {
      server.closeAllConnections();
      server.close();
    },
  };
}
