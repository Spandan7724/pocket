// Loaded only by pocket web --demo.
const ago = (m) => Date.now() - 60000 * m;
const folder = '/home/dev/code/webapp';
function pocket(name, state = 'running', project = true) {
  return {
    id: 'demo-' + name,
    name,
    state,
    folder: project ? folder : null,
    kind: 'named',
    cpus: 4,
    memory: 8192,
    disk: 50 * 2 ** 30,
    used: 1.6 * 2 ** 30,
    profile: 'dev',
    mode: 'proxy',
    image: 'base',
    created: ago(88),
    branch: project ? 'pocket/' + name : null,
  };
}
const pockets = [
  pocket('webapp-1'),
  pocket('api-fix'),
  pocket('netlab', 'running', false),
  pocket('docs-site', 'paused'),
  pocket('scratch', 'stopped', false),
];
const shell = (n) => ({
  name: n,
  program: 'bash',
  tail: 'dev@pocket:/work$ ',
  state: 'Idle',
  started: ago(60),
  last: ago(8),
});
const sessions = new Map([
  [
    pockets[0].id,
    [
      {
        name: 'claude',
        state: 'Working',
        tail: 'Running tests for the login route…',
        last: ago(0),
        screen:
          '❯ Add rate limiting to the login route\n\n● Updated src/middleware/ratelimit.ts\n  Updated src/routes/login.ts\n\n$ npm test -- login\n\n  ✓ limits repeated attempts\n  ✓ resets the counter after a minute\n\nRunning tests for the login route…',
      },
      {
        name: 'codex',
        state: 'Waiting',
        tail: 'Allow this command? [y/n]',
        last: ago(3),
        screen: '$ TZ=UTC npm test -- dates\n\nAllow this command? [y/n]',
      },
      {
        ...shell('shell'),
        tail: 'VITE ready · http://localhost:5173/',
        screen:
          'dev@webapp-1:/work$ npm run dev\n\nVITE ready in 312 ms\n➜ Local: http://localhost:5173/',
      },
    ],
  ],
]);
export function request({ op, id, action, name, project }) {
  if (op === 'list') return { folder, pockets: structuredClone(pockets) };
  if (op === 'create') {
    if (pockets.some((p) => p.name === name)) throw Error('That name is already in use.');
    const p = pocket(name, 'running', project);
    p.created = Date.now();
    pockets.unshift(p);
    return { id: p.id };
  }
  const p = pockets.find((p) => p.id === id);
  if (!sessions.has(id)) sessions.set(id, [shell('shell')]);
  const items = sessions.get(id);
  const web = p.name === 'webapp-1';
  switch (action) {
    case 'sessions':
      return structuredClone(items);
    case 'shell':
      items.push(shell('shell-' + (items.length + 1)));
      break;
    case 'network':
      return web
        ? [
            ['api.anthropic.com', 'Allowed'],
            ['registry.npmjs.org', 'Allowed'],
            ['cdn.jsdelivr.net', 'Denied'],
            ['github.com', 'Allowed'],
          ].map(([host, verdict], i) => ({
            host,
            verdict,
            method: 'CONNECT',
            port: 443,
            time: p.created + 100000 * (4 - i),
          }))
        : [];
    case 'ports':
      return web
        ? [
            { guest: 5173, host: 5173, process: 'node' },
            { guest: 5432, host: 15432, process: 'postgres' },
          ]
        : [];
    case 'changes':
      return {
        changes: [],
        conflicts: [],
        held: [],
        notes: [],
        diff: web
          ? 'diff --git a/src/routes/login.ts b/src/routes/login.ts\n@@ -4,3 +4,4 @@\n+import { rateLimit } from "../middleware/ratelimit";\n-router.post("/login", login);\n+router.post("/login", rateLimit(10), login);'
          : '',
      };
    default:
      p.state = {
        pause: 'paused',
        hibernate: 'hibernated',
        resume: 'running',
        start: 'running',
        stop: 'stopped',
      }[action];
  }
  return { id };
}
