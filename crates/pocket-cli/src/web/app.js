const $ = (s) => document.querySelector(s);
const paths = {
  menu: 'M3 6h18M3 12h18M3 18h18',
  plus: 'M12 5v14M5 12h14',
  search: 'M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 1 1 15 0ZM16 16l5 5',
  refresh: 'M20 11a8 8 0 1 0-2 6M20 4v7h-7',
  moon: 'M21 13A9 9 0 0 1 11 3a9 9 0 1 0 10 10Z',
  sun: 'M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0ZM12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5',
  cube: 'm12 2 9 5v10l-9 5-9-5V7l9-5Zm0 10L3 7m9 5 9-5m-9 5v10M7.5 4.5l9 5',
  pause: 'M8 5v14M16 5v14',
  play: 'M6 4v16l13-8Z',
  stop: 'M5 5h14v14H5z',
  more: 'M5 12h.5M12 12h.5M19 12h.5',
  cpu: 'M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3m-6 14v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3',
  ram: 'M2 6h20v11H2Z M6 10v3m4-3v3m4-3v3m4-3v3M5 17v2m5-2v2m4-2v2m5-2v2',
  disk: 'M3 13h18l-3-9H6l-3 9v7h18v-7M7 16.5h.1m4 0h.1',
  sessions: 'M3 4h18v16H3Z M7 8l4 4-4 4m6 0h4',
  changes: 'M5 3h10l4 4v14H5ZM14 3v5h5M9 12h6m-6 4h4',
  network: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM2 12h20M12 2q-9 10 0 20 9-10 0-20',
  ports: 'M4 8h16v4a7 7 0 0 1-7 7h-2a7 7 0 0 1-7-7ZM8 3v5m8-5v5m-4 11v3',
  details: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM12 11v6m0-10v.2',
  copy: 'M9 9h12v12H9ZM15 6V3H3v12h3',
  eye: 'M2 12Q12-4 22 12 12 28 2 12ZM15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0Z',
  close: 'M6 6l12 12M6 18 18 6',
  term: 'm5 6 6 6-6 6m8 0h6',
};
function icon(name, size = 17) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  const path = document.createElementNS(svg.namespaceURI, 'path');
  for (const [k, v] of Object.entries({
    viewBox: '0 0 24 24',
    width: size,
    height: size,
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': name === 'more' ? 3 : 1.7,
    'stroke-linecap': 'round',
    'stroke-linejoin': 'round',
    'aria-hidden': true,
  }))
    svg.setAttribute(k, v);
  path.setAttribute('d', paths[name]);
  svg.append(path);
  return svg;
}
// Untrusted VM strings are only ever inserted as text.
function el(tag, cls, ...children) {
  const node = document.createElement(tag);
  node.className = cls;
  node.append(...children.filter((x) => x != null));
  return node;
}
const div = (cls, ...kids) => el('div', cls, ...kids);
const span = (cls, ...kids) => el('span', cls, ...kids);
const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
function button(label, glyph, action, cls = 'outline', fn) {
  const b = el('button', cls, glyph ? icon(glyph) : null, cls.includes('icon') ? null : label);
  b.type = 'button';
  b.dataset.do = action;
  if (cls.includes('icon')) {
    b.title = label;
    b.setAttribute('aria-label', label);
  }
  if (fn) b.onclick = fn;
  return b;
}
for (const node of document.querySelectorAll('[data-icon]')) node.prepend(icon(node.dataset.icon));
function theme(mode) {
  sessionStorage.setItem('theme', mode);
  document.documentElement.dataset.theme = mode;
  $('[data-do=theme]').replaceChildren(icon(mode === 'dark' ? 'sun' : 'moon', 19));
}
theme(
  sessionStorage.getItem('theme') ||
    (matchMedia('(prefers-color-scheme:dark)').matches ? 'dark' : 'light'),
);
const key = location.hash.slice(1) || sessionStorage.getItem('key');
history.replaceState(null, '', '/');
if (key) sessionStorage.setItem('key', key);
let demo,
  firstDemo = true,
  pockets = [],
  folder,
  selected,
  tab = 'sessions',
  view,
  watch,
  refreshing = false,
  busy = false,
  toastTimer;
const current = () => pockets.find((p) => p.id === selected);
const tabs = ['sessions', 'changes', 'network', 'ports', 'details'];
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const dot = (state) => span('dot ' + state);
const date = (ms) => (ms ? new Date(ms).toLocaleString() : '—');
function age(ms) {
  const seconds = Math.max(0, (Date.now() - ms) / 1000);
  return seconds < 60
    ? 'Just now'
    : seconds < 3600
      ? Math.floor(seconds / 60) + 'm ago'
      : seconds < 86400
        ? Math.floor(seconds / 3600) + 'h ago'
        : Math.floor(seconds / 86400) + 'd ago';
}
function size(bytes) {
  const gb = bytes / 2 ** 30;
  return gb >= 1 ? Number(gb.toFixed(1)) + ' GB' : Math.round(bytes / 2 ** 20) + ' MB';
}
function toast(msg) {
  clearTimeout(toastTimer);
  $('#toast').textContent = msg;
  $('#toast').hidden = false;
  toastTimer = setTimeout(() => ($('#toast').hidden = true), 3000);
}
async function post(data, signal) {
  const r = await fetch('/api', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Pocket-Key': key || '' },
    body: JSON.stringify(data),
    signal,
    redirect: 'error',
  });
  if (!r.ok)
    throw Error(
      r.status === 403
        ? 'Open the private URL printed by pocket web.'
        : 'Dashboard request failed. Refresh and try again.',
    );
  return r;
}
async function api(data) {
  if (demo) return demo(data);
  const v = await (await post(data)).json();
  if (v.demo) {
    demo = (await import('./demo.js')).request;
    return demo(data);
  }
  if (v.error) throw Error([v.error, v.hint].filter(Boolean).join(' '));
  return v;
}
function empty(glyph, title, body) {
  return div('empty', div('glyph', icon(glyph, 23)), el('h2', '', title), el('p', '', body));
}
function intro() {
  const art = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  art.setAttribute('viewBox', '0 0 136 112');
  art.setAttribute('width', '136');
  art.setAttribute('aria-hidden', 'true');
  for (const [d, fill, stroke] of [
    ['M10 72 68 42l58 30-58 30Z', 'var(--rail)', 'var(--line)'],
    ['M30 30 68 10l38 20v43L68 93 30 73Z', 'var(--bg)', 'var(--ink)'],
    ['M30 30 68 50l38-20v43L68 93 30 73Z', 'var(--active)', 'var(--ink)'],
    ['M68 50v43M49 20l38 20', 'none', 'var(--ink)'],
    ['M43 49v13q0 4 4 6l7 4 7-3V58Z', 'var(--pink)', 'var(--pink)'],
    ['M16 22h10m-5-5v10m91 21h14m-7-7v14', 'none', 'var(--pink)'],
  ]) {
    const p = document.createElementNS(art.namespaceURI, 'path');
    p.setAttribute('d', d);
    p.setAttribute('fill', fill);
    p.setAttribute('stroke', stroke);
    p.setAttribute('stroke-width', '2');
    p.setAttribute('stroke-linejoin', 'round');
    art.append(p);
  }
  return div(
    'empty welcome',
    art,
    el('h1', '', 'Create your first pocket'),
    el('p', '', 'Start a local Linux VM with a copy of your project or an empty workspace.'),
    button('New pocket', 'plus', 'create', 'primary'),
  );
}
function renderList() {
  const q = $('#filter').value.trim().toLowerCase();
  const list = $('#list');
  const nodes = [];
  for (const [label, running] of [
    ['Running', true],
    ['Inactive', false],
  ]) {
    const rows = pockets.filter(
      (p) => (p.state === 'running') === running && p.name.toLowerCase().includes(q),
    );
    if (!rows.length) continue;
    nodes.push(div('group', label, span('', rows.length)));
    for (const p of rows) {
      const b = button('', 'cube', 'select', '', () => select(p.id));
      b.append(span('ell', p.name), dot(p.state));
      b.title = p.name + ' · ' + cap(p.state);
      b.setAttribute('aria-current', p.id === selected);
      b.setAttribute('aria-label', b.title);
      nodes.push(b);
    }
  }
  if (!nodes.length && q) nodes.push(div('group', 'No matching pockets'));
  list.replaceChildren(...nodes);
}
function renderHeader() {
  const p = current(),
    nav = $('#tabs');
  if (!p) {
    $('#overview').replaceChildren(intro());
    nav.replaceChildren();
    $('#panel').replaceChildren();
    return;
  }
  const badge = span('badge ' + p.state, dot(p.state), cap(p.state));
  const heading = div(
    '',
    div('title', el('h1', '', p.name), badge),
    div('folder', p.folder || 'No project folder'),
  );
  const buttons = div('actions');
  if (!p.leased) {
    if (p.state === 'running') {
      const menu = div(
        'pop',
        button('Hibernate', 'moon', 'hibernate', ''),
        button('Stop pocket', 'stop', 'stop', 'danger'),
      );
      menu.hidden = true;
      const more = button('More actions', 'more', 'more', 'icon outline');
      more.setAttribute('aria-expanded', 'false');
      buttons.append(button('Pause', 'pause', 'pause'), more, menu);
    } else if (['paused', 'hibernated', 'stopped'].includes(p.state)) {
      const op = p.state === 'stopped' ? 'start' : 'resume';
      buttons.append(button(cap(op), 'play', op));
    }
  }
  const stats = div(
    'stats',
    span('stat', icon('cpu'), p.cpus + ' vCPU'),
    span('stat', icon('ram'), size(p.memory * 2 ** 20) + ' RAM'),
    span('stat', icon('disk'), size(p.disk) + ' disk'),
    span(
      'stat',
      icon('network'),
      p.mode === 'full' ? 'Unfiltered network' : cap(p.profile) + ' network',
    ),
  );
  $('#overview').replaceChildren(div('toolbar', heading, buttons), stats);
  nav.replaceChildren(
    ...tabs.map((id) => {
      const b = button(cap(id), id, 'tab', '', () => {
        if (tab !== id) {
          tab = id;
          select(p.id, false);
        }
      });
      b.setAttribute('aria-current', id === tab);
      return b;
    }),
  );
  nav.querySelector('[aria-current=true]').scrollIntoView({ block: 'nearest', inline: 'nearest' });
}
function select(id, reset = true) {
  closeWatch();
  selected = id;
  if (reset) tab = 'sessions';
  view = null;
  document.body.classList.remove('open');
  renderList();
  renderHeader();
  load(true);
}
function connection(status, ok) {
  $('#connection').replaceChildren(dot(ok ? 'ok' : 'broken'), status);
}
async function refresh(force = false) {
  if (refreshing && !force) return;
  const version = ++refreshVersion;
  refreshing = true;
  try {
    const result = await api({ op: 'list' });
    if (version !== refreshVersion) return;
    folder = result.folder;
    $('#banner').hidden = true;
    connection(demo ? 'Demo · sample data' : 'Local daemon', true);
    $('[data-do=create]').disabled = busy;
    const previous = current(),
      changed = !same(pockets, result.pockets);
    pockets = result.pockets;
    if (changed) renderList();
    document.body.classList.toggle('no-pockets', pockets.length === 0);
    if (!current()) {
      if (!pockets.length && $('.welcome')) return;
      select(pockets.find((p) => p.state === 'running')?.id || pockets[0]?.id);
    } else if (!previous || previous.state !== current().state) {
      select(current().id, false);
    } else if (force || ['network', 'sessions', 'ports', 'details'].includes(tab)) await load(force);
  } catch (e) {
    if (version !== refreshVersion) return;
    connection('Disconnected', false);
    $('#banner').textContent =
      e.message === 'Failed to fetch' ? 'Connection lost. Check that pocket web is running.' : e.message;
    $('#banner').hidden = false;
  } finally {
    if (version === refreshVersion) refreshing = false;
  }
}
function heading(label, action) {
  return div('toolbar panel-title', el('h2', '', label), action);
}
function table(labels, rows) {
  const t = el(
    'table',
    '',
    el('thead', '', el('tr', '', ...labels.map((l) => el('th', '', l)))),
    el('tbody', '', ...rows.map((row) => el('tr', '', ...row.map((v) => el('td', '', v))))),
  );
  return div('table', t);
}
function copyButton(text, label) {
  return button(label, 'copy', 'copy', 'icon', async () => {
    try {
      await navigator.clipboard.writeText(text);
      toast('Copied ' + text);
    } catch {
      showDialog('Copy manually', div('command', el('code', '', text)));
    }
  });
}
function command(text) {
  return div('command', el('code', '', text), copyButton(text, 'Copy command'));
}
function details(p) {
  const nodes = [heading('Pocket details')];
  if (p.pending?.length) nodes.push(div('notice', 'After restart · ' + p.pending.join(', ')));
  nodes.push(
    table(
      ['Property', 'Value'],
      [
        ['ID', p.id],
        ['Created', date(p.created)],
        ['Type', p.kind],
        ['Image', p.image],
        ['Folder', p.folder || 'None'],
        ['Branch', p.branch || 'None'],
        ['Disk allocation', size(p.used) + ' of ' + size(p.disk)],
        ['Network', p.profile + ' · ' + (p.mode || 'proxy')],
      ],
    ),
  );
  return nodes;
}
function changes(p, r) {
  const rows = [heading('Changes', button('Reload', 'refresh', 'refresh'))];
  for (const note of r.notes) rows.push(div('notice', note));
  for (const [path, why] of r.held) rows.push(div('notice', path + ' · ' + why));
  for (const c of [...r.changes, ...r.conflicts]) {
    if (c.runs || c.why) rows.push(div('notice', [c.path, c.why, c.runs].filter(Boolean).join(' · ')));
  }
  if (!r.diff && !r.changes.length && !r.conflicts.length)
    rows.push(empty('changes', 'No changes', 'The project copy matches your folder.'));
  else {
    if (r.diff) {
      const pre = el('pre', 'diff');
      // Bound DOM size even when a guest produces a huge single-file diff.
      const lines = r.diff.slice(0, 500000).split('\n');
      for (const l of lines.slice(0, 3000))
        pre.append(
          div(
            l.startsWith('+') ? 'add' : l.startsWith('-') ? 'del' : l.startsWith('@@') ? 'hunk' : '',
            l || ' ',
          ),
        );
      rows.push(pre);
      if (lines.length > 3000 || r.diff.length > 500000)
        rows.push(
          div(
            'notice',
            'Preview truncated. Review the full diff in the terminal.',
            command('pocket diff ' + p.name),
          ),
        );
    } else
      rows.push(
        table(
          ['Path', 'Change'],
          r.changes.map((c) => [c.path, String(c.status)]),
        ),
      );
    rows.push(
      el('p', '', 'Review and apply changes in your terminal.'),
      command('pocket apply ' + p.name),
    );
  }
  return rows;
}
function sessions(p, items) {
  const title = heading(
    items.length === 1 ? '1 session' : items.length + ' sessions',
    p.leased ? null : button('New shell', 'plus', 'shell'),
  );
  if (watch && !items.some((s) => s.name === watch.name)) closeWatch();
  if (!items.length)
    return [title, empty('sessions', 'No sessions', 'Open a shell to start working in this pocket.')];
  const box = div('rows');
  for (const s of items) {
    const status = s.state.toLowerCase();
    const label = s.state === 'Waiting' ? 'Needs input' : s.state;
    const buttons = div('flex buttons');
    const preview = button('Watch ' + s.name, 'eye', 'watch', 'icon', () => toggleWatch(p, s));
    preview.setAttribute('aria-expanded', watch?.name === s.name);
    if (status !== 'exited') {
      buttons.append(preview);
      if (/^[A-Za-z0-9_][A-Za-z0-9_.-]*$/.test(s.name) && /^[a-z0-9-]+$/.test(p.name)) {
        buttons.append(
          copyButton('pocket attach ' + p.name + ':' + s.name, 'Copy attach command for ' + s.name),
        );
      }
    }
    const text = s.tail || s.program || 'No output yet';
    const meta = div('ell', div('name ell', s.name), div('tail ell', text));
    meta.title = text;
    const time = div('time', age(s.last || s.started));
    time.dataset.ms = s.last || s.started;
    time.title = 'Last output · ' + date(s.last || s.started);
    const row = div(
      'row',
      div('flex', div('glyph', icon('term', 20)), meta),
      span('state ' + status, dot(status), label),
      time,
      buttons,
    );
    const block = div('session', row);
    if (watch?.name === s.name && status !== 'exited') block.append(watch.node);
    else if (watch?.name === s.name) closeWatch();
    box.append(block);
  }
  return [title, box];
}
function renderPanel(p, data) {
  const panel = $('#panel');
  if (tab === 'sessions') panel.replaceChildren(...sessions(p, data));
  if (tab === 'changes') panel.replaceChildren(...changes(p, data));
  if (tab === 'network')
    panel.replaceChildren(
      heading('Recent connections'),
      data.length
        ? table(
            ['Destination', 'Method', 'Verdict', 'Time'],
            data.map((e) => [
              e.host + ':' + e.port,
              e.method.toUpperCase(),
              span(e.verdict.toLowerCase(), e.verdict),
              date(e.time),
            ]),
          )
        : empty(
            'network',
            'No connections logged',
            p.mode === 'full'
              ? 'Unfiltered traffic is not logged.'
              : 'Recent network requests will appear here.',
          ),
    );
  if (tab === 'ports')
    panel.replaceChildren(
      heading('Forwarded ports'),
      data.length
        ? table(
            ['Process', 'Guest', 'Local address', ''],
            data.map((e) => [
              e.process || 'Unknown',
              e.guest,
              '127.0.0.1:' + e.host,
              copyButton('http://127.0.0.1:' + e.host, 'Copy address for port ' + e.host),
            ]),
          )
        : empty(
            'ports',
            'No forwarded ports',
            'Services listening inside this pocket will appear here.',
          ),
    );
}
let requestId = 0,
  refreshVersion = 0;
async function load(force = false) {
  const p = current(),
    panel = $('#panel'),
    seq = ++requestId;
  if (!p) return;
  if (tab === 'details') {
    panel.replaceChildren(...details(p));
    return;
  }
  if (tab !== 'network' && p.state !== 'running') {
    panel.replaceChildren(
      empty('cube', 'Pocket ' + p.state, 'This view is available when the pocket is running.'),
    );
    return;
  }
  if (tab === 'changes' && !p.folder) {
    panel.replaceChildren(
      empty('changes', 'No project folder', 'This pocket started without a copy of a host folder.'),
    );
    return;
  }
  if (view === null) panel.replaceChildren(el('p', '', 'Loading…'));
  try {
    const data = await api({ op: 'pocket', id: p.id, action: tab });
    if (seq !== requestId) return;
    if (force || !same(data, view)) {
      view = data;
      renderPanel(p, data);
    } else if (tab === 'sessions') {
      for (const time of panel.querySelectorAll('.time'))
        time.textContent = age(Number(time.dataset.ms));
    }
    if (demo && firstDemo && tab === 'sessions' && data[0]?.screen) {
      firstDemo = false;
      toggleWatch(p, data[0]);
    }
  } catch (e) {
    if (seq !== requestId) return;
    view = null;
    closeWatch();
    panel.replaceChildren(div('notice', e.message), button('Retry', 'refresh', 'refresh'));
  }
}
function closeWatch() {
  watch?.controller.abort();
  watch?.node.remove();
  watch = null;
}
async function toggleWatch(p, s) {
  const closing = watch?.name === s.name;
  closeWatch();
  if (closing) {
    renderPanel(p, view);
    return;
  }
  const pre = el('pre', '', 'Waiting for output…');
  const header = el(
    'header',
    '',
    icon('term'),
    span('ell', s.name + ' · read only'),
    button('Close viewer', 'close', 'watch', 'icon', () => toggleWatch(p, s)),
  );
  const controller = new AbortController();
  watch = { name: s.name, node: div('console', header, pre), controller };
  renderPanel(p, view);
  if (demo) {
    pre.textContent = s.screen || s.tail;
    return;
  }
  try {
    const response = await post({ op: 'watch', id: p.id, session: s.name }, controller.signal);
    if (!response.headers.get('content-type').includes('ndjson'))
      throw Error((await response.json()).error);
    const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
    let pending = '';
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      const lines = (pending + value).split('\n');
      pending = lines.pop();
      for (const line of lines) if (line) pre.textContent = JSON.parse(line);
    }
    pre.textContent += '\nPreview ended. Close and reopen to reconnect.';
  } catch (e) {
    if (!controller.signal.aborted) pre.textContent = e.message;
  }
}
const dialog = $('dialog'),
  form = $('form');
function showDialog(title, body, submit, run) {
  const cancel = button(submit ? 'Cancel' : 'Close', null, 'cancel', 'outline', () => dialog.close());
  const error = div('notice');
  error.hidden = true;
  const go = button(submit, null, 'submit', 'primary');
  go.type = 'submit';
  dialog.setAttribute('aria-label', title);
  form.replaceChildren(
    el('h2', '', title),
    body,
    error,
    div('flex buttons', cancel, submit ? go : null),
  );
  form.onsubmit = async (e) => {
    e.preventDefault();
    if (!run || go.disabled) return;
    go.disabled = cancel.disabled = true;
    go.textContent = 'Working…';
    error.hidden = true;
    try {
      await run();
      dialog.close();
    } catch (err) {
      error.textContent = err.message;
      error.hidden = false;
    } finally {
      go.disabled = cancel.disabled = false;
      go.textContent = submit;
    }
  };
  dialog.oncancel = (e) => {
    if (go.disabled) e.preventDefault();
  };
  dialog.showModal();
}
async function mutate(data, msg) {
  if (busy) throw Error('Wait for the current action to finish.');
  busy = true;
  $('#banner').hidden = true;
  try {
    const v = await api(data);
    if (data.op === 'create') {
      requestId++;
      selected = v.id;
      tab = 'sessions';
      $('#filter').value = '';
      closeWatch();
      view = null;
    }

    toast(msg);
    await refresh(true);
  } finally {
    busy = false;
    $('[data-do=create]').disabled = false;
  }
}
function create() {
  document.body.classList.remove('open');
  const name = el('input', '');
  name.required = true;
  name.maxLength = 40;
  name.pattern = '[a-z0-9](?:[a-z0-9\\-]*[a-z0-9])?';
  name.placeholder = 'e.g. api-tests';
  name.autocomplete = 'off';
  name.title = 'Use lowercase letters, numbers and interior hyphens.';
  const copy = el('input', '');
  copy.type = 'checkbox';
  const text = el('p', '', 'Uses your Pocket defaults, including configured logins.');
  const content = div('', text, el('label', '', 'Name', name));
  if (folder)
    content.append(
      el(
        'label',
        'flex',
        copy,
        div(
          '',
          'Copy the launch folder',
          div('folder', folder),
          el('p', '', 'Project settings and setup commands will apply.'),
        ),
      ),
    );
  else content.append(el('p', '', 'Starts empty. Run pocket web from a project to copy its files.'));
  showDialog('New pocket', content, 'Create pocket', () =>
    mutate({ op: 'create', name: name.value, project: copy.checked }, 'Pocket created'),
  );
  name.focus();
}
const operations = {
  stop: ['Stop', 'Ends all running sessions. Files on the VM disk are kept.'],
  hibernate: ['Hibernate', 'Saves memory to disk and suspends the pocket until it wakes.'],
  pause: ['Pause'],
  resume: ['Resume'],
  start: ['Start'],
  shell: ['New shell'],
};
document.addEventListener('click', async (e) => {
  const b = e.target.closest('button'),
    op = b?.dataset.do;
  const menu = $('.pop');
  if (menu) {
    menu.hidden = op === 'more' ? !menu.hidden : true;
    $('[data-do=more]').setAttribute('aria-expanded', !menu.hidden);
  }
  if (!op) return;
  if (op === 'sidebar') {
    document.body.classList.toggle('open');
    if (document.body.classList.contains('open')) $('aside button').focus();
    else $('#mobile button').focus();
  }
  if (op === 'theme') theme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
  if (op === 'create') create();
  if (op === 'refresh') {
    b.disabled = true;
    try {
      await refresh(true);
    } finally {
      b.disabled = false;
    }
    return;
  }
  if (!Object.hasOwn(operations, op)) return;
  const p = current(),
    [label, question] = operations[op];
  const run = () =>
    mutate(
      { op: 'pocket', id: p.id, action: op },
      op === 'shell' ? 'Shell created' : p.name + ' updated',
    );
  if (question) {
    showDialog(label + ' ' + p.name + '?', el('p', '', question), label, run);
    return;
  }
  b.disabled = true;
  try {
    await run();
  } catch (err) {
    showDialog('Action failed', el('p', '', err.message));
  } finally {
    b.disabled = false;
  }
});
$('#filter').oninput = renderList;
document.addEventListener('keydown', (e) => {
  if (dialog.open) return;
  if (e.key === 'Escape') {
    document.body.classList.remove('open');
    if ($('.pop')) {
      $('.pop').hidden = true;
      $('[data-do=more]').setAttribute('aria-expanded', 'false');
    }
    if (e.target === $('#filter')) {
      $('#filter').value = '';
      renderList();
      $('#filter').blur();
    } else if (watch) {
      closeWatch();
      renderPanel(current(), view);
    }
  }
  if (pockets.length && e.key === '/' && e.target.tagName !== 'INPUT' && !e.ctrlKey && !e.metaKey) {
    e.preventDefault();
    if (matchMedia('(max-width:760px)').matches) document.body.classList.add('open');
    $('#filter').focus();
  }
  if (e.key === 'Enter' && e.target === $('#filter')) $('#list button')?.click();
});
document.addEventListener('visibilitychange', () => {
  if (document.hidden && watch) {
    closeWatch();
    renderPanel(current(), view);
  }
  if (!document.hidden) refresh(true);
});
refresh();
setInterval(() => {
  if (!document.hidden && !busy) refresh();
}, 4000);
