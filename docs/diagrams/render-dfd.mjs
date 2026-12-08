import { writeFileSync } from 'node:fs';

const width = 1520;
const height = 1200;
const rowTop = 232;
const rowHeight = 127;
const actors = { player: 'Player', author: 'Challenge author', admin: 'Administrator' };
const stores = {
  D1: ['Users', 'Password hashes, roles'],
  D2: ['Teams and members', 'Invite codes, membership'],
  D3: ['Challenges', 'Flag hashes, hints, publish state'],
  D4: ['Submissions and solves', 'Submitted flags, points'],
  D5: ['Announcements', 'Titles and bodies'],
  D6: ['Challenge files', 'instance/uploads'],
};

const processes = [
  {
    id: 'P1', title: 'Authentication & session', routes: ['/register    /login    /logout'],
    browser: [['player', '1 · Credentials'], ['player', '23 · Session cookie', 'return', 'supp']],
    data: [['D1', '2 · User lookup and hash check']],
  },
  {
    id: 'P2', title: 'Profile & teams', routes: ['/profile    /team/*'],
    browser: [['player', '3 · Email and invite code']],
    data: [['D2', '4 · Team membership'], ['D1', '16 · Profile update', null, 'supp']],
  },
  {
    id: 'P3', title: 'Browse & search', routes: ['/dashboard  /competition  /challenge', '/search     /leaderboard'],
    browser: [['player', '5 · Browse and search requests']],
    data: [['D3', '6 · Challenge rows'], ['D4', '7 · Scores'], ['D5', '17 · Read announcements', null, 'supp']],
  },
  {
    id: 'P4', title: 'Flag submission & scoring', routes: ['/submit/<id>'],
    browser: [['player', '8 · Flag guess']],
    data: [['D3', '9 · Flag hash check'], ['D4', '10 · Submission and solve']],
  },
  {
    id: 'P5', title: 'Content management', routes: ['/manage  /manage/new', '/manage/announcement'],
    note: 'Author and administrator only',
    browser: [['author', '11a · Challenge, flag, file, announcement'], ['admin', '11b · Challenge, flag, file, announcement']],
    data: [['D6', '12 · Save upload'], ['D3', '18 · Write challenge', null, 'supp'], ['D5', '19 · Write announcement', null, 'supp']],
  },
  {
    id: 'P6', title: 'File delivery', routes: ['/challenge-file/<name>'],
    browser: [['player', '13 · Filename']],
    data: [['D6', '14 · File bytes', 'return']],
  },
  {
    id: 'P7', title: 'JSON API', routes: ['/api/me     /api/challenge/<id>', '/api/team/<id>/activity'],
    note: 'Object-level checks on each request',
    browser: [['player', '15 · API requests']],
    data: [['D1', '20 · Read user data', null, 'supp'], ['D3', '21 · Read challenge data', null, 'supp'], ['D4', '22 · Read submission data', null, 'supp']],
  },
];

const c = {
  background: '#f5f5ef', ink: '#132c32', muted: '#455960', teal: '#0a625c',
  line: '#397770', subtle: '#62777d', app: '#ecf5f1', appBorder: '#529085',
  data: '#f9f0e4', dataBorder: '#a16a45', clay: '#794727', paper: '#ffffff',
};

const escape = (s) => s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
const text = (x, y, value, className, rest = '') =>
  '<text x="' + x + '" y="' + y + '" class="' + className + '" ' + rest + '>' + escape(value) + '</text>';
const rect = (x, y, w, h, className, radius = 11) =>
  '<rect x="' + x + '" y="' + y + '" width="' + w + '" height="' + h + '" rx="' + radius + '" class="' + className + '"/>';
const rule = (y) => '<path d="M 42 ' + y + ' H 1478" class="rule"/>';

function flow(x1, x2, y, label, direction, leftNode, rightNode, supp) {
  const primary = !supp;
  const backwards = direction === 'return';
  const start = backwards ? x2 : x1;
  const end = backwards ? x1 : x2;
  const style = primary ? 'numbered' : 'supplemental';
  const from = backwards ? rightNode : leftNode;
  const to = backwards ? leftNode : rightNode;
  return '<g data-from="' + from + '" data-to="' + to + '" data-flow="' + escape(label) + '">' +
    '<path d="M ' + start + ' ' + y + ' H ' + end + '" class="' + style + '" marker-end="url(#' + style + '-arrow)"/>' +
    text((x1 + x2) / 2, y - 7, label, primary ? 'flow-label' : 'flow-label detail',
      label.length > 36 ? 'text-anchor="middle" style="font-size:11.5px"' : 'text-anchor="middle"') +
    '</g>';
}

function actor(key, y, boxHeight) {
  return '<g data-actor="' + key + '">' + rect(48, y - boxHeight / 2, 186, boxHeight, 'actor-card') +
    text(141, y + 5, actors[key], 'actor-name', 'text-anchor="middle"') + '</g>';
}

function store(id, y, compact) {
  const [name, detail] = stores[id];
  const h = compact ? 33 : 49;
  const baseline = compact ? y - 1 : y - 2;
  return '<g data-store="' + id + '">' + rect(1220, y - h / 2, 251, h, 'store-card', 7) +
    '<path d="M 1227 ' + (y - h / 2 + 1) + ' V ' + (y + h / 2 - 1) + '" class="store-rail"/>' +
    text(1238, baseline, id, 'store-id') + text(1274, baseline, name, 'store-name') +
    text(1274, baseline + 13, detail, 'store-detail') + '</g>';
}

function processRow(process, index) {
  const top = rowTop + index * rowHeight;
  const center = top + 60;
  const sameActor = process.browser.length === 2 && process.browser[0][0] === process.browser[1][0];
  const browserYs = process.browser.length === 1 ? [center] : [center - 20, center + 20];
  const dataYs = process.data.length === 1 ? [center] :
    process.data.length === 2 ? [center - 26, center + 26] : [center - 37, center, center + 37];

  const left = process.browser.map(([key, label, direction, supp], i) => {
    const y = browserYs[i];
    const node = sameActor ? (i === 0 ? actor(key, center, 75) : '') :
      actor(key, y, process.browser.length === 1 ? 54 : 34);
    return node + flow(234, 499, y, label, direction, key, process.id, supp);
  });
  const right = process.data.map(([id, label, direction, supp], i) =>
    flow(902, 1220, dataYs[i], label, direction, process.id, id, supp) + store(id, dataYs[i], process.data.length === 3));
  const box = rect(499, top + 8, 403, 104, 'process-card') +
    rect(514, top + 19, 36, 23, 'process-id-chip', 5) +
    text(532, top + 35, process.id, 'process-id', 'text-anchor="middle"') +
    text(562, top + 37, process.title, 'process-title') +
    process.routes.map((route, i) => text(515, top + 60 + i * 17, route, 'route', 'xml:space="preserve"')).join('') +
    (process.note ? text(515, top + 96, process.note, 'process-note') : '');

  return '<g data-process="' + process.id + '">' +
    (index ? rule(top - 4) : '') + left.join('') + right.join('') + box + '</g>';
}

const svg = [
  '<svg xmlns="http://www.w3.org/2000/svg" width="' + width + '" height="' + height + '" viewBox="0 0 ' + width + ' ' + height + '" role="img" aria-labelledby="title description">',
  '<title id="title">CyberRange Level 1 Data Flow Diagram</title>',
  '<desc id="description">Seven rows connect the player, challenge author and administrator to Flask processes and local data stores. The first trust boundary separates browsers from Flask. The second separates Flask from SQLite and file storage. Every arrow points in the direction of data movement. Repeated node names identify the same actors or stores.</desc>',
  '<defs>',
  '<marker id="numbered-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto"><path d="M0 0L10 5L0 10Z" fill="' + c.line + '"/></marker>',
  '<marker id="supplemental-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto"><path d="M0 0L10 5L0 10Z" fill="' + c.subtle + '"/></marker>',
  '<style>',
  'text {font-family:Arial,sans-serif; fill:' + c.ink + '}',
  '.canvas{fill:' + c.background + '} .title{font-size:53px;font-weight:700;letter-spacing:-1.6px}',
  '.subhead{font-size:19px;fill:' + c.muted + '} .kicker{font-size:16px;font-weight:700;letter-spacing:2.2px;fill:' + c.teal + '}',
  '.zone-app{fill:' + c.app + ';stroke:' + c.appBorder + '} .zone-data{fill:' + c.data + ';stroke:' + c.dataBorder + '}',
  '.zone-app,.zone-data{stroke-width:1.6;stroke-dasharray:7 5} .column{font-size:20px;font-weight:700}',
  '.column-note{font-size:14px;fill:' + c.muted + '} .zone-title{font-size:20px;font-weight:700;fill:' + c.teal + '}',
  '.data-title{font-size:20px;font-weight:700;fill:' + c.clay + '} .rule{stroke:#d8e2dc;stroke-width:1;fill:none}',
  '.actor-card{fill:#edf1f2;stroke:#b0c2c4} .actor-name{font-size:15px;font-weight:700}',
  '.process-card{fill:' + c.paper + ';stroke:#a1c5b9} .process-id-chip{fill:#dceee7}',
  '.process-id{fill:' + c.teal + ';font-size:13px;font-weight:700} .process-title{font-size:20px;font-weight:700}',
  '.route,.store-id{font-family:"Courier New",monospace;font-weight:700} .route{font-size:14px;fill:#304d51}',
  '.process-note{font-size:13px;font-weight:700;fill:' + c.teal + '}',
  '.store-card{fill:#fffaf3;stroke:#cea787} .store-rail{fill:none;stroke:#c3946f;stroke-width:1.3}',
  '.store-id{font-size:12px;fill:' + c.clay + '} .store-name{font-size:14px;font-weight:700}',
  '.store-detail{font-size:11px;fill:' + c.muted + '}',
  '.numbered{stroke:' + c.line + ';stroke-width:1.6;fill:none} .supplemental{stroke:' + c.subtle + ';stroke-width:1.4;stroke-dasharray:4 4;fill:none}',
  '.flow-label{font-size:13px;font-weight:700;fill:#214f4c} .detail{font-weight:400;fill:' + c.muted + '}',
  '.legend{font-size:14px;fill:' + c.muted + '}',
  '</style>',
  '</defs>',
  rect(0, 0, width, height, 'canvas', 0),
  text(48, 54, 'CYBERRANGE', 'kicker'),
  text(46, 110, 'Level 1 data flow diagram', 'title'),
  text(48, 145, 'Browser requests, Flask processes, and the data they read or write', 'subhead'),
  rect(479, 174, 443, 948, 'zone-app', 15),
  rect(1196, 174, 297, 948, 'zone-data', 15),
  text(48, 205, 'Browser actors', 'column'),
  text(48, 225, 'External users', 'column-note'),
  text(499, 205, 'TB1  /  Flask application', 'zone-title'),
  text(499, 225, 'Browser-to-application trust boundary', 'column-note'),
  text(1216, 205, 'TB2  /  Local data tier', 'data-title'),
  text(1216, 225, 'Application-to-storage trust boundary', 'column-note'),
  ...processes.map(processRow),
  '<path d="M 48 1150 H 82" class="numbered" marker-end="url(#numbered-arrow)"/>',
  text(93, 1155, 'Numbered flow', 'legend'),
  '<path d="M 255 1150 H 289" class="supplemental" marker-end="url(#supplemental-arrow)"/>',
  text(300, 1155, 'Supplemental flow', 'legend'),
  text(48, 1180, 'Repeated actor names and store IDs refer to the same actor or data store.', 'legend'),
  '</svg>',
].join('\n');

writeFileSync(new URL('dfd-level1.svg', import.meta.url), svg + '\n', 'utf8');

