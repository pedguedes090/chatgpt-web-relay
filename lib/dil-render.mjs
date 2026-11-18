// Renders ChatGPT DIL (declarative widget) payloads to markdown.
//
// An anonymous turn answers either as plain text (ev.markdown) or as a DIL widget:
//   ev.dil = { code, constants }
// The visible strings live in `constants` and the layout in `code` (a JSX-ish call tree).
// Reading only constants["0"] yields a FRACTION of the answer - that is what looked like
// truncated replies. This module walks the tree and emits markdown.
//
// Strategy: substring/depth scanning instead of a strict JS parser. The payload contains
// ternaries that render client-defined widgets (code canvases); they are opaque to us, so
// they are dropped while every surrounding text node is kept.

const FENCE = String.fromCharCode(96, 96, 96);

function matchingParen(src, openIdx) {
  let depth = 0;
  let q = null;
  for (let i = openIdx; i < src.length; i++) {
    const c = src[i];
    if (q) {
      if (c === '\\') { i++; continue; }
      if (c === q) q = null;
      continue;
    }
    if (c === '"' || c === "'") { q = c; continue; }
    if (c === '(') depth++;
    else if (c === ')') { depth--; if (depth === 0) return i; }
  }
  return -1;
}

// split on top-level commas
function splitArgs(s) {
  const out = [];
  let depth = 0, q = null, start = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) { if (c === '\\') { i++; continue; } if (c === q) q = null; continue; }
    if (c === '"' || c === "'") { q = c; continue; }
    if (c === '(' || c === '{' || c === '[') depth++;
    else if (c === ')' || c === '}' || c === ']') depth--;
    else if (c === ',' && depth === 0) { out.push(s.slice(start, i)); start = i + 1; }
  }
  out.push(s.slice(start));
  return out.map((x) => x.trim()).filter((x) => x !== '');
}

function readProps(propsRaw) {
  const props = {};
  if (!propsRaw) return props;
  const re = /"([A-Za-z0-9_]+)"\s*:\s*(?:"([^"]*)"|(true|false|-?[0-9.]+))/g;
  let m;
  while ((m = re.exec(propsRaw))) props[m[1]] = m[2] !== undefined ? m[2] : m[3];
  return props;
}

// parse one node from a source fragment; returns {tag, props, children} or {const: idx} or null
function parseNode(frag) {
  const s = frag.trim();
  if (!s) return null;
  if (s.startsWith('__dilConstants[')) {
    const m = s.match(/^__dilConstants\["([^"]+)"\]/);
    return m ? { const: m[1] } : null;
  }
  if (s.startsWith('__dilSafe(')) {
    const args = splitArgs(s.slice(10, matchingParen(s, 9)));
    for (const a of args) { if (a && a !== 'null') { const n = parseNode(a); if (n) return n; } }
    return null;
  }
  const jsxAt = s.indexOf('__dil.jsx(');
  if (jsxAt < 0) return null;
  const open = jsxAt + 9;
  const close = matchingParen(s, open);
  if (close < 0) return null;
  const args = splitArgs(s.slice(open + 1, close));
  if (!args.length) return null;
  let tag = args[0].replace(/^['"]|['"]$/g, '');
  if (tag === '__dil.Fragment') tag = 'fragment';
  let rest = args.slice(1);
  let props = {};
  if (rest.length && (rest[0].startsWith('{') || rest[0] === 'null')) {
    if (rest[0] !== 'null') props = readProps(rest[0]);
    rest = rest.slice(1);
  }
  return { tag, props, raw: rest };
}

function renderNode(node, consts) {
  if (!node) return '';
  if (node.const !== undefined) {
    const v = consts[node.const];
    return typeof v === 'string' ? v : '';
  }
  const kids = (node.raw || []).map((r) => renderFrag(r, consts)).join('');
  switch (node.tag) {
    case 'fragment': return kids;
    case 'title': return kids.trim() ? '\n## ' + kids.trim() + '\n\n' : '';
    case 'heading': return kids.trim() ? '\n### ' + kids.trim() + '\n\n' : '';
    case 'text': return kids ? kids + '\n' : '';
    case 'bold': case 'strong': return kids.trim() ? '**' + kids.trim() + '**' : '';
    case 'italic': case 'em': return kids.trim() ? '*' + kids.trim() + '*' : '';
    case 'code': return '\n' + FENCE + '\n' + kids + '\n' + FENCE + '\n';
    case 'paragraph': case 'p': return kids + '\n\n';
    case 'list': {
      const marker = node.props.marker || 'bullet';
      const items = (node.raw || []).map((r) => {
        const n = parseNode(r);
        return n ? renderNode(n, consts).trim() : '';
      }).filter(Boolean);
      const lines = items.map((it, i) => (marker === 'number' ? (i + 1) + '. ' : '- ') + it.replace(/\n+/g, ' '));
      return lines.length ? '\n' + lines.join('\n') + '\n\n' : '';
    }
    case 'list-item': return kids;
    case 'math': return kids ? ' $' + kids + '$ ' : '';
    case 'link': return node.props.href ? '[' + kids + '](' + node.props.href + ')' : kids;
    case '__chatgptClientDefinedWidget': return '';
    default: return kids;
  }
}

// A fragment may be a ternary (widget plumbing) or a plain node.
function renderFrag(frag, consts) {
  const s = String(frag || '').trim();
  if (!s) return '';
  if (s.startsWith('(') && s.endsWith(')') && s.indexOf('?') > -1) return ''; // opaque widget ternary
  const n = parseNode(s);
  return n ? renderNode(n, consts) : '';
}

export function renderDil(code, constants) {
  const consts = constants || {};
  const flat = Object.keys(consts).map((k) => Number(k)).sort((a, b) => a - b)
    .map((k) => (typeof consts[String(k)] === 'string' ? consts[String(k)] : '')).filter(Boolean).join('');
  try {
    let src = String(code || '');
    const at = src.lastIndexOf('return __dil.jsx(');
    if (at >= 0) src = src.slice(at + 'return '.length);
    const root = parseNode(src);
    const out = root ? renderNode(root, consts) : '';
    const text = out.replace(/\n{3,}/g, '\n\n').trim();
    return text || flat;
  } catch (e) {
    return flat;
  }
}

export const __internals = { parseNode, renderNode, matchingParen, splitArgs };