#!/usr/bin/env node
// Generates typings/index.d.ts from the installed Ghidra: signatures come from
// Java reflection over Ghidra's jars (Reflect.java), parameter names and the
// first sentence of each description from the bundled javadoc
// (docs/GhidraAPI_javadoc.zip). Java values are typed the way Ghidra.js
// (Javet) hands them to JavaScript.
//
//   node typings/generator/generate.js        (needs a JDK 11+ `java` on PATH)

const os = require('os');
const path = require('path');
const fs = require('fs');
const { execFileSync } = require('child_process');

const unzipper = require('unzipper');

const { getGhidraDir } = require('../../scripts/search');

const here = __dirname;
const outFile = path.join(here, '..', 'index.d.ts');
const DEPTH = 1;

// Names the hand-written typings exported; kept so existing code still compiles.
const LEGACY_ALIASES = {
  GhidraFunction: 'ghidra.program.model.listing.Function',
  GhidraFunctionIterator: 'ghidra.program.model.listing.FunctionIterator',
  GhidraFunctionManager: 'ghidra.program.model.listing.FunctionManager',
  GhidraFunctionTag: 'ghidra.program.model.listing.FunctionTag',
  GhidraFunctionTagManager: 'ghidra.program.model.listing.FunctionTagManager',
  Consumer: null,
  File: null,
};
const LEGACY_NAMES = [
  'AbortedTransactionListener', 'Address', 'AddressFactory', 'AddressMap', 'AddressRange', 'AddressRangeIterator',
  'AddressSetPropertyMap', 'AddressSetView', 'AddressSpace', 'BookmarkManager', 'CancelledListener', 'ChangeSet',
  'CheckinHandler', 'CodeManager', 'CompilerSpec', 'CompilerSpecID', 'DataType', 'DataTypeConflictHandler',
  'DataTypeManager', 'DomainFile', 'DomainFolder', 'DomainObject', 'DomainObjectChangeSet', 'DomainObjectChangedEvent',
  'DomainObjectListener', 'EquateTable', 'ExternalManager', 'Function', 'FunctionIterator', 'FunctionManager',
  'FunctionTag', 'FunctionTagManager', 'IntPropertyMap', 'IntRangeMap', 'ItemCheckoutStatus', 'Language', 'LanguageID',
  'Listing', 'LongPropertyMap', 'Memory', 'MemoryBlock', 'Namespace', 'NamespaceManager', 'ObjectPropertyMap', 'Options',
  'Program', 'ProgramChangeSet', 'ProgramContext', 'ProgramTreeManager', 'ProgramUserData', 'ProjectLocator',
  'PropertyMap', 'PropertyMapManager', 'PrototypeModel', 'ReferenceManager', 'Register', 'RegisterValue',
  'RelocationTable', 'Saveable', 'SourceType', 'StringPropertyMap', 'SymbolTable', 'TaskMonitor', 'Transaction',
  'TransactionInfo', 'TransactionListener', 'Variable', 'Varnode', 'Version', 'VoidPropertyMap',
];

// ---- reflection ----

function classPath(ghidraDir) {
  const jars = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.jar') && path.basename(path.dirname(full)) === 'lib') jars.push(full);
    }
  };
  walk(path.join(ghidraDir, 'Ghidra', 'Framework'));
  walk(path.join(ghidraDir, 'Ghidra', 'Features'));
  return jars.join(path.delimiter);
}

function reflect(ghidraDir) {
  const roots = fs.readFileSync(path.join(here, 'roots.txt'), 'utf8').split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ghidrajs-types-')), 'reflect.json');
  execFileSync('java', ['-cp', classPath(ghidraDir), path.join(here, 'Reflect.java'), out, String(DEPTH), ...roots], {
    stdio: ['ignore', 'inherit', 'inherit'],
  });
  const data = JSON.parse(fs.readFileSync(out, 'utf8'));
  fs.rmSync(path.dirname(out), { recursive: true, force: true });
  return data;
}

// ---- javadoc ----

const decode = (html) => html
  .replace(/<[^>]+>/g, '')
  .replace(/&nbsp;/g, ' ')
  .replace(/&lt;/g, '<')
  .replace(/&gt;/g, '>')
  .replace(/&quot;/g, '"')
  .replace(/&#39;/g, "'")
  .replace(/&amp;/g, '&')
  .replace(/\s+/g, ' ')
  .trim();

const firstSentence = (text) => {
  const match = text.match(/^(.+?[.!?])(\s|$)/);
  const sentence = (match ? match[1] : text).trim();
  return sentence.length > 200 ? `${sentence.slice(0, 197)}...` : sentence;
};

function splitTopLevel(text) {
  const parts = [];
  let depth = 0;
  let current = '';
  for (const ch of text) {
    if (ch === '<') depth++;
    if (ch === '>') depth--;
    if (ch === ',' && depth === 0) {
      parts.push(current);
      current = '';
    }
    else current += ch;
  }
  if (current.trim()) parts.push(current);
  return parts.map((p) => p.trim());
}

// "id" anchors look like getFunctionAt(ghidra.program.model.address.Address).
function parseJavadoc(html) {
  const members = new Map();
  let classDoc = '';
  const classBlock = html.match(/<section class="class-description"[\s\S]*?<div class="block">([\s\S]*?)<\/div>/);
  if (classBlock) classDoc = firstSentence(decode(classBlock[1]));
  const sectionRe = /<section class="detail" id="([^"]+)">([\s\S]*?)<\/section>/g;
  let match;
  while ((match = sectionRe.exec(html)) !== null) {
    const [, id, body] = match;
    const params = body.match(/<span class="parameters">\(([\s\S]*?)\)<\/span>/);
    const names = params ? splitTopLevel(decode(params[1])).map((p) => p.split(' ').pop()) : [];
    const block = body.match(/<div class="block">([\s\S]*?)<\/div>/);
    members.set(decode(id), { names, doc: block ? firstSentence(decode(block[1])) : '' });
  }
  return { classDoc, members };
}

async function openJavadoc(ghidraDir) {
  const zip = await unzipper.Open.file(path.join(ghidraDir, 'docs', 'GhidraAPI_javadoc.zip'));
  const byPath = new Map(zip.files.map((f) => [f.path, f]));
  const cache = new Map();
  return async (fqn) => {
    if (cache.has(fqn)) return cache.get(fqn);
    const entry = byPath.get(`api/${fqn.replace(/\$/g, '.').replace(/\./g, '/')}.html`) ||
      byPath.get(`api/${fqn.split('.').filter((p, i, all) => i < all.length - 1 || true).join('/').replace(/\$/g, '.')}.html`);
    const parsed = entry ? parseJavadoc((await entry.buffer()).toString('utf8')) : { classDoc: '', members: new Map() };
    cache.set(fqn, parsed);
    return parsed;
  };
}

// The javadoc anchor of a method: erased parameter types.
function erased(t, typeParams = {}) {
  if (t.t === 'p') return t.n;
  if (t.t === 'a') return `${erased(t.e, typeParams)}[]`;
  if (t.t === 'c') return t.n.replace(/\$/g, '.');
  if (t.t === 'v') return typeParams[t.n] || 'java.lang.Object';
  return 'java.lang.Object';
}

// ---- Java types to TypeScript, the way Javet converts them ----

const TS_RESERVED = new Set(['break', 'case', 'catch', 'class', 'const', 'continue', 'debugger', 'default', 'delete', 'do',
  'else', 'enum', 'export', 'extends', 'false', 'finally', 'for', 'function', 'if', 'import', 'in', 'instanceof', 'new',
  'null', 'return', 'super', 'switch', 'this', 'throw', 'true', 'try', 'typeof', 'var', 'void', 'while', 'with',
  'implements', 'interface', 'let', 'package', 'private', 'protected', 'public', 'static', 'yield', 'arguments', 'eval']);

const safeName = (name, index) => (!name || TS_RESERVED.has(name) || !/^[A-Za-z_$][\w$]*$/.test(name) ? `arg${index}` : name);

function makeTyper(known) {
  const tsName = (fqn) => fqn;

  // position: 'out' for values Java hands over (returns, fields), 'in' for arguments.
  const ts = (t, position, scope) => {
    if (t.t === 'p') {
      switch (t.n) {
        case 'boolean': return 'boolean';
        case 'char': return 'string';
        case 'void': return 'void';
        case 'long': return position === 'out' ? 'bigint' : 'number | bigint';
        default: return 'number';
      }
    }
    if (t.t === 'a') {
      const element = ts(t.e, position, scope);
      return /[|&]/.test(element) ? `(${element})[]` : `${element}[]`;
    }
    if (t.t === 'v') return scope.has(t.n) ? t.n : 'any';
    if (t.t === 'w') return t.b ? ts(t.b, position, scope) : 'any';
    const arg = (i) => (t.a && t.a[i] ? ts(t.a[i], position, scope) : 'any');
    switch (t.n) {
      case 'java.lang.String':
      case 'java.lang.CharSequence':
      case 'java.lang.Character':
        return 'string';
      case 'java.lang.Integer':
      case 'java.lang.Short':
      case 'java.lang.Byte':
      case 'java.lang.Float':
      case 'java.lang.Double':
      case 'java.lang.Number':
        return 'number';
      case 'java.lang.Long':
        return position === 'out' ? 'bigint' : 'number | bigint';
      case 'java.lang.Boolean':
        return 'boolean';
      case 'java.lang.Void':
        return 'void';
      case 'java.lang.Object':
        return 'any';
      case 'java.util.List':
      case 'java.util.ArrayList':
      case 'java.util.LinkedList':
        return `${wrapArray(arg(0))}[]`;
      case 'java.util.Set':
      case 'java.util.HashSet':
      case 'java.util.TreeSet':
      case 'java.util.SortedSet':
        return `JavaSet<${arg(0)}>`;
      case 'java.util.Collection':
        return position === 'out' ? `${wrapArray(arg(0))}[] | JavaSet<${arg(0)}>` : `${wrapArray(arg(0))}[]`;
      case 'java.util.Map':
      case 'java.util.HashMap':
      case 'java.util.TreeMap':
      case 'java.util.SortedMap':
        return `JavaMap<${arg(1)}>`;
      case 'java.util.Iterator':
        return `JavaIterator<${arg(0)}>`;
      case 'java.lang.Iterable':
        return `JavaIterable<${arg(0)}>`;
      default:
        break;
    }
    if (!known.has(t.n)) return 'any';
    const info = known.get(t.n);
    const args = (t.a || []).map((a) => ts(a, position, scope));
    while (args.length < info.typeParams.length) args.push('any');
    return args.length > 0 ? `${tsName(t.n)}<${args.slice(0, info.typeParams.length).join(', ')}>` : tsName(t.n);
  };
  const wrapArray = (s) => (/[|&]/.test(s) ? `(${s})` : s);
  return ts;
}

// ---- emitting ----

function splitName(fqn) {
  const dot = fqn.lastIndexOf('.');
  return { pkg: fqn.slice(0, dot), simple: fqn.slice(dot + 1) };
}

const jsdoc = (text, indent) => (text ? `${indent}/** ${text.replace(/\*\//g, '*\\/')} */\n` : '');

async function main() {
  const ghidraDir = await getGhidraDir();
  console.error(`[types] Ghidra at ${ghidraDir}`);
  const classes = reflect(ghidraDir);
  const known = new Map(Object.entries(classes));
  const ts = makeTyper(known);
  const javadoc = await openJavadoc(ghidraDir);

  const byPackage = new Map();
  for (const fqn of [...known.keys()].sort()) {
    const { pkg } = splitName(fqn);
    if (!byPackage.has(pkg)) byPackage.set(pkg, []);
    byPackage.get(pkg).push(fqn);
  }

  const lines = [];
  const emitSignature = async (m, scope, indent, isStatic) => {
    const methodScope = new Set([...scope, ...m.typeParams]);
    const docs = await javadoc(m.declaring);
    const typeParamsMap = {};
    const id = `${m.name}(${m.params.map((p, i) => {
      const e = erased(p, typeParamsMap);
      return m.varargs && i === m.params.length - 1 ? e.replace(/\[\]$/, '...') : e;
    }).join(',')})`;
    let member = docs.members.get(id);
    if (!member) {
      const candidates = [...docs.members.entries()].filter(([key, value]) => key.startsWith(`${m.name}(`) && value.names.length === m.params.length);
      if (candidates.length === 1) member = candidates[0][1];
    }
    const names = m.params.map((_, i) => safeName(member && member.names[i], i));
    const seen = new Set();
    const params = m.params.map((p, i) => {
      let name = names[i];
      while (seen.has(name)) name = `${name}_`;
      seen.add(name);
      const last = m.varargs && i === m.params.length - 1;
      if (last) {
        const element = p.t === 'a' ? p.e : p;
        return `...${name}: ${wrap(ts(element, 'in', methodScope))}[]`;
      }
      return `${name}: ${ts(p, 'in', methodScope)}`;
    }).join(', ');
    const generic = m.typeParams.length > 0 ? `<${m.typeParams.join(', ')}>` : '';
    const doc = member && member.doc && m.declaring === m.owner ? jsdoc(member.doc, indent) : '';
    lines.push(`${doc}${indent}${quoteMember(m.name)}${generic}(${params}): ${ts(m.ret, 'out', methodScope)};`);
  };
  const wrap = (s) => (/[|&]/.test(s) ? `(${s})` : s);

  lines.push('// Generated by typings/generator/generate.js from Ghidra\'s jars and javadoc: do not edit by hand.');
  lines.push('// Java values are typed as Ghidra.js (Javet) hands them over: long is a bigint when returned and');
  lines.push('// accepts number or bigint as an argument, List and arrays are arrays, Set is a Set, Map is a plain');
  lines.push('// object, and Java iterators and iterables work with for...of.');
  lines.push('');
  lines.push('type JavaSet<T> = Set<T>;');
  lines.push('type JavaMap<V> = { [key: string]: V };');
  lines.push('interface JavaIterable<T> { [Symbol.iterator](): Iterator<T>; }');
  lines.push('interface JavaIterator<T> { hasNext(): boolean; next(): T; [Symbol.iterator](): Iterator<T>; }');
  lines.push('');

  const classMap = [];
  for (const [pkg, fqns] of byPackage) {
    lines.push(`export namespace ${pkg} {`);
    for (const fqn of fqns) {
      const info = known.get(fqn);
      const { simple } = splitName(fqn);
      const scope = new Set(info.typeParams);
      const generic = info.typeParams.length > 0 ? `<${info.typeParams.join(' = any, ')} = any>` : '';
      const docs = await javadoc(fqn);
      if (docs.classDoc) lines.push(jsdoc(docs.classDoc, '  ').trimEnd());
      lines.push(`  interface ${simple}${generic} {`);
      for (const f of info.fields.filter((x) => !x.static)) {
        lines.push(`    ${quoteMember(f.name)}: ${ts(f.type, 'out', scope)};`);
      }
      for (const m of info.methods.filter((x) => !x.static)) {
        await emitSignature({ ...m, owner: fqn }, scope, '    ', false);
      }
      const element = info.iterator || info.iterable;
      if (element) lines.push(`    [Symbol.iterator](): Iterator<${ts(element, 'out', scope)}>;`);
      lines.push('  }');

      // The static side: what JavaHelper.getClass returns.
      lines.push(`  interface ${simple}$Static {`);
      for (const k of info.constructors) {
        const params = k.params.map((p, i) => {
          const last = k.varargs && i === k.params.length - 1;
          return last ? `...arg${i}: ${wrap(ts(p.t === 'a' ? p.e : p, 'in', new Set()))}[]` : `arg${i}: ${ts(p, 'in', new Set())}`;
        }).join(', ');
        lines.push(`    new (${params}): ${simple}${info.typeParams.length > 0 ? `<${info.typeParams.map(() => 'any').join(', ')}>` : ''};`);
      }
      for (const f of info.fields.filter((x) => x.static)) {
        lines.push(`    ${f.final ? 'readonly ' : ''}${quoteMember(f.name)}: ${ts(f.type, 'out', new Set())};`);
      }
      for (const m of info.methods.filter((x) => x.static)) {
        await emitSignature({ ...m, owner: fqn }, new Set(), '    ', true);
      }
      lines.push('  }');
      classMap.push(`  '${fqn.replace(/\$/g, '.')}': ${fqn}$Static;`);
      if (fqn.includes('$')) classMap.push(`  '${fqn}': ${fqn}$Static;`);
    }
    lines.push('}');
    lines.push('');
  }

  // Short names: unique simple names, plus the names the old typings exported.
  const simpleCount = new Map();
  for (const fqn of known.keys()) {
    const { simple } = splitName(fqn);
    simpleCount.set(simple, (simpleCount.get(simple) || 0) + 1);
  }
  const aliases = new Map();
  for (const fqn of known.keys()) {
    const { simple } = splitName(fqn);
    if (simpleCount.get(simple) === 1 && /^[A-Za-z_][\w$]*$/.test(simple)) aliases.set(simple, fqn);
  }
  const prefer = ['ghidra.program.model.listing.', 'ghidra.program.model.symbol.', 'ghidra.program.model.address.',
    'ghidra.program.model.data.', 'ghidra.program.model.mem.', 'ghidra.program.model.lang.', 'ghidra.program.model.pcode.',
    'ghidra.framework.model.'];
  for (const simple of LEGACY_NAMES) {
    if (aliases.has(simple)) continue;
    const match = [...known.keys()].filter((fqn) => splitName(fqn).simple === simple)
      .sort((a, b) => prefer.findIndex((p) => a.startsWith(p)) - prefer.findIndex((p) => b.startsWith(p)));
    aliases.set(simple, match.length > 0 ? match[0] : null);
  }
  for (const [alias, target] of Object.entries(LEGACY_ALIASES)) {
    if (!aliases.has(alias) || aliases.get(alias) === null) aliases.set(alias, target && known.has(target) ? target : null);
  }
  lines.push('// Short names for the generated types.');
  for (const [alias, fqn] of [...aliases.entries()].sort()) {
    if (fqn === null) {
      lines.push(`export type ${alias} = any;`);
      continue;
    }
    const info = known.get(fqn);
    const generic = info.typeParams.length > 0 ? `<${info.typeParams.map((p) => `${p} = any`).join(', ')}>` : '';
    const use = info.typeParams.length > 0 ? `<${info.typeParams.join(', ')}>` : '';
    lines.push(`export type ${alias}${generic} = ${fqn}${use};`);
  }
  lines.push('');

  lines.push('/** Java classes by name, for JavaHelper.getClass. */');
  lines.push('export interface JavaClasses {');
  lines.push(...classMap);
  lines.push('}');
  lines.push('');
  lines.push('export interface JavaHelper {');
  lines.push('  /** The class with this fully-qualified name: its static members, and `new` for its constructors. */');
  lines.push('  getClass<K extends keyof JavaClasses>(className: K): JavaClasses[K];');
  lines.push('  getClass<T = any>(className: string): T;');
  lines.push('}');
  lines.push('');
  lines.push('declare global {');
  lines.push('  /** The program the script runs on. */');
  lines.push('  var currentProgram: ghidra.program.model.listing.Program;');
  lines.push('  var currentAddress: ghidra.program.model.address.Address;');
  lines.push('  var currentLocation: ghidra.program.util.ProgramLocation;');
  lines.push('  var currentSelection: ghidra.program.util.ProgramSelection;');
  lines.push('  var currentHighlight: ghidra.program.util.ProgramSelection;');
  lines.push('  /** The running GhidraScript, with the FlatProgramAPI helpers. */');
  lines.push('  var currentAPI: ghidra.app.script.GhidraScript;');
  lines.push('  var script: ghidra.app.script.GhidraScript;');
  lines.push('  /** Arguments given after -- to `ghidra.js run`. */');
  lines.push('  var ARGV: string[];');
  lines.push('  var JavaHelper: JavaHelper;');
  lines.push('}');
  lines.push('');

  fs.writeFileSync(outFile, lines.join('\n'));
  console.error(`[types] ${known.size} classes, ${(fs.statSync(outFile).size / 1024).toFixed(0)} KiB written to ${outFile}`);
}

const quoteMember = (name) => (/^[A-Za-z_$][\w$]*$/.test(name) ? name : JSON.stringify(name));

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
