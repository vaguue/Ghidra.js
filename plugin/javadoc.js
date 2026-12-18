// Ghidra API documentation from the javadoc archive bundled with Ghidra
// (docs/GhidraAPI_javadoc.zip), for the ghidra_docs tool: the same pages
// `ghidra.js docs` reads, without dependencies. Only the page asked for is
// read from the archive.

const path = require('path');

const { zipFromFile } = require('./zip');

let opened = null;

function archive(ghidraDir) {
  const file = path.join(ghidraDir, 'docs', 'GhidraAPI_javadoc.zip');
  if (opened === null || opened.file !== file) {
    let zip;
    try {
      zip = zipFromFile(file);
    }
    catch (err) {
      throw new Error(`could not open the Ghidra API javadoc at ${file}: ${err.message}`);
    }
    const pages = zip.entries.filter((entry) =>
      /^api\/.+\.html$/.test(entry.name) &&
      !entry.name.includes('/class-use/') &&
      !/(^|\/)(package-|index|allclasses|allpackages|overview|deprecated|help|serialized|constant-values|search)/.test(entry.name));
    opened = { file, zip, pages };
  }
  return opened;
}

const fqnOf = (entry) => entry.name.replace(/^api\//, '').replace(/\.html$/, '').replace(/\//g, '.');

function findPage(ghidraDir, query) {
  const { pages } = archive(ghidraDir);
  const asPath = `api/${query.replace(/\./g, '/')}.html`;
  const exact = pages.filter((entry) => entry.name === asPath);
  if (exact.length > 0) return exact;
  const wanted = query.split(/[./]/).pop().toLowerCase();
  return pages.filter((entry) => path.basename(entry.name, '.html').toLowerCase() === wanted);
}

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
  return (match ? match[1] : text).trim();
};

function parsePage(html) {
  const title = decode((html.match(/<h1[^>]*>([\s\S]*?)<\/h1>/) || [])[1] || '');
  const signature = decode((html.match(/<div class="type-signature">([\s\S]*?)<\/div>/) || [])[1] || '');
  const description = decode((html.match(/<section class="class-description"[\s\S]*?<div class="block">([\s\S]*?)<\/div>/) || [])[1] || '');
  const members = [];
  const detailRe = /<section class="detail" id="([^"]+)">([\s\S]*?)<\/section>/g;
  let match;
  while ((match = detailRe.exec(html)) !== null) {
    const [, id, body] = match;
    const notes = (body.match(/<dl class="notes">([\s\S]*?)<\/dl>/) || [])[1] || '';
    members.push({
      id: decode(id),
      name: decode((body.match(/<h3>([\s\S]*?)<\/h3>/) || [])[1] || id),
      isMethod: id.includes('('),
      signature: decode((body.match(/<div class="member-signature">([\s\S]*?)<\/div>/) || [])[1] || ''),
      description: decode((body.match(/<div class="block">([\s\S]*?)<\/div>/) || [])[1] || ''),
      notes: decode(notes.replace(/<dt>/g, '\n<dt>').replace(/<dd>/g, ' ')).replace(/\s+(Parameters:|Returns:|Throws:|See Also:|Overrides:|Specified by:)/g, '\n$1'),
    });
  }
  const inherited = [];
  const inheritedRe = /<h3 id="methods-inherited-from-[^"]+">([\s\S]*?)<\/h3>\s*<code>([\s\S]*?)<\/code>/g;
  while ((match = inheritedRe.exec(html)) !== null) {
    inherited.push(`${decode(match[1]).replace(/^Methods inherited from /, '')}: ${decode(match[2])}`);
  }
  return { title, signature, description, members, inherited };
}

const MAX_TEXT = 40000;

const truncate = (text) => (text.length <= MAX_TEXT
  ? text
  : `${text.slice(0, MAX_TEXT)}\n... [cut: ask for one method with \`method\`]`);

function renderClass(ghidraDir, query, { full = false, method = null } = {}) {
  const matches = findPage(ghidraDir, query);
  if (matches.length === 0) {
    throw new Error(`No class matching "${query}" in the Ghidra API javadoc.`);
  }
  if (matches.length > 1) {
    const names = matches.map(fqnOf).sort().map((name) => `  ${name}`).join('\n');
    throw new Error(`"${query}" matches several classes; ask again with the fully-qualified name:\n${names}`);
  }
  const entry = matches[0];
  const fqn = fqnOf(entry);
  const page = parsePage(archive(ghidraDir).zip.data(entry).toString('utf8'));

  if (method !== null) {
    const wanted = method.toLowerCase();
    const found = page.members.filter((member) => member.name.toLowerCase() === wanted);
    if (found.length === 0) {
      const inheritedFrom = page.inherited.find((line) => line.split(': ')[1].split(', ').includes(method));
      throw new Error(`No member "${method}" documented on ${fqn}.${inheritedFrom ? ` It is inherited from ${inheritedFrom.split(':')[0]}: ask for that class.` : ''}`);
    }
    return truncate([fqn, ...found.map((member) =>
      ['', member.signature || member.name, member.description, member.notes].filter(Boolean).join('\n'))].join('\n'));
  }

  const lines = [fqn, page.signature];
  if (page.description) lines.push('', full ? page.description : firstSentence(page.description));
  const instantiable = /\bclass\b/.test(page.signature) && !/\babstract\b/.test(page.signature);
  lines.push(`From JavaScript: JavaHelper.getClass('${fqn}') gives its static members${instantiable ? ', and `new` its constructors' : ''}.`);
  const fields = page.members.filter((member) => !member.isMethod);
  const methods = page.members.filter((member) => member.isMethod);
  const list = (title, members) => {
    if (members.length === 0) return;
    lines.push('', `${title}:`);
    for (const member of members) {
      lines.push(`  ${member.signature || member.name}`);
      if (full && member.description) lines.push(`      ${member.description}`);
    }
  };
  list('Fields and constants', fields);
  list('Methods', methods);
  if (page.inherited.length > 0) {
    lines.push('', 'Inherited:');
    for (const line of page.inherited) lines.push(`  ${line}`);
  }
  if (!full) lines.push('', 'Pass full: true for descriptions, or method: "<name>" for one member in detail.');
  return truncate(lines.join('\n'));
}

module.exports = { renderClass };
