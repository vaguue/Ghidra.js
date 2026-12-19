#!/usr/bin/env node
// MCP server of the Ghidra.js Claude Code plugin. No dependencies: it speaks
// JSON-RPC over stdio itself and runs one live Ghidra session
// (plugin/session.js inside analyzeHeadless) on the project ghidra.js uses,
// a local one or a ghidra:// repository, so programs stay open between calls.
//
// Ghidra Server credentials come from this process's environment only, so
// each agent can run under its own user:
//   GHIDRA_SERVER_USER, GHIDRA_SERVER_PASSWORD or GHIDRA_SERVER_PASSWORD_FILE
// The password is written to analyzeHeadless's standard input (-p), never
// passed as an argument.

const os = require('os');
const path = require('path');
const fs = require('fs');
const fsp = require('fs/promises');
const net = require('net');
const crypto = require('crypto');
const vm = require('vm');
const { spawn } = require('child_process');

const { exists } = require('../scripts/sys');
const { getGhidraDir } = require('../scripts/search');
const { ensureExtension } = require('./extension');
const { renderClass } = require('./javadoc');
const {
  resolveProject,
  resolveProgram,
  analyzeHeadlessPath,
  serverPassword,
  headlessEnv,
} = require('../scripts/project');

const isWindows = process.platform === 'win32';
const PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];
const LOG_TAIL_LINES = 40;

if (process.env.CLAUDE_PROJECT_DIR) {
  process.chdir(process.env.CLAUDE_PROJECT_DIR);
}

class ToolError extends Error {}

// ---- credentials ----

async function credentials(configuredUser = null) {
  const user = process.env.GHIDRA_SERVER_USER || configuredUser || null;
  let password;
  try {
    password = serverPassword();
  }
  catch (err) {
    throw new ToolError(err.message);
  }
  return { user, password };
}

// ---- where the session runs ----

const isAlive = (pid) => {
  try {
    process.kill(pid, 0);
    return true;
  }
  catch (err) {
    return err.code === 'EPERM';
  }
};

// ghidra://host[:port]/repository[/folder] -> the repository URL and folder.
function splitServerUrl(url) {
  const match = String(url).match(/^(ghidra:\/\/[^/]+\/[^/]+)(\/.*)?$/i);
  if (!match) {
    throw new ToolError(`Not a Ghidra Server repository URL: ${url} (expected ghidra://host[:port]/repository)`);
  }
  return { repository: match[1], folder: (match[2] || '').replace(/^\/+|\/+$/g, '') };
}

const joinFolder = (...parts) => parts.filter(Boolean).map((part) => String(part).replace(/^\/+|\/+$/g, '')).filter(Boolean).join('/');

async function resolveTarget({ binary, project, folder }) {
  const resolved = await resolveProject({ project });
  const where = await resolveProgram(binary, folder);
  const binaryPath = path.resolve(binary);
  const isFile = await exists(binaryPath) && (await fsp.stat(binaryPath)).isFile();

  if (!resolved.remote) {
    return {
      key: `local:${resolved.projectDir}/${resolved.projectName}`,
      server: false,
      location: [resolved.projectDir, resolved.projectName],
      folder: joinFolder(where.folder),
      user: resolved.connect || null,
      programName: where.programName,
      binaryPath: isFile ? binaryPath : null,
    };
  }

  const { repository, folder: urlFolder } = splitServerUrl(resolved.url);
  const { user } = await credentials(resolved.connect);
  if (!user) {
    throw new ToolError(
      'This project is on a Ghidra Server, and no user is configured. Start Claude Code with ' +
      'GHIDRA_SERVER_USER and GHIDRA_SERVER_PASSWORD_FILE (or GHIDRA_SERVER_PASSWORD) set for this agent.'
    );
  }
  return {
    key: `server:${repository}@${user}`,
    server: true,
    repository,
    location: [repository],
    folder: joinFolder(urlFolder, where.folder),
    user,
    programName: where.programName,
    binaryPath: isFile ? binaryPath : null,
  };
}

// ---- running analyzeHeadless ----

// The lines of a Ghidra log worth showing when something failed.
const tailLines = (text) => {
  const lines = text.split(/\r?\n/).filter((line) => line.trim().length > 0 && !line.startsWith('Picked up '));
  const interesting = lines.filter((line) => /ERROR|Exception|Error:|WARN|REPORT|session|LockException|locked/.test(line));
  return (interesting.length > 0 ? interesting : lines).slice(-LOG_TAIL_LINES).join('\n');
};

const tailOf = async (logFile) => {
  try {
    return tailLines(await fsp.readFile(logFile, 'utf8'));
  }
  catch (err) {
    return '(no log)';
  }
};

const explain = (tail) => {
  if (/LockException|locked/i.test(tail)) {
    return `${tail}\n\nThe project is open elsewhere (the Ghidra GUI or another session). A local project can be open once: close it there, or share the work through a Ghidra Server repository.`;
  }
  if (/No name matching .* found|certificate_unknown/i.test(tail)) {
    return `${tail}\n\nThe JDK rejects the server's certificate because its name does not match the host. If you trust this server, start Claude Code with GHIDRAJS_SKIP_RMI_HOSTNAME_CHECK=1 to skip that check for Ghidra Server connections.`;
  }
  if (/repository access list|UserAccessException/i.test(tail)) {
    return `${tail}\n\nThis user has no access to that repository: an administrator grants it (svrAdmin -grant <user> +w <repository>, or from the Ghidra GUI).`;
  }
  if (/password|authenticat|login/i.test(tail)) {
    return `${tail}\n\nCheck GHIDRA_SERVER_USER and the password this agent was started with.`;
  }
  return tail;
};

// location: [project directory, project name] or [ghidra:// URL], with an
// in-project folder appended to the last part when given.
async function headless({ location, folder, user: configuredUser, args, logFile }) {
  const { user, password } = await credentials(configuredUser);
  const where = [...location];
  if (folder) where[where.length - 1] = `${where[where.length - 1]}/${folder}`;
  const fullArgs = [...where, ...args];
  if (user) fullArgs.push('-connect', user);
  if (password !== null) fullArgs.push('-p');

  const env = headlessEnv(fullArgs);

  const log = fs.openSync(logFile, 'a');
  const child = spawn(await analyzeHeadlessPath(), fullArgs, {
    detached: !isWindows,
    stdio: ['pipe', log, log],
    shell: isWindows,
    windowsHide: true,
    env,
  });
  fs.closeSync(log);
  child.stdin.on('error', () => {});
  if (password !== null) child.stdin.write(`${password}\n`);
  child.stdin.end();

  const state = { child, exited: false, exitCode: null };
  state.closed = new Promise((resolve) => {
    child.on('exit', (code) => {
      state.exited = true;
      state.exitCode = code;
      resolve(code);
    });
    child.on('error', (err) => {
      state.exited = true;
      state.exitCode = err.message;
      resolve(null);
    });
  });
  return state;
}

function kill(state) {
  if (state.exited) return;
  try {
    if (isWindows) {
      spawn('taskkill', ['/pid', String(state.child.pid), '/t', '/f']);
    }
    else {
      process.kill(-state.child.pid, 'SIGKILL');
    }
  }
  catch (err) {
  }
}

async function runOnce(project, args, timeoutMs) {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'ghidrajs-'));
  const logFile = path.join(dir, 'ghidra.log');
  try {
    const state = await headless({ ...project, args, logFile });
    let timeout;
    const timer = new Promise((resolve) => {
      timeout = setTimeout(() => resolve('timeout'), timeoutMs);
    });
    const outcome = await Promise.race([state.closed, timer]);
    clearTimeout(timeout);
    if (outcome === 'timeout') {
      kill(state);
      throw new ToolError(`analyzeHeadless did not finish within ${Math.round(timeoutMs / 1000)} s:\n${await tailOf(logFile)}`);
    }
    return { code: state.exitCode, log: await fsp.readFile(logFile, 'utf8').catch(() => '') };
  }
  finally {
    await fsp.rm(dir, { recursive: true, force: true }).catch(() => {});
  }
}

// ---- the live session ----

let session = null;

const socketPathIn = (dir) =>
  isWindows ? `\\\\.\\pipe\\ghidrajs-${process.pid}-${crypto.randomBytes(4).toString('hex')}` : path.join(dir, 's.sock');

const connect = (socketPath) => new Promise((resolve, reject) => {
  const socket = net.createConnection(socketPath);
  socket.once('connect', () => resolve(socket));
  socket.once('error', reject);
});

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function startSession(target, timeoutMs) {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'ghidrajs-'));
  const logFile = path.join(dir, 'ghidra.log');
  const socketPath = socketPathIn(dir);
  const state = await headless({
    location: target.location,
    user: target.user,
    args: ['-scriptPath', __dirname, '-postScript', 'session.js', socketPath],
    logFile,
  });
  Object.assign(state, { dir, logFile, socketPath, target, nextId: 1, pending: new Map() });
  await fsp.writeFile(path.join(dir, 'session.pid'), String(state.child.pid));

  const deadline = Date.now() + timeoutMs;
  let socket = null;
  while (socket === null) {
    if (state.exited) {
      const tail = await tailOf(logFile);
      await fsp.rm(dir, { recursive: true, force: true }).catch(() => {});
      throw new ToolError(`Ghidra exited (code ${state.exitCode}) before the session started:\n${explain(tail)}`);
    }
    if (Date.now() > deadline) {
      const tail = await tailOf(logFile);
      kill(state);
      await fsp.rm(dir, { recursive: true, force: true }).catch(() => {});
      throw new ToolError(`The session did not start within ${Math.round(timeoutMs / 1000)} s:\n${explain(tail)}`);
    }
    try {
      socket = await connect(socketPath);
    }
    catch (err) {
      await sleep(300);
    }
  }

  state.socket = socket;
  let buffered = '';
  socket.setEncoding('utf8');
  socket.on('data', (chunk) => {
    buffered += chunk;
    let newline;
    while ((newline = buffered.indexOf('\n')) !== -1) {
      const reply = JSON.parse(buffered.slice(0, newline));
      buffered = buffered.slice(newline + 1);
      const waiting = state.pending.get(reply.id);
      if (waiting) {
        state.pending.delete(reply.id);
        waiting.resolve(reply);
      }
    }
  });
  socket.on('close', () => {
    for (const waiting of state.pending.values()) {
      waiting.reject(new ToolError('The Ghidra session closed'));
    }
    state.pending.clear();
  });
  return state;
}

function request(state, message, timeoutMs) {
  return new Promise((resolve, reject) => {
    const id = state.nextId++;
    const timer = setTimeout(() => {
      state.pending.delete(id);
      reject(new ToolError('timeout'));
    }, timeoutMs);
    state.pending.set(id, {
      resolve: (reply) => { clearTimeout(timer); resolve(reply); },
      reject: (err) => { clearTimeout(timer); reject(err); },
    });
    state.socket.write(JSON.stringify({ id, ...message }) + '\n');
  });
}

async function closeSession(state, timeoutMs = 300000) {
  if (!state.exited) {
    try {
      await request(state, { op: 'close' }, 120000);
    }
    catch (err) {
    }
    let timeout;
    const timer = new Promise((resolve) => {
      timeout = setTimeout(() => resolve('timeout'), timeoutMs);
    });
    const outcome = await Promise.race([state.closed, timer]);
    clearTimeout(timeout);
    if (outcome === 'timeout') {
      kill(state);
    }
  }
  await fsp.rm(state.dir, { recursive: true, force: true }).catch(() => {});
  return state.exitCode === 0 ? null : `Ghidra exited with code ${state.exitCode}:\n${await tailOf(state.logFile)}`;
}

function liveSession() {
  if (session === null || session.exited) {
    session = null;
    throw new ToolError('No open session: call ghidra_open first.');
  }
  return session;
}

const formatReply = (reply) => {
  const parts = [];
  if (reply.output) parts.push(`console:\n${reply.output}`);
  if (reply.ok) parts.push(parts.length > 0 ? `result:\n${reply.result}` : reply.result);
  else parts.push(`error:\n${reply.error}`);
  if (reply.notes && reply.notes.length > 0) parts.push(reply.notes.join('\n'));
  return parts.join('\n\n');
};

async function operation(message, timeoutMs = 600000) {
  const state = liveSession();
  let reply;
  try {
    reply = await request(state, message, timeoutMs);
  }
  catch (err) {
    if (err.message !== 'timeout') throw err;
    kill(state);
    session = null;
    throw new ToolError(
      'The session stopped answering (likely a synchronous loop that never ends) and was killed. ' +
      'Nothing from the unfinished call was committed; call ghidra_open to start again.'
    );
  }
  if (!reply.ok) throw new ToolError(formatReply(reply));
  return formatReply(reply);
}

// Lets the session log in again by itself after the connection to a Ghidra
// Server drops; the password goes over the session's private socket.
async function authenticateSession(state) {
  const { user, password } = await credentials(state.target.user);
  if (!state.target.server || password === null) return;
  try {
    const reply = await request(state, { op: 'auth', user, password }, 30000);
    state.canRelogin = reply.ok && reply.result === 'ok';
  }
  catch (err) {
    state.canRelogin = false;
  }
}

async function sessionResult(message) {
  const reply = await request(liveSession(), message, 120000);
  if (!reply.ok) throw new ToolError(formatReply(reply));
  return reply.result;
}

// ---- opening a program ----

const programPath = (target) => `/${joinFolder(target.folder, target.programName)}`;

async function importFile(target, timeoutMs, analyze) {
  const args = ['-import', target.binaryPath];
  if (analyze === false) args.push('-noanalysis');
  if (target.server) args.push('-commit', `Import ${path.basename(target.binaryPath)}`);
  const result = await runOnce({ location: target.location, folder: target.folder, user: target.user }, args, timeoutMs);
  if (!/Import succeeded/.test(result.log)) {
    throw new ToolError(`Import of ${target.binaryPath} failed:\n${explain(tailLines(result.log))}`);
  }
}

async function openProgram(args) {
  const target = await resolveTarget(args);
  const timeoutMs = (args.timeout_s || 1800) * 1000;
  const pathname = programPath(target);
  let imported = false;

  if (session !== null && (session.exited || session.target.key !== target.key)) {
    if (!session.exited) await closeSession(session);
    session = null;
  }

  // The session runs JavaScript in Ghidra through the Ghidra.js extension:
  // install it first if this Ghidra does not have it.
  let installedNote = null;
  if (session === null) {
    try {
      installedNote = await ensureExtension(await getGhidraDir());
    }
    catch (err) {
      throw new ToolError(err.message);
    }
  }

  // A local project can be open in one process only, so a file is imported
  // before the session starts, or with the session closed. On a server the
  // import runs on its own connection and the session just reads it after.
  if (session === null && !target.server && target.binaryPath !== null && !await programInProject(target, pathname)) {
    await importFile(target, timeoutMs, args.analyze);
    imported = true;
  }
  if (session === null) {
    session = await startSession(target, 300000);
    await authenticateSession(session);
  }
  if (target.binaryPath !== null && !imported && await sessionResult({ op: 'exists', path: pathname }) === 'no') {
    if (!target.server) {
      await closeSession(session);
      session = null;
    }
    await importFile(target, timeoutMs, args.analyze);
    imported = true;
    if (session === null) {
      session = await startSession(target, 300000);
      await authenticateSession(session);
    }
  }

  const text = await operation({ op: 'open', path: pathname });
  return `${installedNote ? `${installedNote}\n` : ''}${imported ? 'Imported, analyzed and opened' : 'Opened'} ${pathname}` +
    `${target.server ? ` from ${target.repository} as ${target.user}` : ''}.\n${text}`;
}

// Reads a Ghidra project's file index without Ghidra.
async function programInProject(target, pathname) {
  const [projectDir, projectName] = target.location;
  const index = path.join(projectDir, `${projectName}.rep`, 'idata', '~index.dat');
  let text;
  try {
    text = await fsp.readFile(index, 'utf8');
  }
  catch (err) {
    return false;
  }
  const folder = path.posix.dirname(pathname);
  const name = path.posix.basename(pathname);
  let current = null;
  for (const line of text.split(/\r?\n/)) {
    if (line.startsWith('/')) {
      current = line.replace(/\/+$/, '') || '/';
      continue;
    }
    const match = line.match(/^\s+[0-9a-f]+:(.*):[0-9a-f]+$/i);
    if (match && current === folder && match[1] === name) return true;
  }
  return false;
}

// ---- TypeScript ----

// Code may be TypeScript: types are stripped before it reaches Ghidra, with
// Node's own stripTypeScriptTypes (Node 22.13 or later).
function toJavaScript(code) {
  let strip;
  try {
    strip = require('node:module').stripTypeScriptTypes;
  }
  catch (err) {
    strip = undefined;
  }
  if (typeof strip !== 'function') {
    return code;
  }
  // Session code is a function body (top-level return), so it is stripped
  // inside a function; strip mode keeps every other character in place.
  const prefix = 'async function ghidrajs() {\n';
  const suffix = '\n}';
  try {
    const stripped = strip(`${prefix}${code}${suffix}`, { mode: 'strip' });
    return stripped.slice(prefix.length, stripped.length - suffix.length);
  }
  catch (err) {
    throw new ToolError(`Could not read the code as TypeScript: ${err.message}`);
  }
}

// ---- saved scripts ----

// Scripts are saved in ghidra_scripts/ under the directory Claude Code was
// started in, as TypeScript Ghidra.js scripts with Ghidra's script header:
// `ghidra.js run` runs them too. The session runs only the part between the
// markers, so `return` gives the result and ARGV holds the arguments.
const BODY_START = '// ghidra.js:body';
const BODY_END = '// ghidra.js:end';
const SCRIPT_EXTENSIONS = ['.ts', '.js'];

const scriptsDir = () => path.join(process.cwd(), 'ghidra_scripts');

function scriptBaseName(name) {
  const bare = String(name).replace(/\.(ts|js)$/, '');
  if (!/^[A-Za-z0-9_.-]+$/.test(bare)) {
    throw new ToolError(`Not a script name: ${name} (letters, digits, ".", "-" and "_")`);
  }
  return bare;
}

async function findScript(name) {
  const bare = scriptBaseName(name);
  for (const extension of SCRIPT_EXTENSIONS) {
    const file = path.join(scriptsDir(), `${bare}${extension}`);
    if (await exists(file)) return file;
  }
  return null;
}

const isExpression = (code) => {
  try {
    new vm.Script(`(async ($, ARGV) => { return (${toJavaScript(code)}\n); })`);
    return true;
  }
  catch (err) {
    return false;
  }
};

// The typings that ship with the plugin, generated from Ghidra itself
// (typings/generator), with the script globals (ARGV, currentAPI) included.
const typingsFile = path.join(__dirname, '..', 'typings', 'index.d.ts');

async function writeSupportFiles() {
  const tsconfig = {
    compilerOptions: {
      target: 'es2021',
      module: 'commonjs',
      lib: ['es2021'],
      types: ['node'],
      strict: false,
      noEmit: true,
    },
    include: ['*.ts', typingsFile],
  };
  await fsp.writeFile(path.join(scriptsDir(), 'tsconfig.json'), JSON.stringify(tsconfig, null, 2) + '\n');
}

const commentLines = (text) => String(text).trim().split(/\r?\n/).map((line) => `// ${line}`.trimEnd());

async function saveScript({ name, code, description, usage, category, author }) {
  const bare = scriptBaseName(name);
  const file = path.join(scriptsDir(), `${bare}.ts`);
  const relative = path.relative(process.cwd(), file);
  const body = isExpression(code) ? `return (${code}\n);` : code;
  const text = [
    ...commentLines(description),
    `// Arguments (ARGV): ${usage}`,
    `// Run: ghidra_run "${bare}", or npx ghidra.js run ${relative} <program> -- <arguments>`,
    `//@category ${category}`,
    `//@author ${author}`,
    '',
    '(async () => {',
    'const $: any = {};',
    BODY_START,
    body,
    BODY_END,
    '})().then((result) => {',
    '  if (result !== undefined) console.log(result);',
    '});',
    '',
  ].join('\n');
  const existed = await findScript(bare);
  await fsp.mkdir(scriptsDir(), { recursive: true });
  await writeSupportFiles();
  await fsp.writeFile(file, text);
  if (existed !== null && existed !== file) await fsp.rm(existed, { force: true });
  return `${existed !== null ? 'Replaced' : 'Saved'} ${relative}. Check its types with npx tsc -p ghidra_scripts ` +
    '(needs typescript and @types/node installed).';
}

async function loadScript(name) {
  const file = await findScript(name);
  if (file === null) {
    const saved = (await listScripts()).map(({ name: saved }) => saved);
    throw new ToolError(`No saved script ${name}. Saved scripts: ${saved.join(', ') || 'none'}`);
  }
  const text = await fsp.readFile(file, 'utf8');
  const start = text.indexOf(BODY_START);
  const end = text.indexOf(BODY_END);
  return start !== -1 && end > start ? text.slice(start + BODY_START.length, end) : text;
}

// Ghidra's script header: comment lines at the top are the description, then
// lines with @tags (ScriptInfo).
function parseHeader(text) {
  const description = [];
  const tags = {};
  let usage = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === '') continue;
    if (!line.startsWith('//')) break;
    const content = line.slice(2).trim();
    if (content.startsWith('@')) {
      const [tag, ...rest] = content.slice(1).split(/\s+/);
      tags[tag] = rest.join(' ');
    }
    else if (Object.keys(tags).length === 0) {
      if (content.startsWith('Arguments (ARGV):')) usage = content.slice('Arguments (ARGV):'.length).trim();
      else if (!content.startsWith('Run:')) description.push(content);
    }
  }
  return { description: description.join(' ').trim(), usage, category: tags.category || null, author: tags.author || null };
}

async function listScripts() {
  const entries = await fsp.readdir(scriptsDir()).catch(() => []);
  const scripts = [];
  for (const entry of entries.sort()) {
    const extension = path.extname(entry);
    if (!SCRIPT_EXTENSIONS.includes(extension) || entry.endsWith('.d.ts')) continue;
    const text = await fsp.readFile(path.join(scriptsDir(), entry), 'utf8');
    scripts.push({ name: path.basename(entry, extension), file: entry, ...parseHeader(text) });
  }
  return scripts;
}

// ---- tools ----

const tools = {
  ghidra_open: {
    description:
      'Open a program in a live Ghidra session that stays open between calls, in the project ghidra.js uses for this directory ' +
      '(a local project, or a ghidra:// repository on a Ghidra Server). ' +
      'If `binary` is a file not yet in the project, it is imported and auto-analyzed first and this call waits for it; ' +
      'for a large binary run `ghidra-import <file>` in the background with Bash instead: you are notified when the analysis ends, then open it here. ' +
      'On a server the import is committed and the program is read at its latest version. ' +
      'Call it again to read versions others committed since.',
    inputSchema: {
      type: 'object',
      properties: {
        binary: { type: 'string', description: 'Path of the binary file, or the name or in-project path (/folder/name) of a program in the project.' },
        project: { type: 'string', description: 'Project path (directory + name) or ghidra://host[:port]/repository. Default: what ghidra.js uses for this directory.' },
        folder: { type: 'string', description: 'In-project folder of the program.' },
        analyze: { type: 'boolean', description: 'Run auto-analysis when importing. Default true.' },
        timeout_s: { type: 'number', description: 'How long to wait for import and analysis. Default 1800.' },
      },
      required: ['binary'],
    },
    call: openProgram,
  },

  ghidra_eval: {
    description:
      'Run TypeScript or JavaScript against the open program (Ghidra.js: currentProgram, currentAPI, JavaHelper.getClass, require). ' +
      'A single expression is returned as is; otherwise the code is the body of an async function: use `return` and `await`. ' +
      'State kept between calls goes on `$`; `const`/`let` do not survive the call. ' +
      'Each call is one transaction, rolled back if it throws; never call startTransaction. ' +
      'To change the program, pass `commit` with a message saying what the change does: the code then runs on the latest version ' +
      'and the change is checked in. On a Ghidra Server this takes the program for writing for the length of the call, ' +
      'waiting while another agent is committing; without `commit`, changes there are rolled back. ' +
      'After a commit the program is reopened and `$` is cleared. ' +
      'With `save_as`, code that ran without error is kept as a script for later sessions (see ghidra_scripts, ghidra_run): ' +
      'it then needs `description` and `usage`; read its arguments from ARGV. ' +
      'Return only what is needed: filter and summarize in the code.',
    inputSchema: {
      type: 'object',
      properties: {
        code: { type: 'string', description: 'TypeScript or JavaScript to run.' },
        commit: { type: 'string', description: 'Commit message. When given, the changes the code makes are committed with it.' },
        timeout_ms: { type: 'number', description: 'Without commit: wait this long for the result; after that the promise is kept in $.pending. Default 60000.' },
        wait_s: { type: 'number', description: 'With commit: how long to wait for another agent\'s commit to finish. Default 120.' },
        save_as: { type: 'string', description: 'Save the code, when it runs without error, as ghidra_scripts/<name>.ts.' },
        description: { type: 'string', description: 'With save_as: what the script does and what it returns. Becomes the description in Ghidra\'s script header.' },
        usage: { type: 'string', description: 'With save_as: the arguments it reads from ARGV, for example "<function address> [new name]", or "none".' },
        category: { type: 'string', description: 'With save_as: category in Ghidra\'s Script Manager. Default "Ghidra.js".' },
      },
      required: ['code'],
    },
    async call({ code, commit = null, timeout_ms = 60000, wait_s = 120, save_as = null, description = null, usage = null, category = 'Ghidra.js' }) {
      if (save_as !== null) {
        scriptBaseName(save_as);
        if (!description || !usage) {
          throw new ToolError('save_as needs `description` (what the script does and returns) and `usage` (its ARGV arguments, or "none").');
        }
      }
      const waitMs = wait_s * 1000;
      const text = await operation({ code: toJavaScript(code), commit, timeout: timeout_ms, wait: waitMs }, timeout_ms + (commit === null ? 0 : waitMs) + 30000);
      if (save_as === null) return text;
      const author = process.env.GHIDRA_SERVER_USER || 'Claude Code';
      return `${text}\n\n${await saveScript({ name: save_as, code, description, usage, category, author })}`;
    },
  },

  ghidra_scripts: {
    description:
      'List the scripts saved with ghidra_eval save_as, from earlier sessions too: name, description, arguments and category. ' +
      'With `name`, return that script\'s source.',
    inputSchema: {
      type: 'object',
      properties: {
        name: { type: 'string', description: 'Show the source of this script.' },
      },
    },
    async call({ name = null }) {
      if (name !== null) {
        const file = await findScript(name);
        if (file === null) throw new ToolError(`No saved script ${name}.`);
        return `${path.relative(process.cwd(), file)}:\n${await fsp.readFile(file, 'utf8')}`;
      }
      const scripts = await listScripts();
      if (scripts.length === 0) return `No saved scripts in ${path.relative(process.cwd(), scriptsDir()) || scriptsDir()}.`;
      return scripts.map(({ name: saved, description, usage, category }) =>
        `${saved}: ${description || '(no description)'}\n  arguments: ${usage || 'not described'}${category ? `\n  category: ${category}` : ''}`).join('\n');
    },
  },

  ghidra_run: {
    description:
      'Run a saved script (see ghidra_scripts) against the open program, with arguments in ARGV. Takes `commit` like ghidra_eval.',
    inputSchema: {
      type: 'object',
      properties: {
        script: { type: 'string', description: 'Name of the saved script.' },
        args: { type: 'array', items: { type: 'string' }, description: 'Arguments, available to the script as ARGV.' },
        commit: { type: 'string', description: 'Commit message. When given, the changes the script makes are committed with it.' },
        timeout_ms: { type: 'number', description: 'Without commit: wait this long for the result. Default 60000.' },
        wait_s: { type: 'number', description: 'With commit: how long to wait for another agent\'s commit to finish. Default 120.' },
      },
      required: ['script'],
    },
    async call({ script, args = [], commit = null, timeout_ms = 60000, wait_s = 120 }) {
      const code = toJavaScript(await loadScript(script));
      const waitMs = wait_s * 1000;
      return operation({ code, argv: args, commit, timeout: timeout_ms, wait: waitMs }, timeout_ms + (commit === null ? 0 : waitMs) + 30000);
    },
  },

  ghidra_docs: {
    description:
      'Ghidra API documentation from the javadoc of the installed Ghidra, so it matches the version in use: a class\'s signature, ' +
      'fields and constants, method signatures and what it inherits; with `method`, one member\'s description, parameters and return value. ' +
      'Look methods up here instead of guessing signatures. Needs no open session.',
    inputSchema: {
      type: 'object',
      properties: {
        class: { type: 'string', description: 'Simple class name (FunctionManager) or fully-qualified name (ghidra.program.model.listing.FunctionManager).' },
        method: { type: 'string', description: 'Show only this member, in detail.' },
        full: { type: 'boolean', description: 'Include every member\'s description. Default false.' },
      },
      required: ['class'],
    },
    async call({ class: className, method = null, full = false }) {
      try {
        return renderClass(await getGhidraDir(), className, { method, full });
      }
      catch (err) {
        throw new ToolError(err.message);
      }
    },
  },

  ghidra_status: {
    description: 'Show which version of the open program this session reads, newer versions others committed with their messages, and who is committing right now.',
    inputSchema: { type: 'object', properties: {} },
    async call() {
      return operation({ op: 'status' });
    },
  },

  ghidra_close: {
    description: 'Close the session.',
    inputSchema: { type: 'object', properties: {} },
    async call() {
      if (session === null) return 'No open session.';
      const problem = await closeSession(session);
      session = null;
      return problem === null ? 'Session closed.' : problem;
    },
  },
};

// A session that ended without ghidra_close (Claude Code exited) leaves its
// temporary folder behind; remove those whose Ghidra is gone.
async function sweepFinishedSessions() {
  const tmp = os.tmpdir();
  for (const name of await fsp.readdir(tmp).catch(() => [])) {
    if (!name.startsWith('ghidrajs-')) continue;
    const dir = path.join(tmp, name);
    const pid = Number(await fsp.readFile(path.join(dir, 'session.pid'), 'utf8').catch(() => '0'));
    if (pid > 0 && !isAlive(pid)) {
      await fsp.rm(dir, { recursive: true, force: true }).catch(() => {});
    }
  }
}

sweepFinishedSessions();

// ---- MCP over stdio ----

const send = (message) => {
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', ...message }) + '\n');
};

async function handle(message) {
  const { id, method, params } = message;
  if (id === undefined) return;

  if (method === 'initialize') {
    const requested = params && params.protocolVersion;
    send({
      id,
      result: {
        protocolVersion: PROTOCOL_VERSIONS.includes(requested) ? requested : PROTOCOL_VERSIONS[0],
        capabilities: { tools: {} },
        serverInfo: { name: 'ghidra-js', version: require('../package.json').version },
      },
    });
    return;
  }
  if (method === 'ping') {
    send({ id, result: {} });
    return;
  }
  if (method === 'tools/list') {
    send({
      id,
      result: {
        tools: Object.entries(tools).map(([name, { description, inputSchema }]) => ({ name, description, inputSchema })),
      },
    });
    return;
  }
  if (method === 'tools/call') {
    const tool = tools[params.name];
    if (!tool) {
      send({ id, error: { code: -32602, message: `Unknown tool: ${params.name}` } });
      return;
    }
    try {
      const text = await tool.call(params.arguments || {});
      send({ id, result: { content: [{ type: 'text', text }] } });
    }
    catch (err) {
      const text = err instanceof ToolError ? err.message : `${err.name}: ${err.message}`;
      send({ id, result: { content: [{ type: 'text', text }], isError: true } });
    }
    return;
  }
  send({ id, error: { code: -32601, message: `Method not found: ${method}` } });
}

let buffered = '';
let calls = Promise.resolve();

process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  buffered += chunk;
  let newline;
  while ((newline = buffered.indexOf('\n')) !== -1) {
    const line = buffered.slice(0, newline).trim();
    buffered = buffered.slice(newline + 1);
    if (line.length === 0) continue;
    let message;
    try {
      message = JSON.parse(line);
    }
    catch (err) {
      send({ id: null, error: { code: -32700, message: 'Parse error' } });
      continue;
    }
    calls = calls.then(() => handle(message));
  }
});

// The session exits by itself when its socket closes, because this process
// went away; Ghidra runs detached so it can finish saving a local project.
const shutdown = () => {
  if (session !== null && session.socket) session.socket.destroy();
  process.exit(0);
};

process.stdin.on('end', shutdown);
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
