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
const { spawn } = require('child_process');

const { exists } = require('../scripts/sys');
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

  const env = headlessEnv();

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

  // A local project can be open in one process only, so a file is imported
  // before the session starts, or with the session closed. On a server the
  // import runs on its own connection and the session just reads it after.
  if (session === null && !target.server && target.binaryPath !== null && !await programInProject(target, pathname)) {
    await importFile(target, timeoutMs, args.analyze);
    imported = true;
  }
  if (session === null) {
    session = await startSession(target, 300000);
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
    }
  }

  const text = await operation({ op: 'open', path: pathname });
  return `${imported ? 'Imported, analyzed and opened' : 'Opened'} ${pathname}` +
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

// ---- tools ----

const tools = {
  ghidra_open: {
    description:
      'Open a program in a live Ghidra session that stays open between calls, in the project ghidra.js uses for this directory ' +
      '(a local project, or a ghidra:// repository on a Ghidra Server). ' +
      'If `binary` is a file not yet in the project, it is imported and auto-analyzed first (minutes for a large binary); ' +
      'on a server the import is committed. On a server the program is read at its latest version. ' +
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
      'Run JavaScript against the open program (Ghidra.js: currentProgram, currentAPI, JavaHelper.getClass, require). ' +
      'A single expression is returned as is; otherwise the code is the body of an async function: use `return` and `await`. ' +
      'State kept between calls goes on `$`; `const`/`let` do not survive the call. ' +
      'Each call is one transaction, rolled back if it throws; never call startTransaction. ' +
      'To change the program, pass `commit` with a message saying what the change does: the code then runs on the latest version ' +
      'and the change is checked in. On a Ghidra Server this takes the program for writing for the length of the call, ' +
      'waiting while another agent is committing; without `commit`, changes there are rolled back. ' +
      'After a commit the program is reopened and `$` is cleared. ' +
      'Return only what is needed: filter and summarize in the code.',
    inputSchema: {
      type: 'object',
      properties: {
        code: { type: 'string', description: 'JavaScript to run.' },
        commit: { type: 'string', description: 'Commit message. When given, the changes the code makes are committed with it.' },
        timeout_ms: { type: 'number', description: 'Without commit: wait this long for the result; after that the promise is kept in $.pending. Default 60000.' },
        wait_s: { type: 'number', description: 'With commit: how long to wait for another agent\'s commit to finish. Default 120.' },
      },
      required: ['code'],
    },
    async call({ code, commit = null, timeout_ms = 60000, wait_s = 120 }) {
      const waitMs = wait_s * 1000;
      return operation({ code, commit, timeout: timeout_ms, wait: waitMs }, timeout_ms + (commit === null ? 0 : waitMs) + 30000);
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
