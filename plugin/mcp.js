#!/usr/bin/env node
// MCP server of the Ghidra.js Claude Code plugin. No dependencies: it speaks
// JSON-RPC over stdio itself and runs one live Ghidra session
// (plugin/session.js inside analyzeHeadless) on a project, so programs stay
// open between tool calls.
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
const DEFAULT_SERVER_PORT = 13100;

if (process.env.CLAUDE_PROJECT_DIR) {
  process.chdir(process.env.CLAUDE_PROJECT_DIR);
}

const dataDir = process.env.GHIDRAJS_DATA || path.join(os.homedir(), '.ghidra-js');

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

const sanitize = (text) => String(text).replace(/[^A-Za-z0-9_.-]/g, '_');

function parseServerUrl(url) {
  const match = String(url).match(/^ghidra:\/\/([^/:]+)(?::(\d+))?\/([^/]+)(\/.*)?$/i);
  if (!match) {
    throw new ToolError(`Not a Ghidra Server repository URL: ${url} (expected ghidra://host[:port]/repository)`);
  }
  const [, host, port, repository, folder] = match;
  return { host, port: Number(port || DEFAULT_SERVER_PORT), repository, folder: (folder || '').replace(/\/+$/, '') };
}

const isAlive = (pid) => {
  try {
    process.kill(pid, 0);
    return true;
  }
  catch (err) {
    return err.code === 'EPERM';
  }
};

// A working project for one user of one repository. Two agents with the same
// user get different slots, because a Ghidra project can be open once.
async function claimWorkingProject(server, user) {
  const base = path.join(dataDir, 'work', sanitize(`${server.host}_${server.port}_${server.repository}`));
  await fsp.mkdir(base, { recursive: true });
  for (let slot = 1; slot < 100; slot++) {
    const projectName = sanitize(slot === 1 ? user : `${user}-${slot}`);
    const lockFile = path.join(base, `${projectName}.mcp-lock`);
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        await fsp.writeFile(lockFile, String(process.pid), { flag: 'wx' });
        return { projectDir: base, projectName, lockFile };
      }
      catch (err) {
        if (err.code !== 'EEXIST') throw err;
      }
      const holder = Number(await fsp.readFile(lockFile, 'utf8').catch(() => '0'));
      if (holder === process.pid) {
        return { projectDir: base, projectName, lockFile };
      }
      if (holder > 0 && isAlive(holder)) break;
      await fsp.rm(lockFile, { force: true });
    }
  }
  throw new ToolError('No free working project slot');
}

async function resolveTarget({ binary, project, folder }) {
  const resolved = await resolveProject({ project });
  const where = await resolveProgram(binary, folder);
  const binaryPath = path.resolve(binary);
  const isFile = await exists(binaryPath) && (await fsp.stat(binaryPath)).isFile();

  if (!resolved.remote) {
    return {
      key: `local:${resolved.projectDir}/${resolved.projectName}`,
      projectDir: resolved.projectDir,
      projectName: resolved.projectName,
      server: null,
      user: resolved.connect || null,
      folder: where.folder,
      programName: where.programName,
      binaryPath: isFile ? binaryPath : null,
    };
  }

  const server = parseServerUrl(resolved.url);
  const { user } = await credentials(resolved.connect);
  if (!user) {
    throw new ToolError(
      'This project is on a Ghidra Server, and no user is configured. Start Claude Code with ' +
      'GHIDRA_SERVER_USER and GHIDRA_SERVER_PASSWORD_FILE (or GHIDRA_SERVER_PASSWORD) set for this agent.'
    );
  }
  return {
    key: `server:${server.host}:${server.port}/${server.repository}@${user}`,
    server,
    user,
    folder: where.folder || server.folder.replace(/^\//, ''),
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

async function headless({ projectDir, projectName, folder, user: configuredUser, args, logFile }) {
  const { user, password } = await credentials(configuredUser);
  const inFolder = folder ? `/${String(folder).replace(/^\/+|\/+$/g, '')}` : '';
  const fullArgs = [projectDir, `${projectName}${inFolder}`, ...args];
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

async function startSession(project, timeoutMs) {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'ghidrajs-'));
  const logFile = path.join(dir, 'ghidra.log');
  const socketPath = socketPathIn(dir);
  const state = await headless({
    ...project,
    args: ['-scriptPath', __dirname, '-postScript', 'session.js', socketPath],
    logFile,
  });
  Object.assign(state, { dir, logFile, socketPath, project, nextId: 1, pending: new Map() });
  await fsp.writeFile(path.join(dir, 'session.pid'), String(state.child.pid));
  if (project.lockFile) {
    await fsp.writeFile(project.lockFile, String(state.child.pid));
  }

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

async function closeSession(state, { keepLock = false, timeoutMs = 300000 } = {}) {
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
  if (state.project.lockFile) {
    if (keepLock) await fsp.writeFile(state.project.lockFile, String(process.pid)).catch(() => {});
    else await fsp.rm(state.project.lockFile, { force: true }).catch(() => {});
  }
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
      'Changes not saved or committed are lost; call ghidra_open to start again.'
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

async function prepareProject(target) {
  if (target.server === null) {
    return { projectDir: target.projectDir, projectName: target.projectName, user: target.user, lockFile: null };
  }
  const project = { ...await claimWorkingProject(target.server, target.user), user: target.user };
  const gpr = path.join(project.projectDir, `${project.projectName}.gpr`);
  if (!await exists(gpr)) {
    const { server } = target;
    const result = await runOnce(project, ['-scriptPath', __dirname, '-postScript', 'session.js',
      'bootstrap', server.host, String(server.port), server.repository], 300000);
    if (!result.log.includes('bootstrap done')) {
      await fsp.rm(path.join(project.projectDir, `${project.projectName}.rep`), { recursive: true, force: true });
      await fsp.rm(gpr, { force: true });
      await fsp.rm(project.lockFile, { force: true });
      throw new ToolError(`Could not connect to ${server.host}:${server.port}/${server.repository}:\n${explain(tailLines(result.log))}`);
    }
  }
  return project;
}

const programPath = (target) =>
  `${target.folder ? '/' + String(target.folder).replace(/^\/+|\/+$/g, '') : ''}/${target.programName}`;

async function openProgram(args) {
  const target = await resolveTarget(args);
  const timeoutMs = (args.timeout_s || 1800) * 1000;

  if (session !== null && (session.exited || session.target.key !== target.key)) {
    if (!session.exited) await closeSession(session);
    session = null;
  }

  let imported = false;
  const pathname = programPath(target);

  const importInto = async (project) => {
    const importArgs = ['-import', target.binaryPath];
    if (args.analyze === false) importArgs.push('-noanalysis');
    const result = await runOnce({ ...project, folder: target.folder }, importArgs, timeoutMs);
    if (!/Import succeeded/.test(result.log)) {
      throw new ToolError(`Import of ${target.binaryPath} failed:\n${explain(tailLines(result.log))}`);
    }
    imported = true;
  };

  if (session === null) {
    const project = await prepareProject(target);
    try {
      // A local project lists all its files on disk; a shared one does not
      // list repository files it has not checked out, so the session is asked.
      if (target.binaryPath !== null && target.server === null && !await programInProject(project, pathname)) {
        await importInto(project);
      }
      session = await startSession(project, 300000);
      session.target = target;
    }
    catch (err) {
      if (project.lockFile) await fsp.rm(project.lockFile, { force: true }).catch(() => {});
      throw err;
    }
  }

  if (target.binaryPath !== null && !imported && await sessionResult({ op: 'exists', path: pathname }) === 'no') {
    const { project } = session;
    await closeSession(session, { keepLock: true });
    session = null;
    try {
      await importInto(project);
      session = await startSession(project, 300000);
      session.target = target;
    }
    catch (err) {
      if (project.lockFile) await fsp.rm(project.lockFile, { force: true }).catch(() => {});
      throw err;
    }
  }

  const text = await operation({ op: 'open', path: pathname });
  return `${imported ? 'Imported, analyzed and opened' : 'Opened'} ${pathname}` +
    `${target.server ? ` from ${target.server.host}/${target.server.repository} as ${target.user}` : ''}.\n${text}`;
}

// Reads a Ghidra project's file index without Ghidra.
async function programInProject(project, pathname) {
  const index = path.join(project.projectDir, `${project.projectName}.rep`, 'idata', '~index.dat');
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
      'Open a program in a live Ghidra session that stays open between calls. ' +
      'If `binary` is a file not yet in the project, it is imported and auto-analyzed first (minutes for a large binary). ' +
      'With a Ghidra Server project (ghidra://), the program is checked out for this agent\'s user, so several agents can work on it at once. ' +
      'Returns a summary, the version and who else has it checked out.',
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
      'Each call is one transaction: its changes are kept when it returns and rolled back when it throws; no startTransaction needed. ' +
      'State kept between calls goes on `$`; `const`/`let` do not survive the call. ' +
      'Calls that change the program are recorded and replayed if another agent commits first, so make each change self-contained: ' +
      'look things up by address inside the call, do not use objects kept on `$`, and do not use `await` in a change. ' +
      'Return only what is needed: filter and summarize in the code.',
    inputSchema: {
      type: 'object',
      properties: {
        code: { type: 'string', description: 'JavaScript to run.' },
        timeout_ms: { type: 'number', description: 'Wait this long for the result; after that the promise is kept in $.pending. Default 60000.' },
      },
      required: ['code'],
    },
    async call({ code, timeout_ms = 60000 }) {
      return operation({ code, timeout: timeout_ms }, timeout_ms + 30000);
    },
  },

  ghidra_commit: {
    description:
      'Commit the changes to the open program with a message: save, then check in to version control ' +
      '(the first commit adds the file to it). On a Ghidra Server, if another agent committed first, their version is pulled ' +
      'and this session\'s changes are replayed onto it before checking in; changes that no longer apply are reported as conflicts. ' +
      'Commit after each coherent piece of work, describing what was done (functions renamed, types, comments).',
    inputSchema: {
      type: 'object',
      properties: {
        message: { type: 'string', description: 'What the changes are.' },
      },
      required: ['message'],
    },
    async call({ message }) {
      return operation({ op: 'commit', message });
    },
  },

  ghidra_update: {
    description:
      'Bring in versions other agents committed, replaying this session\'s uncommitted changes onto the latest one. ' +
      'With discard_local: true, drop the uncommitted changes instead (a copy is kept as a .keep file).',
    inputSchema: {
      type: 'object',
      properties: {
        discard_local: { type: 'boolean', description: 'Drop uncommitted changes. Default false.' },
      },
    },
    async call({ discard_local = false }) {
      return operation({ op: 'update', discard_local });
    },
  },

  ghidra_status: {
    description: 'Show the open program\'s version, newer versions committed by others with their messages, who else has it checked out, and how many changes are not committed.',
    inputSchema: { type: 'object', properties: {} },
    async call() {
      return operation({ op: 'status' });
    },
  },

  ghidra_close: {
    description: 'Close the session. Uncommitted changes are saved in this agent\'s checkout and still need ghidra_commit to reach others.',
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

// The session saves and exits by itself when its socket closes, because this
// process went away; Ghidra runs detached so it can finish saving. Its pid
// stays in the slot's lock file until then.
const shutdown = () => {
  if (session !== null && session.socket) session.socket.destroy();
  process.exit(0);
};

process.stdin.on('end', shutdown);
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
