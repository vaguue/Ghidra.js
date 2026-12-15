#!/usr/bin/env node
// MCP server of the Ghidra.js Claude Code plugin. No dependencies: it speaks
// JSON-RPC over stdio itself and runs one live Ghidra session (plugin/session.js
// inside analyzeHeadless) that keeps a program open between tool calls.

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
  projectArgs,
  connectionArgs,
  resolveProgram,
  analyzeHeadlessPath,
} = require('../scripts/project');

const isWindows = process.platform === 'win32';
const PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];
const LOG_TAIL_LINES = 40;

if (process.env.CLAUDE_PROJECT_DIR) {
  process.chdir(process.env.CLAUDE_PROJECT_DIR);
}

class ToolError extends Error {}

// ---- reading a Ghidra project without Ghidra ----

const normalizeFolder = (folder) => '/' + String(folder || '').replace(/^\/+|\/+$/g, '');

async function programInProject(proj, folder, programName) {
  const index = path.join(proj.projectDir, `${proj.projectName}.rep`, 'idata', '~index.dat');
  let text;
  try {
    text = await fsp.readFile(index, 'utf8');
  }
  catch (err) {
    return false;
  }
  const wanted = normalizeFolder(folder);
  let current = null;
  for (const line of text.split(/\r?\n/)) {
    if (line.startsWith('/')) {
      current = normalizeFolder(line);
      continue;
    }
    const match = line.match(/^\s+[0-9a-f]+:(.*):[0-9a-f]+$/i);
    if (match && current === wanted && match[1] === programName) return true;
  }
  return false;
}

// ---- the live session ----

let session = null;

const tailOf = async (logFile) => {
  try {
    const lines = (await fsp.readFile(logFile, 'utf8')).split(/\r?\n/);
    const interesting = lines.filter((line) => /ERROR|Exception|Error:|WARN|REPORT|session/.test(line));
    const picked = interesting.length > 0 ? interesting : lines;
    return picked.slice(-LOG_TAIL_LINES).join('\n');
  }
  catch (err) {
    return '(no log)';
  }
};

const socketPathIn = (dir) =>
  isWindows ? `\\\\.\\pipe\\ghidrajs-${process.pid}-${crypto.randomBytes(4).toString('hex')}` : path.join(dir, 's.sock');

const connect = (socketPath) => new Promise((resolve, reject) => {
  const socket = net.createConnection(socketPath);
  socket.once('connect', () => resolve(socket));
  socket.once('error', reject);
});

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitForSession(state, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (state.exited) {
      throw new ToolError(`Ghidra exited (code ${state.exitCode}) before the session started:\n${await tailOf(state.logFile)}`);
    }
    try {
      return await connect(state.socketPath);
    }
    catch (err) {
      await sleep(300);
    }
  }
  const tail = await tailOf(state.logFile);
  killSession(state);
  throw new ToolError(`The session did not start within ${Math.round(timeoutMs / 1000)} s:\n${tail}`);
}

function attach(state, socket) {
  state.socket = socket;
  state.pending = new Map();
  state.nextId = 1;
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

function killSession(state) {
  fsp.rm(state.dir, { recursive: true, force: true }).catch(() => {});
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

async function startSession({ binary, project, folder, analyze = true, timeout_s = 1800 }) {
  const proj = await resolveProject({ project });
  const where = await resolveProgram(binary, folder);
  const binaryPath = path.resolve(binary);
  const isFile = await exists(binaryPath) && (await fsp.stat(binaryPath)).isFile();

  let mode = 'process';
  if (!proj.remote && !await programInProject(proj, where.folder, where.programName)) {
    if (!isFile) {
      throw new ToolError(
        `"${binary}" is not in the project "${proj.projectName}" (${proj.projectDir}) and is not a file to import. ` +
        'Pass the path of the binary to import it.'
      );
    }
    mode = 'import';
    await fsp.mkdir(proj.projectDir, { recursive: true });
  }

  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'ghidrajs-'));
  const logFile = path.join(dir, 'ghidra.log');
  const socketPath = socketPathIn(dir);

  const args = [...projectArgs(proj, where.folder)];
  if (mode === 'import') {
    args.push('-import', binaryPath);
    if (!analyze) args.push('-noanalysis');
  }
  else {
    args.push('-process', where.programName, '-noanalysis');
  }
  args.push(...connectionArgs({ ...proj, password: false }));
  args.push('-scriptPath', __dirname, '-postScript', 'session.js', socketPath);

  const log = fs.openSync(logFile, 'a');
  const child = spawn(await analyzeHeadlessPath(), args, {
    detached: !isWindows,
    stdio: ['ignore', log, log],
    shell: isWindows,
    windowsHide: true,
  });
  fs.closeSync(log);

  const state = { child, dir, logFile, socketPath, mode, proj, programName: where.programName, exited: false, exitCode: null };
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
  child.unref();

  attach(state, await waitForSession(state, timeout_s * 1000));
  return state;
}

async function closeSession(state, timeoutMs = 300000) {
  if (!state.exited) {
    try {
      await request(state, { close: true }, 10000);
    }
    catch (err) {
    }
    const timer = sleep(timeoutMs).then(() => 'timeout');
    if (await Promise.race([state.closed, timer]) === 'timeout') {
      killSession(state);
      return `Ghidra did not exit within ${timeoutMs / 1000} s and was killed; unsaved changes are lost.`;
    }
  }
  await fsp.rm(state.dir, { recursive: true, force: true }).catch(() => {});
  if (state.exitCode === 0 && state.aborted) {
    return 'Session closed. A transaction had been aborted, so the changes made in this session were discarded.';
  }
  return state.exitCode === 0
    ? 'Session closed, the program was saved.'
    : `Ghidra exited with code ${state.exitCode}:\n${await tailOf(state.logFile)}`;
}

// ---- tools ----

const SUMMARY = `{
  const fm = currentProgram.getFunctionManager();
  return [
    'program: ' + currentProgram.getDomainFile().getPathname(),
    'format: ' + currentProgram.getExecutableFormat(),
    'language: ' + currentProgram.getLanguageID().getIdAsString(),
    'compiler: ' + currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString(),
    'image base: ' + currentProgram.getImageBase(),
    'functions: ' + fm.getFunctionCount(),
  ].join('\\n');
}`;

const formatReply = (reply) => {
  const parts = [];
  if (reply.output) parts.push(`console:\n${reply.output}`);
  if (reply.ok) parts.push(parts.length > 0 ? `result:\n${reply.result}` : reply.result);
  else parts.push(`error:\n${reply.error}`);
  if (reply.warning) parts.push(`WARNING: ${reply.warning}`);
  return parts.join('\n\n');
};

const tools = {
  ghidra_open: {
    description:
      'Open a program in a live Ghidra session that stays open between calls. ' +
      'If the program is not in the project yet and `binary` is a file, it is imported and auto-analyzed first ' +
      '(this can take minutes for a large binary). Opening another program closes and saves the current one. ' +
      'Returns a summary of the program.',
    inputSchema: {
      type: 'object',
      properties: {
        binary: { type: 'string', description: 'Path of the binary file, or the name or in-project path (/folder/name) of an imported program.' },
        project: { type: 'string', description: 'Project path (directory + name) or ghidra:// URL. Default: the project ghidra.js uses for this directory.' },
        folder: { type: 'string', description: 'In-project folder of the program.' },
        analyze: { type: 'boolean', description: 'Run auto-analysis when importing. Default true.' },
        timeout_s: { type: 'number', description: 'How long to wait for import, analysis and start. Default 1800.' },
      },
      required: ['binary'],
    },
    async call(args) {
      if (session !== null) {
        await closeSession(session);
        session = null;
      }
      session = await startSession(args);
      const reply = await request(session, { code: SUMMARY, timeout: 60000 }, 90000);
      const how = session.mode === 'import' ? 'Imported and opened' : 'Opened';
      return `${how} in project "${session.proj.projectName ?? session.proj.url}".\n${formatReply(reply)}`;
    },
  },

  ghidra_eval: {
    description:
      'Run JavaScript in the open Ghidra session (Ghidra.js: currentProgram, currentAPI, JavaHelper.getClass, require). ' +
      'A single expression is returned as is; otherwise the code is the body of an async function: use `return` and `await`. ' +
      'State kept between calls goes on `$` (e.g. `$.decomp = new DecompInterface()`); `const`/`let` do not survive the call. ' +
      'The whole session runs inside one Ghidra transaction: change the program directly, with no transaction of your own, ' +
      'and never end a transaction with commit=false, which discards every change since ghidra_open. ' +
      'Changes are saved by ghidra_close. ' +
      'console output is returned with the result. Return only what is needed: filter and summarize in the code.',
    inputSchema: {
      type: 'object',
      properties: {
        code: { type: 'string', description: 'JavaScript to run.' },
        timeout_ms: { type: 'number', description: 'Wait this long for the result; after that the promise is kept in $.pending. Default 60000.' },
      },
      required: ['code'],
    },
    async call({ code, timeout_ms = 60000 }) {
      if (session === null || session.exited) {
        session = null;
        throw new ToolError('No open session: call ghidra_open first.');
      }
      let reply;
      try {
        reply = await request(session, { code, timeout: timeout_ms }, timeout_ms + 30000);
      }
      catch (err) {
        if (err.message !== 'timeout') throw err;
        killSession(session);
        session = null;
        throw new ToolError(
          'The session stopped answering (likely a synchronous loop that never ends) and was killed. ' +
          'Unsaved changes are lost; call ghidra_open to start again.'
        );
      }
      if (reply.warning && reply.warning.includes('DISCARDED')) {
        session.aborted = true;
      }
      if (!reply.ok) {
        throw new ToolError(formatReply(reply));
      }
      return formatReply(reply);
    },
  },

  ghidra_close: {
    description: 'Close the Ghidra session. Ghidra saves the program, including the changes made in transactions.',
    inputSchema: { type: 'object', properties: {} },
    async call() {
      if (session === null) return 'No open session.';
      const message = await closeSession(session);
      session = null;
      return message;
    },
  },
};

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

// The session closes itself and saves when this process goes away, because
// its socket closes; Ghidra runs detached so it can finish saving.
const shutdown = () => {
  if (session !== null && session.socket) session.socket.destroy();
  process.exit(0);
};

process.stdin.on('end', shutdown);
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
