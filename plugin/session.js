// Runs inside Ghidra (analyzeHeadless -postScript session.js <socket>).
// Keeps the program open and evaluates code sent over a local socket, so state
// survives between calls. Exits, and Ghidra saves the program, when the client
// disconnects or asks to close.

const net = require('net');
const util = require('util');
const fs = require('fs');
const vm = require('vm');

const socketPath = ARGV[0];
const MAX_TEXT = 40000;

const $ = {};
const output = [];
const javaConsole = console;

const capture = (stream) => (...args) => {
  const line = util.format(...args);
  output.push(stream === 'log' ? line : `[${stream}] ${line}`);
  javaConsole[stream](line);
};

// Javet's console is a proxy whose methods cannot be reassigned, so the whole
// object is replaced.
Object.defineProperty(globalThis, 'console', {
  configurable: true,
  writable: true,
  value: {
    log: capture('log'),
    info: capture('log'),
    debug: capture('log'),
    warn: capture('warn'),
    error: capture('error'),
  },
});

// Ghidra runs the whole script, and so the whole session, inside one
// transaction. Changes need no transaction of their own, and a nested
// transaction ended with commit=false marks that outer one aborted: every
// change since the session opened is then discarded when it closes.
const transactionWarning = () => {
  const info = currentProgram.getCurrentTransactionInfo();
  if (info === null || info === undefined) {
    return 'The session transaction is no longer open. Changes from now on may not be saved: close the session and open it again.';
  }
  if (String(info.getStatus()) === 'NOT_DONE_BUT_ABORTED') {
    return 'A transaction was ended with commit=false. Every change made since the session opened will be DISCARDED when it closes. Tell the user; to keep working, close the session, open it again and redo the changes.';
  }
  return null;
};

const truncate = (text) => {
  if (text.length <= MAX_TEXT) return text;
  return `${text.slice(0, MAX_TEXT)}\n... [${text.length - MAX_TEXT} more characters cut, return less]`;
};

const isJavaObject = (value) =>
  value !== null && typeof value === 'object' && typeof value.getClass === 'function';

const show = (value) => {
  if (value === undefined) return 'undefined';
  if (typeof value === 'string') return value;
  if (isJavaObject(value)) {
    try {
      return `${String(value)} <${value.getClass().getName()}>`;
    }
    catch (err) {
      return String(value);
    }
  }
  return util.inspect(value, { depth: 4, maxArrayLength: 200, breakLength: 120 });
};

const describeError = (err) => {
  if (!(err instanceof Error)) return String(err);
  const frames = String(err.stack || '')
    .split('\n')
    .slice(1)
    .filter((line) => line.includes('(session') || line.includes('at session'));
  return [`${err.name}: ${err.message}`, ...frames].join('\n');
};

// eval and new Function are disabled in Javet; vm compiles through the script
// compiler instead. A lone expression is returned as is, anything else is the
// body of an async function where `return` gives the result.
const asFunction = (body) =>
  vm.runInThisContext(`(async ($) => {\n${body}\n})`, { filename: 'session' });

const compile = (code) => {
  try {
    return asFunction(`return (${code}\n);`);
  }
  catch (err) {
    return asFunction(code);
  }
};

const takeOutput = () => truncate(output.splice(0, output.length).join('\n'));

const withWarning = (reply) => {
  const warning = transactionWarning();
  return warning === null ? reply : { ...reply, warning };
};

const evaluate = async ({ code, timeout = 60000 }) => {
  let fn;
  try {
    fn = compile(code);
  }
  catch (err) {
    return { ok: false, error: describeError(err), output: takeOutput() };
  }

  const running = Promise.resolve().then(() => fn($));
  const timedOut = Symbol('timeout');
  let timer;
  const deadline = new Promise((resolve) => {
    timer = setTimeout(() => resolve(timedOut), timeout);
  });

  try {
    const value = await Promise.race([running, deadline]);
    if (value === timedOut) {
      $.pending = running;
      running.catch(() => {});
      return {
        ok: true,
        pending: true,
        result: `Still running after ${timeout} ms. The promise is kept in $.pending: await it in a later call.`,
        output: takeOutput(),
      };
    }
    $._ = value;
    return { ok: true, result: truncate(show(value)), output: takeOutput() };
  }
  catch (err) {
    return { ok: false, error: describeError(err), output: takeOutput() };
  }
  finally {
    clearTimeout(timer);
  }
};

let queue = Promise.resolve();
let client = null;

const server = net.createServer((socket) => {
  if (client !== null) {
    socket.end(JSON.stringify({ ok: false, error: 'This session already has a client' }) + '\n');
    return;
  }
  client = socket;

  let buffered = '';
  socket.setEncoding('utf8');

  socket.on('close', () => {
    server.close();
  });

  socket.on('data', (chunk) => {
    buffered += chunk;
    let newline;
    while ((newline = buffered.indexOf('\n')) !== -1) {
      const line = buffered.slice(0, newline);
      buffered = buffered.slice(newline + 1);
      if (line.trim().length === 0) continue;

      const request = JSON.parse(line);
      queue = queue.then(async () => {
        if (request.close) {
          socket.end(JSON.stringify({ id: request.id, ok: true, result: 'closing' }) + '\n');
          server.close();
          return;
        }
        const reply = withWarning(await evaluate(request));
        socket.write(JSON.stringify({ id: request.id, ...reply }) + '\n');
      });
    }
  });
});

if (process.platform !== 'win32') {
  try {
    fs.unlinkSync(socketPath);
  }
  catch (err) {
  }
}

server.listen(socketPath, () => {
  javaConsole.log(`[ghidra.js session] listening on ${socketPath}`);
});
