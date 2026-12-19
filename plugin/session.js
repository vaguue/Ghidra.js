// Runs inside Ghidra: analyzeHeadless <project or ghidra:// URL> -postScript
// session.js <socket>, with no -import and no -process, so the script gets the
// project and no program. Code sent over the local socket runs with state kept
// on `$` between calls.
//
// On a Ghidra Server repository the program is read at its latest version
// without a checkout. A call with a commit message takes an exclusive checkout
// (retrying while someone else holds it), runs on the latest version, checks
// in and ends the checkout, the way `ghidra.js run` does with -commit.
// In a local project the program is opened for writing and a commit goes to
// the project's own version control.

const net = require('net');
const util = require('util');
const fs = require('fs');
const vm = require('vm');

const MAX_TEXT = 40000;
const RETRY_MS = 500;

const monitor = currentAPI.getMonitor();
const project = currentAPI.getState().getProject();
const GhidraState = JavaHelper.getClass('ghidra.app.script.GhidraState');
const isShared = project.getRepository() !== null;

const javaConsole = console;
const output = [];
const $ = {};
const consumer = new (JavaHelper.getClass('java.lang.Object'))();

let file = null;
let program = null;
let viewVersion = null;
let running = 0;

const capture = (stream) => (...args) => {
  const line = util.format(...args);
  output.push(stream === 'log' ? line : `[${stream}] ${line}`);
  javaConsole[stream](line);
};

// Javet's console is a proxy whose methods cannot be reassigned.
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

const takeOutput = () => truncate(output.splice(0, output.length).join('\n'));

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// ---- programs ----

const onServer = () => isShared && file.isVersioned();

const describeVersion = (version) =>
  `v${version.getVersion()} by ${version.getUser()}: ${version.getComment() || '(no message)'}`;

const versionsAfter = (base) =>
  Array.from(file.getVersionHistory())
    .filter((version) => version.getVersion() > base)
    .map(describeVersion);

const clearState = () => {
  for (const key of Object.keys($)) delete $[key];
};

const attach = (opened) => {
  program = opened;
  globalThis.currentProgram = opened;
  currentAPI.set(new GhidraState(null, project, opened, null, null, null), monitor, null);
};

const release = () => {
  if (program !== null) {
    if (program.isChanged() && program.canSave()) {
      program.save('ghidra.js session', monitor);
    }
    program.release(consumer);
  }
  program = null;
  globalThis.currentProgram = null;
};

// On a server: the latest version, read-only, with no checkout. Locally: the
// program for writing (a versioned local file is checked out, which is always
// exclusive in a local project).
const openView = () => {
  if (isShared) {
    project.getProjectData().refresh(false);
  }
  if (!isShared && file.isVersioned() && !file.isCheckedOut()) {
    file.checkout(true, monitor);
  }
  attach(file.getDomainObject(consumer, true, false, monitor));
  viewVersion = file.isVersioned() ? file.getLatestVersion() : null;
};

const openFile = (pathname) => {
  if (isShared) {
    project.getProjectData().refresh(false);
  }
  const domainFile = project.getProjectData().getFile(pathname);
  if (domainFile === null) {
    throw new Error(`No file ${pathname} in the project`);
  }
  release();
  file = domainFile;
  openView();
  clearState();
};

const statusLines = () => {
  const lines = [];
  if (!file.isVersioned()) {
    lines.push('version control: none yet (the first commit adds the file)');
    return lines;
  }
  if (onServer()) {
    lines.push(`reading: v${viewVersion} (latest v${file.getLatestVersion()})`);
    const newer = versionsAfter(viewVersion);
    if (newer.length > 0) {
      lines.push(`newer versions: ${newer.join(' | ')}`);
    }
    const holders = Array.from(file.getCheckouts()).map((checkout) => String(checkout.getUser()));
    if (holders.length > 0) {
      lines.push(`being changed right now by: ${holders.join(', ')}`);
    }
  }
  else {
    lines.push(`version: v${file.getVersion()} (latest v${file.getLatestVersion()})`);
  }
  return lines;
};

const summary = () => [
  `program: ${file.getPathname()}`,
  `format: ${program.getExecutableFormat()}`,
  `language: ${program.getLanguageID().getIdAsString()}`,
  `compiler: ${program.getCompilerSpec().getCompilerSpecID().getIdAsString()}`,
  `image base: ${program.getImageBase()}`,
  `functions: ${program.getFunctionManager().getFunctionCount()}`,
].concat(statusLines()).join('\n');

// ---- running code ----

// eval and new Function are disabled in Javet; vm compiles through the script
// compiler instead. A lone expression is returned as is, anything else is the
// body of an async function where `return` gives the result. ARGV holds the
// arguments a saved script is run with.
const asFunction = (body) =>
  vm.runInThisContext(`(async ($, ARGV) => {\n${body}\n})`, { filename: 'session' });

const compile = (code) => {
  try {
    return asFunction(`return (${code}\n);`);
  }
  catch (err) {
    return asFunction(code);
  }
};

// Runs fn in one transaction on the open program. keep(modified, ok) decides
// whether its changes stay.
const inTransaction = (fn, keep) => {
  const target = program;
  const before = target.getModificationNumber();
  const id = target.startTransaction('ghidra.js session');
  running += 1;
  const finish = (ok) => {
    running -= 1;
    const modified = target.getModificationNumber() !== before;
    const kept = keep(modified, ok);
    target.endTransaction(id, kept);
    return { modified, kept };
  };
  return Promise.resolve()
    .then(() => fn($))
    .then((value) => ({ value, ...finish(true) }), (error) => ({ error, ...finish(false) }));
};

const reply = (fields) => ({ ...fields, output: takeOutput() });

const failure = (error, note) => reply({ ok: false, error: `${describeError(error)}${note ? `\n(${note})` : ''}` });

const success = (value, notes = []) => {
  $._ = value;
  return reply({ ok: true, result: truncate(show(value)), notes });
};

const stalenessNote = () => {
  if (!onServer()) return [];
  const newer = versionsAfter(viewVersion);
  if (newer.length === 0) return [];
  return [`This ran on v${viewVersion}; newer: ${newer.join(' | ')}. Call ghidra_open again to read them; calls with a commit always run on the latest version.`];
};

const runWithoutCommit = async (fn, timeout) => {
  const discard = onServer();
  const work = inTransaction(fn, (modified, ok) => ok && !(discard && modified));

  let timer;
  const deadline = new Promise((resolve) => {
    timer = setTimeout(() => resolve(null), timeout);
  });
  const outcome = await Promise.race([work, deadline]);
  clearTimeout(timer);

  if (outcome === null) {
    $.pending = work.then(({ value, error }) => {
      if (error !== undefined) throw error;
      return value;
    });
    $.pending.catch(() => {});
    return reply({
      ok: true,
      result: `Still running after ${timeout} ms. The promise is kept in $.pending: await it in a later call.`,
    });
  }
  if (outcome.error !== undefined) {
    return failure(outcome.error, outcome.modified ? 'its changes were rolled back' : null);
  }
  const notes = stalenessNote();
  if (discard && outcome.modified) {
    notes.unshift('The program was changed, but without a commit message the changes were rolled back: run the change again with commit.');
  }
  return success(outcome.value, notes);
};

const checkoutHolders = () =>
  Array.from(file.getCheckouts()).map((checkout) => String(checkout.getUser())).join(', ') || 'someone';

// An exclusive checkout is granted to one client at a time; anyone else is
// refused at once, so the call retries until the holder checks in.
const acquire = async (waitMs) => {
  const started = Date.now();
  for (;;) {
    if (file.checkout(true, monitor)) {
      return Date.now() - started;
    }
    if (Date.now() - started > waitMs) {
      throw new Error(
        `${file.getPathname()} is being changed by ${checkoutHolders()} and was still busy after ${Math.round(waitMs / 1000)} s. ` +
        'Nothing was run or committed; try again.'
      );
    }
    await sleep(RETRY_MS);
  }
};

const checkinHandler = (message, keepCheckedOut) => ({
  keepCheckedOut: () => keepCheckedOut,
  getComment: () => message,
  createKeepFile: () => false,
});

const commitOnServer = async (fn, message, waitMs) => {
  const waited = await acquire(waitMs);
  const notes = waited > 1000 ? [`Waited ${Math.round(waited / 1000)} s for ${file.getPathname()} to be free.`] : [];
  let checkedIn = false;
  try {
    release();
    attach(file.getDomainObject(consumer, true, false, monitor));
    const base = file.getVersion();
    const outcome = await inTransaction(fn, (modified, ok) => ok);
    if (outcome.error !== undefined) {
      return failure(outcome.error, 'rolled back, nothing committed');
    }
    if (!outcome.modified) {
      notes.push('Nothing changed, so nothing was committed.');
      return success(outcome.value, notes);
    }
    program.save(message, monitor);
    release();
    file.checkin(checkinHandler(message, false), true, monitor);
    checkedIn = true;
    notes.push(`Committed v${file.getLatestVersion()} on top of v${base}: ${message}`);
    return success(outcome.value, notes);
  }
  finally {
    if (!checkedIn && file.isCheckedOut()) {
      release();
      file.undoCheckout(false);
    }
    release();
    openView();
    clearState();
    notes.push('The program was reopened at the latest version: $ is cleared.');
  }
};

const commitLocally = async (fn, message) => {
  const outcome = await inTransaction(fn, (modified, ok) => ok);
  if (outcome.error !== undefined) {
    return failure(outcome.error, 'rolled back, nothing committed');
  }
  const notes = [];
  program.save(message, monitor);
  if (!file.isVersioned()) {
    release();
    file.addToVersionControl(message, true, monitor);
  }
  else if (file.modifiedSinceCheckout()) {
    release();
    file.checkin(checkinHandler(message, true), true, monitor);
  }
  else {
    notes.push('Nothing to commit.');
    return success(outcome.value, notes);
  }
  // Ghidra swaps a program that stays open during a check-in for a detached
  // copy, so it was released and is opened again.
  openView();
  clearState();
  notes.push(`Committed v${file.getLatestVersion()}: ${message}`, 'The program was reopened: $ is cleared.');
  return success(outcome.value, notes);
};

const evaluate = async ({ code, argv = [], commit = null, timeout = 60000, wait = 120000 }) => {
  if (program === null) {
    return reply({ ok: false, error: 'No program is open: call ghidra_open first.' });
  }
  if (commit !== null && String(commit).trim().length === 0) {
    return reply({ ok: false, error: 'commit needs a message describing the change' });
  }
  let fn;
  try {
    const compiled = compile(code);
    const args = Array.from(argv, String);
    fn = (state) => compiled(state, args);
  }
  catch (err) {
    return failure(err);
  }
  if (commit === null) {
    return runWithoutCommit(fn, timeout);
  }
  if (running > 0) {
    return reply({ ok: false, error: 'A call is still running ($.pending): wait for it before committing.' });
  }
  try {
    return onServer() ? await commitOnServer(fn, String(commit), wait) : await commitLocally(fn, String(commit));
  }
  catch (err) {
    return failure(err);
  }
};

// ---- the socket ----

const operations = {
  open: ({ path: pathname }) => {
    if (running > 0) throw new Error('A call is still running ($.pending): wait for it first.');
    openFile(pathname);
    return summary();
  },
  exists: ({ path: pathname }) => {
    if (isShared) project.getProjectData().refresh(false);
    return project.getProjectData().getFile(pathname) === null ? 'no' : 'yes';
  },
  status: () => {
    if (program === null) return 'No program is open.';
    if (isShared) project.getProjectData().refresh(false);
    return [`program: ${file.getPathname()}`].concat(statusLines()).join('\n');
  },
};

// ---- the connection to a Ghidra Server ----

// The password reaches analyzeHeadless once, on standard input. To log in
// again after the connection drops (the server restarted, the laptop slept),
// the session keeps an authenticator that answers with it.
const authenticate = ({ user, password }) => {
  if (password === undefined || password === null) return 'no password given';
  try {
    const PasswordClientAuthenticator = JavaHelper.getClass('ghidra.framework.client.PasswordClientAuthenticator');
    const ClientUtil = JavaHelper.getClass('ghidra.framework.client.ClientUtil');
    ClientUtil.setClientAuthenticator(user ? new PasswordClientAuthenticator(user, password) : new PasswordClientAuthenticator(password));
    return 'ok';
  }
  catch (err) {
    // Without it the session still works; it just cannot log in again by
    // itself after the connection drops.
    return `unavailable: ${err.message || err}`;
  }
};

// Exceptions that mean the connection to the server is gone, as Javet reports
// them in error messages ("... failed with error message java.rmi....").
const CONNECTION_LOST = /java\.rmi\.(NoSuchObjectException|ConnectException|ConnectIOException)|NotConnectedException/;

// A dropped connection leaves the project without its repository files and
// the open program with dead remote handles, so after connecting again the
// file is looked up again and the program reopened.
const reconnectIfNeeded = (force) => {
  if (!isShared) return null;
  const repository = project.getRepository();
  if (!force && repository.isConnected() && !repository.hadUnexpectedDisconnect()) return null;
  if (force) {
    try {
      repository.disconnect();
    }
    catch (err) {
    }
  }
  repository.connect();
  project.getProjectData().refresh(false);
  if (file !== null) {
    const pathname = file.getPathname();
    try {
      if (program !== null) program.release(consumer);
    }
    catch (err) {
    }
    program = null;
    globalThis.currentProgram = null;
    const fresh = project.getProjectData().getFile(pathname);
    if (fresh === null) {
      file = null;
      throw new Error(`Reconnected to the Ghidra Server, but ${pathname} is no longer in the repository`);
    }
    file = fresh;
    openView();
    clearState();
    return `The connection to the Ghidra Server had dropped. Reconnected and reopened ${pathname} at v${viewVersion}: $ is cleared.`;
  }
  return 'The connection to the Ghidra Server had dropped. Reconnected.';
};

const run = async (request) => {
  if (request.code !== undefined) {
    return evaluate(request);
  }
  const operation = operations[request.op];
  if (!operation) {
    return { ok: false, error: `Unknown operation ${request.op}` };
  }
  try {
    return reply({ ok: true, result: operation(request) });
  }
  catch (err) {
    return failure(err);
  }
};

const handle = async (request) => {
  if (request.op === 'auth') {
    return { ok: true, result: authenticate(request) };
  }
  let note = null;
  try {
    note = reconnectIfNeeded(false);
  }
  catch (err) {
    return failure(err, 'the Ghidra Server could not be reached; nothing was run, try again once it is back');
  }
  let answer = await run(request);
  // The drop may only show when a call fails: connect again and run it once
  // more (a failed call changed nothing).
  if (!answer.ok && isShared && CONNECTION_LOST.test(String(answer.error))) {
    try {
      note = reconnectIfNeeded(true);
    }
    catch (err) {
      return failure(err, 'the connection to the Ghidra Server was lost and could not be restored; nothing was committed');
    }
    answer = await run(request);
  }
  if (note !== null) {
    answer.notes = [note, ...(answer.notes || [])];
  }
  return answer;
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

  const shutdown = () => {
    try {
      release();
    }
    catch (err) {
      javaConsole.error(`[ghidra.js session] closing the program failed: ${err}`);
    }
    server.close();
  };

  socket.on('close', () => {
    queue = queue.then(shutdown);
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
        if (request.op === 'close') {
          shutdown();
          socket.end(JSON.stringify({ id: request.id, ok: true, result: 'closed' }) + '\n');
          return;
        }
        const answer = await handle(request);
        socket.write(JSON.stringify({ id: request.id, ...answer }) + '\n');
      });
    }
  });
});

const socketPath = ARGV[0];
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
