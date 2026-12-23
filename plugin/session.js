// Runs inside Ghidra: analyzeHeadless <project or ghidra:// URL> -postScript
// session.js <socket> <checkout file>, with no -import and no -process, so the script gets the
// project and no program. Code sent over the local socket runs with state kept
// on `$` between calls.
//
// Several programs can be open at once. Every request names its program, which
// becomes currentProgram for that request only: agents sharing this session
// cannot switch the program under each other. Requests run one at a time.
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
const RECONNECT_MS = 30000;

const monitor = currentAPI.getMonitor();
const project = currentAPI.getState().getProject();
const GhidraState = JavaHelper.getClass('ghidra.app.script.GhidraState');
const isShared = project.getRepository() !== null;

const javaConsole = console;
const output = [];
const consumer = new (JavaHelper.getClass('java.lang.Object'))();

// path -> { path, file, program, viewVersion, state ($), running }. A slot
// whose program is null was open and is opened again when it is next used.
const slots = new Map();

// The slot of the request being handled.
let slot = null;

// Set from the moment an exclusive checkout is granted until it has ended, so
// it can be given back if the connection or this process dies in between.
const checkoutFile = ARGV[1];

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

const onServer = () => isShared;

// A connection lost during a checkout leaves the temporary project of this
// process with a private copy in place of the server's file. Ghidra's own way
// to drop it, DomainFile.delete(), removes the server's file with its history
// if the state is not what it seemed, so the process is replaced instead.
class NeedsRestart extends Error {}

const describeVersion = (version) =>
  `v${version.getVersion()} by ${version.getUser()}: ${version.getComment() || '(no message)'}`;

const versionsAfter = (base) =>
  Array.from(slot.file.getVersionHistory())
    .filter((version) => version.getVersion() > base)
    .map(describeVersion);

const clearState = () => {
  for (const key of Object.keys(slot.state)) delete slot.state[key];
};

const makeCurrent = (program) => {
  globalThis.currentProgram = program;
  currentAPI.set(new GhidraState(null, project, program, null, null, null), monitor, null);
};

const attach = (opened) => {
  slot.program = opened;
  makeCurrent(opened);
};

const release = () => {
  const { program } = slot;
  slot.program = null;
  globalThis.currentProgram = null;
  if (program !== null) {
    try {
      if (program.isChanged() && program.canSave()) {
        program.save('ghidra.js session', monitor);
      }
    }
    finally {
      program.release(consumer);
    }
  }
};

// On a server: the latest version, read-only, with no checkout. Locally: the
// program for writing (a versioned local file is checked out, which is always
// exclusive in a local project).
const openView = () => {
  const { file } = slot;
  if (isShared) {
    project.getProjectData().refresh(false);
  }
  if (!isShared && file.isVersioned() && !file.isCheckedOut()) {
    file.checkout(true, monitor);
  }
  attach(file.getDomainObject(consumer, true, false, monitor));
  slot.viewVersion = file.isVersioned() ? file.getLatestVersion() : null;
};

const findFile = (pathname) => {
  if (isShared) {
    project.getProjectData().refresh(false);
  }
  const found = project.getProjectData().getFile(pathname);
  if (found === null) {
    throw new Error(`No file ${pathname} in the project`);
  }
  return found;
};

const busySlot = () => Array.from(slots.values()).find((other) => other.running > 0) || null;

// Makes the program at this path the current one, opening it if needed.
// Returns a note when it had been open and its state is gone.
const select = (pathname) => {
  const busy = busySlot();
  if (busy !== null && busy.path !== pathname) {
    throw new Error(`A call on ${busy.path} is still running ($.pending there), and it uses currentProgram: wait for it before working on ${pathname}.`);
  }
  slot = slots.get(pathname) || null;
  if (slot !== null && slot.program !== null) {
    makeCurrent(slot.program);
    return null;
  }
  const wasOpen = slot !== null;
  const file = findFile(pathname);
  if (isShared && !file.isVersioned()) {
    throw new NeedsRestart(`${pathname} is not under version control on the server, or a private copy hides it`);
  }
  if (slot === null) {
    slot = { path: pathname, file, program: null, viewVersion: null, state: {}, running: 0 };
  }
  slot.file = file;
  openView();
  clearState();
  slots.set(pathname, slot);
  return wasOpen ? `${pathname} was reopened: $ is empty.` : null;
};

const statusLines = () => {
  const lines = [];
  if (!slot.file.isVersioned()) {
    lines.push('version control: none yet (the first commit adds the file)');
    return lines;
  }
  if (onServer()) {
    lines.push(`reading: v${slot.viewVersion} (latest v${slot.file.getLatestVersion()})`);
    const newer = versionsAfter(slot.viewVersion);
    if (newer.length > 0) {
      lines.push(`newer versions: ${newer.join(' | ')}`);
    }
    const holders = Array.from(slot.file.getCheckouts()).map((checkout) => String(checkout.getUser()));
    if (holders.length > 0) {
      lines.push(`being changed right now by: ${holders.join(', ')}`);
    }
  }
  else {
    lines.push(`version: v${slot.file.getVersion()} (latest v${slot.file.getLatestVersion()})`);
  }
  return lines;
};

const summary = () => [
  `program: ${slot.file.getPathname()}`,
  `format: ${slot.program.getExecutableFormat()}`,
  `language: ${slot.program.getLanguageID().getIdAsString()}`,
  `compiler: ${slot.program.getCompilerSpec().getCompilerSpecID().getIdAsString()}`,
  `image base: ${slot.program.getImageBase()}`,
  `functions: ${slot.program.getFunctionManager().getFunctionCount()}`,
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
  const owner = slot;
  const target = slot.program;
  const before = target.getModificationNumber();
  const id = target.startTransaction('ghidra.js session');
  owner.running += 1;
  const finish = (ok) => {
    owner.running -= 1;
    const modified = target.getModificationNumber() !== before;
    const kept = keep(modified, ok);
    target.endTransaction(id, kept);
    return { modified, kept };
  };
  return Promise.resolve()
    .then(() => fn(owner.state))
    .then((value) => ({ value, ...finish(true) }), (error) => ({ error, ...finish(false) }));
};

const reply = (fields) => ({ ...fields, output: takeOutput() });

const failure = (error, note) => reply({ ok: false, error: `${describeError(error)}${note ? `\n(${note})` : ''}` });

const success = (value, notes = []) => {
  slot.state._ = value;
  return reply({ ok: true, result: truncate(show(value)), notes });
};

const stalenessNote = () => {
  if (!onServer()) return [];
  const newer = versionsAfter(slot.viewVersion);
  if (newer.length === 0) return [];
  return [`This ran on v${slot.viewVersion}; newer: ${newer.join(' | ')}. Call ghidra_open again to read them; calls with a commit always run on the latest version.`];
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
    slot.state.pending = work.then(({ value, error }) => {
      if (error !== undefined) throw error;
      return value;
    });
    slot.state.pending.catch(() => {});
    return reply({
      ok: true,
      result: `Still running after ${timeout} ms. The promise is kept in $.pending: await it in a later call.`,
    });
  }
  if (outcome.error !== undefined) {
    const saving = discard && /read-only/i.test(String(outcome.error));
    return failure(outcome.error, saving
      ? 'the program is read at the latest server version: do not call save(), pass commit with a message instead'
      : outcome.modified ? 'its changes were rolled back' : null);
  }
  // Saved right away, so it survives if this process dies.
  if (!discard && outcome.modified && slot.running === 0 && slot.program.canSave()) {
    slot.program.save('ghidra.js session', monitor);
  }
  const notes = stalenessNote();
  if (discard && outcome.modified) {
    notes.unshift('The program was changed, but without a commit message the changes were rolled back: run the change again with commit.');
  }
  return success(outcome.value, notes);
};

const checkoutHolders = () =>
  Array.from(slot.file.getCheckouts()).map((checkout) => String(checkout.getUser())).join(', ') || 'someone';

let held = null;

const forgetCheckout = () => {
  held = null;
  fs.rmSync(checkoutFile, { force: true });
};

// Ends a checkout this session took and could not end, because the connection
// or the process died: the server would keep it and refuse everyone else.
const endLeftoverCheckout = ({ path: pathname, checkout: id }) => {
  const file = findFile(pathname);
  const left = Array.from(file.getCheckouts()).some((each) => String(each.getCheckoutId()) === id);
  if (left) file.terminateCheckout(BigInt(id));
  return left;
};

// An exclusive checkout is granted to one client at a time; anyone else is
// refused at once, so the call retries until the holder checks in.
const acquire = async (waitMs) => {
  const started = Date.now();
  for (;;) {
    if (slot.file.checkout(true, monitor)) {
      held = { path: slot.path, checkout: String(slot.file.getCheckoutStatus().getCheckoutId()) };
      fs.writeFileSync(checkoutFile, JSON.stringify(held));
      return Date.now() - started;
    }
    if (Date.now() - started > waitMs) {
      throw new Error(
        `${slot.file.getPathname()} is being changed by ${checkoutHolders()} and was still busy after ${Math.round(waitMs / 1000)} s. ` +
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

// The check-in whose outcome is not known yet: { path, version, message, value }.
// If the connection drops around it, the version history tells whether it went
// in; running the code again without looking could commit it twice.
let unconfirmed = null;

const REOPENED = 'The program was reopened at the latest version: $ is cleared.';

const commitOnServer = async (fn, message, waitMs) => {
  const waited = await acquire(waitMs);
  const notes = waited > 1000 ? [`Waited ${Math.round(waited / 1000)} s for ${slot.path} to be free.`] : [];
  let answer;
  let checkedIn = false;
  try {
    release();
    attach(slot.file.getDomainObject(consumer, true, false, monitor));
    const base = slot.file.getVersion();
    const outcome = await inTransaction(fn, (modified, ok) => ok);
    if (outcome.error !== undefined) {
      answer = failure(outcome.error, 'rolled back, nothing committed');
    }
    else if (!outcome.modified) {
      notes.push('Nothing changed, so nothing was committed.');
      answer = success(outcome.value, notes);
    }
    else {
      const value = truncate(show(outcome.value));
      slot.program.save(message, monitor);
      release();
      unconfirmed = { path: slot.path, version: base + 1, message, value };
      slot.file.checkin(checkinHandler(message, false), true, monitor);
      checkedIn = true;
      forgetCheckout();
      notes.push(`Committed v${base + 1} on top of v${base}: ${message}`);
      answer = reply({ ok: true, result: value, notes });
    }
  }
  finally {
    if (!checkedIn) {
      // Drops the changes with the checkout, so nothing is saved first.
      if (slot.program !== null) {
        slot.program.release(consumer);
        slot.program = null;
      }
      if (slot.file.isCheckedOut()) slot.file.undoCheckout(false);
      forgetCheckout();
    }
  }
  openView();
  clearState();
  unconfirmed = null;
  answer.notes = [...(answer.notes || []), REOPENED];
  return answer;
};

const commitLocally = async (fn, message) => {
  const outcome = await inTransaction(fn, (modified, ok) => ok);
  if (outcome.error !== undefined) {
    return failure(outcome.error, 'rolled back, nothing committed');
  }
  const notes = [];
  slot.program.save(message, monitor);
  if (!slot.file.isVersioned()) {
    release();
    slot.file.addToVersionControl(message, true, monitor);
  }
  else if (slot.file.modifiedSinceCheckout()) {
    release();
    slot.file.checkin(checkinHandler(message, true), true, monitor);
  }
  else {
    notes.push('Nothing to commit.');
    return success(outcome.value, notes);
  }
  // Ghidra swaps a program that stays open during a check-in for a detached
  // copy, so it was released and is opened again.
  openView();
  clearState();
  notes.push(`Committed v${slot.file.getLatestVersion()}: ${message}`, 'The program was reopened: $ is cleared.');
  return success(outcome.value, notes);
};

const evaluate = async ({ code, argv = [], commit = null, timeout = 60000, wait = 120000 }) => {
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
  if (slot.running > 0) {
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
  // A program that is already open and current stays as it is, with its $:
  // another agent may be using it.
  open: ({ path: pathname }) => {
    const wasOpen = slots.has(pathname) && slots.get(pathname).program !== null;
    select(pathname);
    if (wasOpen && isShared) project.getProjectData().refresh(false);
    if (wasOpen && onServer() && slot.file.getLatestVersion() > slot.viewVersion) {
      if (slot.running > 0) throw new Error('A call is still running ($.pending): wait for it first.');
      release();
      openView();
      clearState();
    }
    return summary();
  },
  exists: ({ path: pathname }) => {
    if (isShared) project.getProjectData().refresh(false);
    return project.getProjectData().getFile(pathname) === null ? 'no' : 'yes';
  },
  status: () => {
    if (slots.size === 0) return 'No program is open.';
    if (isShared) project.getProjectData().refresh(false);
    return Array.from(slots.values()).map((each) => {
      try {
        if (each.program === null) select(each.path);
      }
      catch (err) {
        return `program: ${each.path}\nnot open: ${err.message}`;
      }
      slot = each;
      return [`program: ${each.path}`].concat(statusLines()).join('\n');
    }).join('\n\n');
  },
  close_program: ({ path: pathname }) => {
    if (!slots.has(pathname)) return `${pathname} is not open.`;
    slot = slots.get(pathname);
    if (slot.running > 0) throw new Error('A call is still running ($.pending): wait for it first.');
    release();
    slots.delete(pathname);
    return `Closed ${pathname}.`;
  },
  end_checkout: (leftover) => (endLeftoverCheckout(leftover) ? 'ended' : 'none left'),
  busy: () => {
    const busy = busySlot();
    return busy === null ? '' : busy.path;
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

// Connects again, for a while: a network that just came back, or a server that
// is restarting, often needs some seconds.
const connectAgain = async (repository) => {
  const deadline = Date.now() + RECONNECT_MS;
  for (;;) {
    let problem;
    try {
      repository.connect();
      if (repository.isConnected()) return;
      problem = new Error('not connected');
    }
    catch (err) {
      problem = err;
    }
    if (Date.now() > deadline || /Unauthorized|denied|LoginException/i.test(String(problem.message))) throw problem;
    await sleep(2000);
  }
};

// A dropped connection leaves the project without its repository files and
// the open programs with dead remote handles, so they are let go here and
// looked up and opened again when they are next used.
const reconnectIfNeeded = async (force) => {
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
  await connectAgain(repository);
  project.getProjectData().refresh(false);
  for (const each of slots.values()) {
    try {
      if (each.program !== null) each.program.release(consumer);
    }
    catch (err) {
    }
    each.program = null;
  }
  globalThis.currentProgram = null;
  return 'The connection to the Ghidra Server had dropped and was restored.';
};

// After a drop around a check-in: the answer if that version went in.
const confirmCommit = () => {
  if (unconfirmed === null) return null;
  const { path: pathname, version, message, value } = unconfirmed;
  unconfirmed = null;
  const me = String(project.getRepository().getUser().getName());
  const landed = Array.from(findFile(pathname).getVersionHistory()).some((each) =>
    each.getVersion() === version && String(each.getUser()) === me && String(each.getComment()) === message);
  if (!landed) return null;
  return reply({
    ok: true,
    result: value,
    notes: [`Committed v${version}: ${message}`, 'The connection dropped during the check-in; the version history shows that it went in. $ is cleared.'],
  });
};

const run = async (request) => {
  try {
    if (request.code !== undefined) {
      const note = select(request.path);
      const answer = await evaluate(request);
      if (note !== null) answer.notes = [note, ...(answer.notes || [])];
      return answer;
    }
    const operation = operations[request.op];
    if (!operation) return { ok: false, error: `Unknown operation ${request.op}` };
    return reply({ ok: true, result: operation(request) });
  }
  catch (err) {
    if (err instanceof NeedsRestart) return replaceProcess(err.message);
    return failure(err);
  }
};

// Asks plugin/mcp.js for a new Ghidra process and to send the request again.
const replaceProcess = (why) => ({ ok: false, error: why, output: takeOutput(), restart: true, rerun: true });

const handle = async (request) => {
  if (request.op === 'auth') {
    return { ok: true, result: authenticate(request) };
  }
  unconfirmed = null;
  let note = null;
  try {
    note = await reconnectIfNeeded(false);
  }
  catch (err) {
    return failure(err, 'the Ghidra Server could not be reached; nothing was run, try again once it is back');
  }
  if (held !== null) return replaceProcess('The connection dropped during an earlier commit');
  let answer = await run(request);
  // The drop may only show when a call fails: connect again and run it once
  // more, unless it was a commit that did go in.
  if (!answer.ok && isShared && (CONNECTION_LOST.test(String(answer.error)) || !project.getRepository().isConnected())) {
    const committing = unconfirmed;
    try {
      note = await reconnectIfNeeded(true);
      answer = confirmCommit();
      if (held !== null) {
        return answer === null ? replaceProcess('The connection dropped during the commit') : { ...answer, restart: true };
      }
      if (answer === null) answer = await run(request);
    }
    catch (err) {
      return failure(err, committing === null
        ? 'the connection to the Ghidra Server was lost and could not be restored; nothing was committed'
        : `the connection to the Ghidra Server was lost during the check-in of v${committing.version} and could not be restored: ` +
          'it may or may not have gone in. Look at the versions with ghidra_status before running this again');
    }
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
    for (const each of slots.values()) {
      slot = each;
      try {
        release();
      }
      catch (err) {
        javaConsole.error(`[ghidra.js session] closing ${each.path} failed: ${err}`);
      }
    }
    slots.clear();
    server.close();
  };

  socket.on('error', () => {});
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
        let answer;
        try {
          answer = await handle(request);
        }
        catch (err) {
          answer = failure(err);
        }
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
