// Runs inside Ghidra: analyzeHeadless <project> -postScript session.js <socket>
// with no -import and no -process, so the script gets the project and no
// program. The session opens programs itself, checks them out non-exclusively
// when they are versioned, runs each eval in its own transaction, and commits
// (checks in) on request. Code sent over the local socket runs with state kept
// on `$` between calls. With `bootstrap` it only connects a fresh local project
// to a Ghidra Server repository and exits.

const net = require('net');
const util = require('util');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const MAX_TEXT = 40000;
const MERGE_RETRIES = 3;

const monitor = currentAPI.getMonitor();
const project = currentAPI.getState().getProject();
const GhidraState = JavaHelper.getClass('ghidra.app.script.GhidraState');

if (ARGV[0] === 'bootstrap') {
  const [, host, port, repositoryName] = ARGV;
  if (project.getRepository() === null) {
    const GhidraProject = JavaHelper.getClass('ghidra.base.project.GhidraProject');
    const repository = GhidraProject.getServerRepository(host, Number(port), repositoryName, false);
    if (repository === null) {
      throw new Error(`Could not connect to the Ghidra Server at ${host}:${port}`);
    }
    project.getProjectData().convertProjectToShared(repository, monitor);
  }
  console.log('[ghidra.js session] bootstrap done');
}
else {
  runSession(ARGV[0]);
}

function runSession(socketPath) {
  const javaConsole = console;
  const output = [];
  const $ = {};
  const consumer = new (JavaHelper.getClass('java.lang.Object'))();
  const locator = project.getProjectLocator();
  const replayFile = path.join(String(locator.getLocation()), `${locator.getName()}.ghidrajs.json`);

  let file = null;
  let program = null;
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

  // ---- the replay log: changes made since the last commit, kept as code ----

  const readReplay = () => {
    try {
      return JSON.parse(fs.readFileSync(replayFile, 'utf8'));
    }
    catch (err) {
      return {};
    }
  };

  const changesOf = (pathname) => readReplay()[pathname] || [];

  const setChanges = (pathname, changes) => {
    const all = readReplay();
    if (changes.length === 0) delete all[pathname];
    else all[pathname] = changes;
    fs.writeFileSync(replayFile, JSON.stringify(all, null, 1));
  };

  // ---- programs ----

  const isShared = () => project.getRepository() !== null;

  const describeVersion = (version) =>
    `v${version.getVersion()} by ${version.getUser()}: ${version.getComment() || '(no message)'}`;

  const versionsAfter = (domainFile, base) => {
    if (!domainFile.isVersioned()) return [];
    return Array.from(domainFile.getVersionHistory())
      .filter((version) => version.getVersion() > base)
      .map(describeVersion);
  };

  const attachProgram = (opened) => {
    program = opened;
    globalThis.currentProgram = opened;
    currentAPI.set(new GhidraState(null, project, opened, null, null, null), monitor, null);
  };

  const detachProgram = () => {
    if (program !== null) {
      if (program.isChanged() && program.canSave()) {
        program.save('ghidra.js session', monitor);
      }
      program.release(consumer);
    }
    program = null;
    file = null;
    globalThis.currentProgram = null;
  };

  const ensureCheckout = (domainFile) => {
    if (domainFile.isVersioned() && !domainFile.isCheckedOut()) {
      if (!domainFile.checkout(false, monitor)) {
        throw new Error(`Could not check out ${domainFile.getPathname()}`);
      }
    }
  };

  const clearState = () => {
    for (const key of Object.keys($)) delete $[key];
  };

  const reopen = (domainFile) => {
    ensureCheckout(domainFile);
    attachProgram(domainFile.getDomainObject(consumer, true, false, monitor));
    file = domainFile;
    clearState();
  };

  // Ghidra swaps a program that is open while it is checked in or added to
  // version control for a detached copy, so the session saves and releases
  // the program first and opens it again afterwards. Objects kept on `$`
  // would point at the old copy, so `$` is cleared.
  const whileReleased = (fn) => {
    const domainFile = file;
    detachProgram();
    try {
      return fn(domainFile);
    }
    finally {
      reopen(domainFile);
    }
  };

  const REOPENED = 'The program was reopened: $ is cleared.';

  const openFile = (pathname) => {
    if (isShared()) {
      project.getProjectData().refresh(false);
    }
    const domainFile = project.getProjectData().getFile(pathname);
    if (domainFile === null) {
      throw new Error(`No file ${pathname} in the project`);
    }
    detachProgram();
    reopen(domainFile);
  };

  const summary = () => {
    const lines = [
      `program: ${file.getPathname()}`,
      `format: ${program.getExecutableFormat()}`,
      `language: ${program.getLanguageID().getIdAsString()}`,
      `compiler: ${program.getCompilerSpec().getCompilerSpecID().getIdAsString()}`,
      `image base: ${program.getImageBase()}`,
      `functions: ${program.getFunctionManager().getFunctionCount()}`,
    ];
    return lines.concat(statusLines()).join('\n');
  };

  const statusLines = () => {
    const lines = [];
    const pending = changesOf(file.getPathname()).length;
    if (!file.isVersioned()) {
      lines.push('version control: none yet (the first commit adds the file)');
    }
    else {
      lines.push(`version: v${file.getVersion()} checked out (latest v${file.getLatestVersion()})`);
      const newer = versionsAfter(file, file.getVersion());
      if (newer.length > 0) {
        lines.push(`newer versions on the server: ${newer.join(' | ')}`);
      }
      if (isShared()) {
        const mine = file.getCheckoutStatus();
        const others = Array.from(file.getCheckouts())
          .filter((checkout) => mine === null || String(checkout.getCheckoutId()) !== String(mine.getCheckoutId()))
          .map((checkout) => `${checkout.getUser()}${String(checkout.getCheckoutType()) === 'EXCLUSIVE' ? ' (exclusive)' : ''}`);
        if (others.length > 0) {
          lines.push(`also checked out by: ${others.join(', ')}`);
        }
      }
    }
    lines.push(`uncommitted changes: ${pending}`);
    if (pending === 0 && file.isVersioned() && file.modifiedSinceCheckout()) {
      lines.push('the checkout also has changes not made through this tool: commit them from the Ghidra GUI, or drop them with ghidra_update discard_local');
    }
    return lines;
  };

  // ---- evaluating code ----

  // eval and new Function are disabled in Javet; vm compiles through the
  // script compiler instead. A lone expression is returned as is, anything
  // else is the body of an async function where `return` gives the result.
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

  // Each call runs in its own transaction: committed when it returns, rolled
  // back when it throws. A call that changed the program is recorded so it can
  // be replayed onto a newer version when others committed first.
  const runInTransaction = (code, fn) => {
    const target = program;
    const before = target.getModificationNumber();
    const id = target.startTransaction('ghidra.js session');
    running += 1;
    const finish = (ok) => {
      running -= 1;
      target.endTransaction(id, ok);
      if (ok && target === program && target.getModificationNumber() !== before) {
        setChanges(file.getPathname(), changesOf(file.getPathname()).concat([code]));
      }
    };
    return Promise.resolve()
      .then(() => fn($))
      .then((value) => {
        finish(true);
        return value;
      }, (err) => {
        finish(false);
        throw err;
      });
  };

  const evaluate = async ({ code, timeout = 60000 }) => {
    if (program === null) {
      return { ok: false, error: 'No program is open: call ghidra_open first.', output: takeOutput() };
    }
    let fn;
    try {
      fn = compile(code);
    }
    catch (err) {
      return { ok: false, error: describeError(err), output: takeOutput() };
    }

    const work = runInTransaction(code, fn);
    const timedOut = Symbol('timeout');
    let timer;
    const deadline = new Promise((resolve) => {
      timer = setTimeout(() => resolve(timedOut), timeout);
    });

    try {
      const value = await Promise.race([work, deadline]);
      if (value === timedOut) {
        $.pending = work;
        work.catch(() => {});
        return {
          ok: true,
          result: `Still running after ${timeout} ms. The promise is kept in $.pending: await it in a later call. Its transaction stays open until it ends.`,
          output: takeOutput(),
        };
      }
      $._ = value;
      return { ok: true, result: truncate(show(value)), output: takeOutput() };
    }
    catch (err) {
      return { ok: false, error: `${describeError(err)}\n(this call's changes were rolled back)`, output: takeOutput() };
    }
    finally {
      clearTimeout(timer);
    }
  };

  // ---- commit and update ----

  const requireIdle = () => {
    if (program === null) throw new Error('No program is open: call ghidra_open first.');
    if (running > 0) throw new Error('A call is still running ($.pending): wait for it before committing or updating.');
  };

  const checkinHandler = (message) => ({
    keepCheckedOut: () => true,
    getComment: () => message,
    createKeepFile: () => false,
  });

  // Ghidra cannot merge in headless mode, so another agent's newer version is
  // taken by starting again from it: the local copy is kept as a .keep file,
  // the latest version is checked out and this session's recorded changes are
  // replayed onto it.
  const rebase = () => {
    const pathname = file.getPathname();
    const changes = changesOf(pathname);
    const oldBase = file.getVersion();
    const pulled = versionsAfter(file, oldBase);
    const domainFile = file;

    if (changes.length === 0 && domainFile.modifiedSinceCheckout()) {
      throw new Error(
        `${pathname} has local changes that were not made in this session's calls, so they cannot be replayed. ` +
        'Commit them from the Ghidra GUI (which can merge), or call ghidra_update with discard_local: true to drop them.'
      );
    }

    const keep = domainFile.modifiedSinceCheckout();
    whileReleased(() => domainFile.undoCheckout(keep));

    const replayed = [];
    const failed = [];
    for (const code of changes) {
      const id = program.startTransaction('ghidra.js replay');
      let ok = false;
      try {
        const result = vm.runInThisContext(`(($) => {\n${code}\n})`, { filename: 'session' })($);
        if (result && typeof result.then === 'function') {
          throw new Error("a change that uses await cannot be replayed: redo it by hand");
        }
        ok = true;
        replayed.push(code);
      }
      catch (err) {
        const usesAwait = err instanceof SyntaxError && /await/.test(String(err.message));
        const error = usesAwait ? 'a change that uses await cannot be replayed: redo it by hand' : describeError(err);
        failed.push({ code, error });
      }
      finally {
        program.endTransaction(id, ok);
      }
    }
    setChanges(pathname, replayed);
    return { pulled, oldBase, replayed, failed };
  };

  const describeRebase = ({ pulled, replayed, failed }) => {
    const lines = [`Pulled ${pulled.length} newer version(s): ${pulled.join(' | ') || 'none'}`];
    lines.push(`Replayed ${replayed.length} of this session's change(s) onto them; $ was cleared.`);
    if (failed.length > 0) {
      lines.push(`CONFLICTS: ${failed.length} change(s) failed to replay and are NOT in the program. ` +
        'The previous local copy is kept as a .keep file in the project.');
      for (const { code, error } of failed) {
        lines.push(`--- change:\n${code}\n--- error: ${error}`);
      }
    }
    return lines.join('\n');
  };

  const commit = ({ message }) => {
    requireIdle();
    if (!message || String(message).trim().length === 0) {
      throw new Error('A commit needs a message describing the changes');
    }
    const pathname = file.getPathname();

    if (!file.isVersioned()) {
      whileReleased((domainFile) => domainFile.addToVersionControl(message, true, monitor));
      setChanges(pathname, []);
      return `Added ${pathname} to version control as v${file.getLatestVersion()}: ${message}\n${REOPENED}`;
    }
    if (program.isChanged()) {
      program.save(message, monitor);
    }
    if (!file.modifiedSinceCheckout()) {
      return 'Nothing to commit: no changes since the last commit.';
    }

    const notes = [];
    for (let attempt = 0; attempt <= MERGE_RETRIES; attempt++) {
      if (file.getLatestVersion() > file.getVersion()) {
        const rebased = rebase();
        notes.push(describeRebase(rebased));
        if (rebased.failed.length > 0) {
          notes.push('Commit stopped because of the conflicts: review the program, redo what is missing, then commit again.');
          return notes.join('\n\n');
        }
        if (program.isChanged()) {
          program.save(message, monitor);
        }
        if (!file.modifiedSinceCheckout()) {
          notes.push('Nothing left to commit after replaying.');
          return notes.join('\n\n');
        }
      }
      try {
        whileReleased((domainFile) => domainFile.checkin(checkinHandler(message), true, monitor));
      }
      catch (err) {
        if (!String(err).includes('requires merge')) throw err;
        continue; // someone committed between the check and the check-in: go again
      }
      setChanges(pathname, []);
      notes.push(`Committed ${pathname} as v${file.getLatestVersion()}: ${message}\n${REOPENED}`);
      return notes.join('\n\n');
    }
    throw new Error('Could not commit: other commits kept arriving. Try again.');
  };

  const update = ({ discard_local: discardLocal = false }) => {
    requireIdle();
    if (!file.isVersioned()) {
      return 'This file is not under version control yet: there is nothing to update from.';
    }
    if (discardLocal) {
      const pathname = file.getPathname();
      const keep = file.modifiedSinceCheckout();
      whileReleased((domainFile) => domainFile.undoCheckout(keep));
      setChanges(pathname, []);
      return `Local changes dropped${keep ? ' (a copy is kept as a .keep file)' : ''}; now at v${file.getVersion()}.\n${REOPENED}`;
    }
    if (file.getLatestVersion() === file.getVersion()) {
      return `Already up to date at v${file.getVersion()}.`;
    }
    if (program.isChanged()) {
      program.save('ghidra.js session', monitor);
    }
    return describeRebase(rebase());
  };

  // ---- the socket ----

  const handlers = {
    open: ({ path: pathname }) => {
      requireIdleOrEmpty();
      openFile(pathname);
      return summary();
    },
    exists: ({ path: pathname }) => {
      if (isShared()) project.getProjectData().refresh(false);
      return project.getProjectData().getFile(pathname) === null ? 'no' : 'yes';
    },
    status: () => {
      if (program === null) return 'No program is open.';
      if (isShared()) project.getProjectData().refresh(false);
      return [`program: ${file.getPathname()}`].concat(statusLines()).join('\n');
    },
    commit,
    update,
  };

  function requireIdleOrEmpty() {
    if (running > 0) throw new Error('A call is still running ($.pending): wait for it first.');
  }

  const handle = async (request) => {
    if (request.code !== undefined) {
      return evaluate(request);
    }
    const handler = handlers[request.op];
    if (!handler) {
      return { ok: false, error: `Unknown operation ${request.op}` };
    }
    try {
      return { ok: true, result: handler(request), output: takeOutput() };
    }
    catch (err) {
      return { ok: false, error: describeError(err), output: takeOutput() };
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

    const shutdown = () => {
      try {
        detachProgram();
      }
      catch (err) {
        javaConsole.error(`[ghidra.js session] saving on close failed: ${err}`);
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
          const reply = await handle(request);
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
}
