---
name: ghidra-scripting
description: Write and run JavaScript/TypeScript scripts for Ghidra with the Ghidra.js extension and its `ghidra.js` CLI. Use when analyzing a binary, decompiling functions, renaming/commenting, or automating Ghidra headlessly.
---

# Ghidra.js scripting

[Ghidra.js](https://github.com/vaguue/Ghidra.js) runs JavaScript/TypeScript inside
[Ghidra](https://ghidra.re/) via the Javet (Node.js/V8) engine. Scripts drive Ghidra's
Java API directly, either from Ghidra's Script Manager or headlessly through the
`ghidra.js` CLI.

## Running a script

Prefer the CLI. The model is **import once, run many**:

```bash
# Import a binary into a project (auto-analyzes once). Creates the project in cwd.
npx ghidra.js import ./target.bin

# Run a script against the already-analyzed program (JS or TS). Fast to iterate.
npx ghidra.js run analyze.ts target.bin

# Pass arguments to the script after `--` (available as the ARGV global)
npx ghidra.js run analyze.ts target.bin -- 0x1000 verbose
```

`import` runs auto-analysis; `run` reuses that analysis (`-noanalysis`) so re-running a
script is cheap. Changes a script makes are saved back into the project. To run inside the
GUI instead, add the script's folder in the Script Manager and double-click it.

## Live session (Claude Code plugin)

When the `ghidra_*` tools are available (the `ghidra-js` Claude Code plugin), prefer them
to `run`: Ghidra starts once and keeps the program open, so each call answers in
milliseconds instead of seconds.

1. `ghidra_open` with the binary's path. A file not yet in the project is imported and
   auto-analyzed first; later opens take a few seconds.
2. `ghidra_eval` as many times as needed. The same globals as in a script are there.
   - A single expression is returned as is: `currentProgram.getName()`.
   - Anything else is the body of an async function: use `return` and `await`.
   - `const`/`let` do not survive the call. Keep what later calls need on `$`, for example
     `$.decomp` for an opened `DecompInterface`. `$._` holds the last result.
   - Each call is one transaction: its changes are kept when it returns and rolled back
     when it throws. Do not call `startTransaction` yourself.
   - A call that takes longer than its `timeout_ms` keeps running; its promise is in
     `$.pending`. A synchronous loop that never ends cannot be interrupted: the session is
     killed and changes not saved are lost.
   - Return small, filtered results: names, counts, one function's code. Never dump every
     function or the whole listing.
3. `ghidra_commit` with a message after each coherent piece of work ("renamed the
   parser functions", "typed the config struct"). The first commit adds the file to
   version control. `ghidra_close` saves without committing.

After `ghidra_commit` or `ghidra_update` the program is reopened and `$` is cleared:
create a decompiler and other helpers again.

### Working with other agents on a Ghidra Server

With a `ghidra://host[:port]/repository` project, each agent works in its own checkout
under its own Ghidra Server user, taken from the environment Claude Code was started with
(`GHIDRA_SERVER_USER`, `GHIDRA_SERVER_PASSWORD_FILE` or `GHIDRA_SERVER_PASSWORD`). Never
ask for a password in the chat and never put one in a tool call.

- `ghidra_status` shows newer versions others committed (with their messages), who else
  has the program checked out, and how many of your changes are not committed.
- `ghidra_update` brings in what others committed.
- If someone committed first, `ghidra_commit` pulls their version and replays your
  changes onto it. For that, write each change so it can run again on its own: look the
  target up by address inside the same call, do not rely on objects kept on `$`, and do
  not use `await` in a call that changes the program.
- A change that no longer applies (the function was removed, the address is now data) is
  reported as a conflict and the commit stops. Look at what the other agent did, redo
  what still makes sense, and commit again. Your previous local copy stays in the project
  as a `.keep` file.

## The scripting environment

These globals are injected (same as Ghidra's Java `GhidraScript` state):

- `currentProgram` — the `Program` being analyzed. The main entry point to the API.
- `currentAPI` / `script` — the `GhidraScript` instance; use `currentAPI.getMonitor()`
  for a `TaskMonitor`.
- `currentAddress`, `currentLocation`, `currentSelection` — cursor state (may be null in
  headless runs).
- `ARGV` — array of arguments passed to the script.
- `JavaHelper.getClass('fully.qualified.ClassName')` — import any Ghidra/Java class.
- `console.log`, `require(...)`, and Node.js built-ins (`fs`, `assert`, …) all work.

Import Java classes by name and use them like JS classes:

```javascript
const DecompInterface = JavaHelper.getClass('ghidra.app.decompiler.DecompInterface');
const decompiler = new DecompInterface();
decompiler.openProgram(currentProgram);
```

## Making changes: transactions

A script (Script Manager or `ghidra.js run`) already runs inside a transaction Ghidra
opens around it, so changes (renames, comments, data types, patches) work directly and are
kept when the script ends. Code typed into the interactive console has no such
transaction: wrap changes there.

Inside a script, never end a transaction with `commit=false`: it aborts the script's own
transaction too, and every change the script made is discarded. To undo on failure, let
the script throw instead.

```javascript
const id = currentProgram.startTransaction('Rename main');
try {
  const fm = currentProgram.getFunctionManager();
  const [sym] = currentProgram.getSymbolTable().getGlobalSymbols('main');
  fm.getFunctionAt(sym.getAddress()).setComment('entry point');
} finally {
  currentProgram.endTransaction(id, true); // true = commit
}
```

## Common recipes

```javascript
// Iterate functions
const fm = currentProgram.getFunctionManager();
const it = fm.getFunctions(true); // true = forward
while (it.hasNext()) {
  const f = it.next();
  console.log(f.getName(), String(f.getEntryPoint()));
}

// Decompile the function at an address
const DecompInterface = JavaHelper.getClass('ghidra.app.decompiler.DecompInterface');
const decompiler = new DecompInterface();
decompiler.openProgram(currentProgram);
const func = fm.getFunctionContaining(currentAddress);
const res = decompiler.decompileFunction(func, 60, currentAPI.getMonitor());
if (res.decompileCompleted()) console.log(res.getDecompiledFunction().getC());
```

## Runtime constraints

The `run` CLI bundles scripts with esbuild to an IIFE for the Javet engine, so:

- **No top-level ESM `import`/`export`.** Use `require(...)` for Node modules; the Ghidra
  API comes from the injected globals above, not from imports.
- **No top-level `await`.** Wrap async work in an `(async () => { ... })()` IIFE.
- TypeScript works out of the box (esbuild strips types). Install editor typings with
  `npm install --save-dev @types/ghidra.js`.

## API reference

Do not guess Ghidra API signatures — your knowledge may be approximate for niche or newer
classes. Look them up from the installed Ghidra's own javadoc, which matches the exact
version in use:

```bash
npx ghidra.js docs DecompInterface              # class summary + method signatures
npx ghidra.js docs FunctionManager --method getFunctionAt   # one method's detail
npx ghidra.js docs ghidra.program.model.listing.Function --full
```

Pass a simple class name; if it is ambiguous the command lists fully-qualified candidates
to choose from. Good starting points: `FlatProgramAPI`, `Program`, `FunctionManager`,
`DecompInterface`. The full API is also online at
<https://ghidra.re/ghidra_docs/api/>.
