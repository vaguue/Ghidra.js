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
milliseconds instead of seconds. The session uses the same project as the CLI: a local
one, or a `ghidra://` repository on a Ghidra Server.

1. `ghidra_open` with the binary's path. A file not yet in the project is imported and
   auto-analyzed first, and the call waits for it. For a large binary, run
   `ghidra-import <file>` with Bash in the background instead (`--folder <dir>`,
   `--no-analysis` as needed): you are notified when the analysis is done, and can keep
   working meanwhile. In a local project close the session (`ghidra_close`) first, since a
   local project can be open in one process only.
   Several programs of one project can be open at once.
2. `ghidra_eval` as many times as needed, with `program` naming the one to work on: it is
   `currentProgram` for that call. The same globals as in a script are there.
   - A single expression is returned as is: `currentProgram.getName()`.
   - Anything else is the body of an async function: use `return` and `await`.
   - `const`/`let` do not survive the call. Keep what later calls need on `$`, for example
     `$.decomp` for an opened `DecompInterface`. `$._` holds the last result.
   - Each call is one transaction, rolled back if it throws. Do not call
     `startTransaction` or `save` yourself.
   - Return small, filtered results: names, counts, one function's code. Never dump every
     function or the whole listing.
   - TypeScript works, and is preferred for code worth keeping.
3. To change the program, pass `commit` with a message saying what the change does
   ("name the config parser", "type the header struct"). The code then runs on the latest
   version and the change is committed. After a commit the program is reopened and `$`
   is cleared: create the decompiler and other helpers again.

### Subagents and failures

Subagents of one Claude Code share the session, and their calls run one at a time.

- Every call names its program, so agents can work on different programs side by side.
  Each program has its own `$`; agents on the same program share it, so use distinct names
  (`$.agent1_decomp`) and expect it to be cleared by anyone's commit.
- A subagent that is done does not call `ghidra_close`: that would close everyone's
  programs. With `program` it closes only that one.
- If Ghidra dies or the server connection drops, make the next call as usual: it starts
  Ghidra again or reconnects, reopens the program and says that `$` is empty. Only when an
  answer says that a commit may or may not have gone in, look at `ghidra_status` before
  running it again.

### Saved scripts

Code worth running again goes to `ghidra_eval` with `save_as: "<name>"`, a `description`
(what it does and returns) and a `usage` (its arguments, or "none"). Once it ran without
error it is saved as `ghidra_scripts/<name>.ts` in the directory Claude Code runs in, with
Ghidra's script header. Write it to read its arguments from `ARGV` instead of hard-coding
addresses or names.

- `ghidra_scripts` lists the saved scripts, from earlier sessions too, with their
  descriptions and arguments; check it before writing something new. With `name` it
  returns a script's source.
- `ghidra_run` runs one with `args` (they arrive in `ARGV`), and takes `commit` like
  `ghidra_eval`.
- The same file runs outside the session: `npx ghidra.js run ghidra_scripts/<name>.ts <program> -- <args>`.
- `npx tsc -p ghidra_scripts` type-checks them against typings generated from Ghidra's own
  classes (with `typescript` and `@types/node` installed). A Java `long` arrives as a
  `bigint`, lists and arrays as arrays, maps as plain objects; Java iterators work with
  `for...of`. Classes from `JavaHelper.getClass('<fully.qualified.Name>')` are typed with
  their static members and constructors.

### Ghidra Server

On a Ghidra Server each agent works under its own user, taken from the environment Claude
Code was started with (`GHIDRA_SERVER_USER`, `GHIDRA_SERVER_PASSWORD_FILE` or
`GHIDRA_SERVER_PASSWORD`). Never ask for a password in the chat or put one in a tool call.

- Reading needs no checkout, so agents read at the same time.
- A call with `commit` takes the program for writing for the length of the call, the way
  `ghidra.js run` does, so commits from different agents take turns: a call waits while
  another agent's commit is in progress. Keep these calls short and do the analysis in
  calls without `commit` first.
- Without `commit`, changes on a server are rolled back.
- When others committed since you opened the program, results say so; call `ghidra_open`
  again to read their work. `ghidra_status` lists the newer versions with their messages.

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
version in use: with the plugin, the `ghidra_docs` tool (`class`, optionally `method` or
`full`); otherwise the CLI:

```bash
npx ghidra.js docs DecompInterface              # class summary + method signatures
npx ghidra.js docs FunctionManager --method getFunctionAt   # one method's detail
npx ghidra.js docs ghidra.program.model.listing.Function --full
```

Pass a simple class name; if it is ambiguous the command lists fully-qualified candidates
to choose from. Good starting points: `FlatProgramAPI`, `Program`, `FunctionManager`,
`DecompInterface`. The full API is also online at
<https://ghidra.re/ghidra_docs/api/>.
