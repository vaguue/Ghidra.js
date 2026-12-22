<p align='center'>
  <img src='assets/logo.png' width='180' alt='Hacker spider'>
</p>


# Ghidra JavaScript Integration [![GitHub license](https://img.shields.io/github/license/vaguue/Ghidra.js?style=flat)](https://github.com/vaguue/Ghidra.js/blob/main/LICENSE) [![npm](https://img.shields.io/npm/v/ghidra.js)](https://www.npmjs.com/package/ghidra.js)

## Overview
This project integrates JavaScript into the Ghidra reverse-engineering framework using the [Javet](https://github.com/caoccao/Javet) library. For more details about the choice of the library, see the [Library Choice](#library-choice) section.

## Use with AI coding agents
Ghidra.js ships an [Agent Skill](https://agentskills.io/) that teaches AI coding agents (Claude Code, Cursor, Codex, and [many more](https://github.com/vercel-labs/skills)) how to write and run Ghidra.js scripts - the CLI workflow, the injected globals, transactions, and the runtime constraints. Install it into your agent with one command:

```bash
npx skills add vaguue/Ghidra.js
```

Then just ask your agent to analyze a binary, and it will know how to import it and run scripts against it. There's a bunch of similar skills and tools out there, but this one lets the agent to code in JavaScript. 

### Claude Code plugin
In Claude Code, the plugin adds a live Ghidra session to the skill: Ghidra starts once, keeps the program open, and the agent runs JavaScript against it call after call, with its variables kept in between. Each call takes milliseconds instead of a Ghidra start.

```
/plugin install ghidra-js --marketplace vaguue/Ghidra.js
```

It needs Ghidra and Node.js. If Ghidra does not have the Ghidra.js extension yet, the plugin installs it from the latest release the first time it opens a program: the build for your Ghidra version if the release has one, the newest build for your platform otherwise (Ghidra usually runs extensions built for another version). An extension you installed yourself is left as it is. Set `GHIDRAJS_EXTENSION_ZIP` to a downloaded release zip to install from a file instead. The session uses the same project as the `ghidra.js` CLI, local or a `ghidra://` repository. Its tools:

- `ghidra_open` opens a program, importing and analyzing it first if it is a new file.
- `ghidra_eval` runs TypeScript or JavaScript against an opened program, named in each call: subagents share the session, and can work on different programs without switching them under each other. With `commit: "message"` the changes it makes are committed with that message. With `save_as`, `description` and `usage`, code that ran is saved as `ghidra_scripts/<name>.ts` (in the directory Claude Code runs in) with Ghidra's script header.
- `ghidra_scripts` lists the saved scripts with their descriptions and arguments; `ghidra_run` runs one with arguments in `ARGV`. The same files run with `npx ghidra.js run ghidra_scripts/<name>.ts <program> -- <args>`.
- `ghidra_docs` shows the javadoc of a Ghidra class or method from the installed Ghidra, like `npx ghidra.js docs`; it needs no session.
- `ghidra_status` shows the open programs and newer versions others committed.
- `ghidra_close` closes one program, or the whole session.

If Ghidra dies, or the connection to a Ghidra Server drops, the next call starts it again or reconnects and reopens the program. A commit interrupted by a dropped connection is looked up in the version history before it is run again, so it does not go in twice. The log of a Ghidra that died is kept in the temporary directory as `ghidrajs-died-<time>.log`.

The plugin also puts a `ghidra-import <file>` command on the agent's PATH. The agent runs it in the background for a large binary and is told when the analysis is done. TypeScript needs Node.js 22.13 or later; the plugin strips the types with Node's own `stripTypeScriptTypes`.

On a Ghidra Server, start each agent with its own user in its environment:

```bash
GHIDRA_SERVER_USER=agent-1 GHIDRA_SERVER_PASSWORD_FILE=~/.ghidra/agent-1.pw claude
```

`GHIDRA_SERVER_PASSWORD` works too; the password is written to Ghidra's standard input and is never part of a command line or a tool call. Agents read the latest version at the same time. A `ghidra_eval` call with `commit` checks the program out exclusively, runs on the latest version, checks in and ends the checkout, as `ghidra.js run` does; when another agent is committing at that moment it retries until the program is free. If an agent dies while holding the program, the server drops its checkout once the connection is gone. Agents in other MCP clients (Codex, Cursor and so on) can use the same server: configure an MCP server with the command `npx -p ghidra.js ghidra.js-mcp` and the same environment variables.

## System Requirements
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra) framework installed
- Supported platforms: Windows (x86_64), Linux (x86_64), MacOS (x86_64 or arm64)
- (Optional) npm installed

## Getting Started
You can download the .zip archive for your platform from the Releases section. Then open your Ghidra installation, go to `File -> Install Extensions`, click the `+` symbol, and select the downloaded archive. The extension will be active in the next Ghidra launch. Alternatively, you can install via npm, ensuring Ghidra's installation folder is in your PATH (the folder containing the `ghidraRun` script). For example:

```bash
export PATH="$PATH:/path/to/your/Ghidra"
npm install -g ghidra.js
```

## Command-Line Interface
Installing the package also gives you a `ghidra.js` CLI that wraps Ghidra's `analyzeHeadless`, so you can import binaries and run scripts on them straight from the terminal — no GUI needed. Your Ghidra installation is located automatically (following the `ghidraRun` launcher, common install paths, or `GHIDRA_INSTALL_DIR`).

Run it with `npx ghidra.js <command>`, or install globally (`npm install -g ghidra.js`) and call `ghidra.js` directly.

### Quickstart
```bash
# 1. Import a binary into a Ghidra project (runs auto-analysis once)
npx ghidra.js import ./target.bin

# 2. Run a script against the analyzed program (JavaScript or TypeScript)
npx ghidra.js run analyze.ts target.bin
```
The model is **import once, run many**: `import` creates a Ghidra project in the current directory and analyzes the binary; `run` reuses that already-analyzed program, so iterating on a script is fast. Scripts get the same globals as inside Ghidra (`currentProgram`, `JavaHelper`, Node built-ins, …) — see [Example Code](#example-code). Changes a script makes are saved back into the project.

### Commands
```bash
# Import a binary (add --no-analysis to skip analysis, --overwrite to re-import)
ghidra.js import <binary> [--no-analysis] [--overwrite] [--folder <dir>]

# Run a script; pass arguments to the script after `--`
ghidra.js run <script.js|.ts> <binary> [-- <scriptArgs...>]

# Read/write project settings in the nearest package.json (git-config style)
ghidra.js config <key> [value] [--unset]      # keys: project, connect, keystore
```
The `<binary>` for `run` can be the source file path, the program's name in the project, or an in-project path like `/malware/foo.so` (or use `--folder`).

### Project configuration
With no configuration, `import`/`run` use a project named after the nearest `package.json` located in that package's directory — so the commands just work from any project. To pin a specific project, set `project` to a single path (its directory is the location, its last segment is the project name) — via `config` or a `"ghidra"` field in `package.json`:
```jsonc
// package.json
"ghidra": {
  "project": "./re/analysis"   // -> ./re/analysis.gpr, or a ghidra:// URL for a shared project
}
```

### TypeScript
`run` builds scripts with [esbuild](https://esbuild.github.io/) before handing them to Ghidra, so `.ts` files work out of the box — no manual compilation. Install the typings for editor support:
```bash
npm install --save-dev @types/ghidra.js
```
The typings in `typings/` are generated from Ghidra itself: signatures by reflection over its jars, parameter names and descriptions from its javadoc, and Java values typed the way they reach JavaScript (a `long` is a `bigint`, a `List` an array, a `Map` a plain object; iterators work with `for...of`). `JavaHelper.getClass('<fully.qualified.Name>')` is typed with the class's static members and constructors. To regenerate them against your Ghidra, with a JDK on PATH: `npm run typings`.

### Remote / shared projects
To work against a [Ghidra Server](https://ghidra.re/) repository, point `project` at a `ghidra://` URL and supply credentials:
```bash
npx ghidra.js config project ghidra://server:13100/my-repo
npx ghidra.js config connect alice
npx ghidra.js import ./target.bin --commit "initial import"
npx ghidra.js run analyze.ts target.bin
```
Connection flags (`--connect <user>`, `--password`, `--keystore <path>`) are also available per-command.

Without a terminal, for example from an agent, give the user and password in the environment: `GHIDRA_SERVER_USER`, and `GHIDRA_SERVER_PASSWORD` or `GHIDRA_SERVER_PASSWORD_FILE`. The password is then written to `analyzeHeadless -p` for you.

`run` on a `ghidra://` project needs an exclusive checkout, which fails while someone else has the program checked out. Add `--read-only` to run a script that only reads: it needs no checkout and sees the latest checked-in version.

Some Ghidra and JDK combinations (seen with Ghidra 10.4 on a recent JDK 17, not with Ghidra 12 on JDK 21) refuse a Ghidra Server's self-signed certificate with "No name matching <host> found". If you trust the server, set `GHIDRAJS_SKIP_RMI_HOSTNAME_CHECK=1`: the CLI and the plugin then start Ghidra with `-Djdk.rmi.ssl.client.enableEndpointIdentification=false` for server connections.

## Writing scripts in TypeScript inside Ghidra
When running scripts through Ghidra's own Script Manager (not the CLI), there is no build step, so TypeScript must be compiled to JavaScript first. The [`@types/ghidra.js`](#typescript) typings work the same in either case.

## Example Code
To start using the extension, refer to the following code example. More information can be found in the [Ghidra API documentation](https://ghidra.re/ghidra_docs/api/ghidra/program/flatapi/FlatProgramAPI.html). More examples can be found in the [ghidra_scripts](https://github.com/vaguue/Ghidra.js/tree/main/ghidra_scripts) folder.

```javascript
//you can use Node.js modules 
const fs = require('fs');
// JavaHelper.getClass is a helper method to import Java classes
const EmulatorHelper = JavaHelper.getClass('ghidra.app.emulator.EmulatorHelper');

const domainFile = currentProgram.getDomainFile();

console.log('Current arch:', process.arch); //Node globals are also available
console.log('Program Name:', currentProgram.getName());
console.log('Program Path:', domainFile.getPathname());
console.log('File Format:', currentProgram.getExecutableFormat());
console.log('Language:', currentProgram.getLanguageID().getIdAsString());
console.log('Compiler Spec:', currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString());

// To make changes, use Ghidra's transaction API
// This is to give users more flexibility without automatic setup
const id = currentProgram.startTransaction('Hello world comment');

const functionManager = currentProgram.getFunctionManager();

const symbols = currentProgram.getSymbolTable().getGlobalSymbols('main')
if (symbols) {
  const [mainSymbol] = symbols;
  const main = functionManager.getFunctionAt(mainSymbol.getAddress());
  main.setComment('Hello world from JavaScript');
}
else {
  console.log('[!] Main function not found');
}

currentProgram.endTransaction(id, true);
```

## Running Scripts

### Within Ghidra
To run scripts inside the Ghidra environment, follow these steps:
1. Open Ghidra and load your project.
2. Navigate to the "Script Manager" by clicking on the "Window" menu and selecting "Script Manager".
3. In the Script Manager, locate your JavaScript file. You can import your script by clicking the "Manage Script Directories" icon and adding the directory where your script is located.
4. Double-click on the script to run it, or select the script and click the "Run" button.

## Library Choice
I considered three options for the extension backend: Rhino, GraalJS, and Javet. All options were suitable to some extent, but Javet was the most fitting due to the following reasons:
- **Performance:** Javet uses the V8 engine, which can be hundreds of times faster than alternatives in my benchmarks.
- **ESM Standard:** Javet supports the latest JavaScript standards, which is a significant advantage over Rhino.
- **No JVM Alteration Needed:** This requirement significantly complicates the full use of GraalJS.

These arguments are not criticisms of the alternatives but rather my reasoning for choosing the backend for the extension. The repository still contains code for working through Rhino and GraalJS, just in case.

## Questions or Suggestions
Feel free to open any issue in the Issues section of this repository. Currently, there are no restrictions on the format.
