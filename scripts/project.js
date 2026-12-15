const path = require('path');
const fs = require('fs/promises');

const { exists } = require('./sys');
const { getGhidraDir } = require('./search');

const isWindows = process.platform === 'win32';

async function findPackageRoot(start) {
  let dir = start;
  for (;;) {
    if (await exists(path.join(dir, 'package.json'))) return dir;
    const parent = path.dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
};

const sanitizeName = (raw) => String(raw).replace(/^@/, '').replace(/[^A-Za-z0-9_.-]/g, '_');

// Resolve the target project from flags, the package.json "ghidra" field, and
// defaults. `project` is a single value: a ghidra:// URL for a shared project
// ({ remote: true, url }), or a local path whose directory is the project
// location and whose basename is the project name ({ projectDir, projectName }).
async function resolveProject(argv) {
  const cwd = process.cwd();
  const pkgRoot = await findPackageRoot(cwd) || cwd;

  let pkg = {};
  try {
    pkg = JSON.parse(await fs.readFile(path.join(pkgRoot, 'package.json'), 'utf8'));
  } catch {}
  const cfg = pkg.ghidra || {};

  const connect = argv.connect || cfg.connect;
  const keystore = argv.keystore || cfg.keystore;
  const password = Boolean(argv.password);

  // Default: a project named after the package, in the package's directory.
  const projectRef = argv.project || cfg.project ||
    path.join(pkgRoot, sanitizeName(pkg.name || 'ghidra'));

  if (/^ghidra:\/\//i.test(projectRef)) {
    return { remote: true, url: projectRef.replace(/\/+$/, ''), connect, keystore, password };
  }

  const abs = path.resolve(pkgRoot, projectRef);
  return {
    remote: false,
    projectDir: path.dirname(abs),
    projectName: sanitizeName(path.basename(abs)),
    connect, keystore, password,
  };
};

// analyzeHeadless leading args: a ghidra:// URL for remote, or
// "<location> <name>" for local, with an optional in-project folder appended.
function projectArgs(proj, folder) {
  const sub = folder ? '/' + String(folder).replace(/^\/+/, '') : '';
  return proj.remote ? [proj.url + sub] : [proj.projectDir, proj.projectName + sub];
};

function connectionArgs(proj) {
  const args = [];
  if (proj.connect) args.push('-connect', proj.connect);
  if (proj.password) args.push('-p');
  if (proj.keystore) args.push('-keystore', proj.keystore);
  return args;
};

// Interpret the `binary` argument for `run`. If it names a real file on disk,
// it is the imported source -> program sits at the project root under its
// basename. Otherwise it is an in-project reference that may include a folder
// (e.g. /malware/foo.so). An explicit --folder always wins.
async function resolveProgram(binaryArg, folderFlag) {
  if (folderFlag !== undefined) {
    return { folder: folderFlag, programName: path.basename(binaryArg) };
  }
  if (await exists(path.resolve(binaryArg))) {
    return { folder: '', programName: path.basename(binaryArg) };
  }
  const norm = binaryArg.replace(/^\/+/, '');
  const dir = path.dirname(norm);
  return { folder: dir === '.' ? '' : dir, programName: path.basename(norm) };
};

async function analyzeHeadlessPath() {
  const installDir = await getGhidraDir();
  return path.join(installDir, 'support', isWindows ? 'analyzeHeadless.bat' : 'analyzeHeadless');
};

module.exports = {
  findPackageRoot,
  sanitizeName,
  resolveProject,
  projectArgs,
  connectionArgs,
  resolveProgram,
  analyzeHeadlessPath,
};
