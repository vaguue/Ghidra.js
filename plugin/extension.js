// Installs the Ghidra.js extension into Ghidra when it is missing, so the
// plugin needs nothing but Ghidra itself. It takes the latest release's build
// for this platform, the one for the installed Ghidra version if there is one
// and the newest otherwise, and unpacks it where scripts/install.js does. An
// extension that is already installed is left alone, whatever its version:
// Ghidra loads extensions built for other versions (it only asks about the
// version when installing from its GUI), and they usually work. No
// dependencies: fetch, and zlib for the zip.

const os = require('os');
const path = require('path');
const fs = require('fs');
const fsp = require('fs/promises');
const zlib = require('zlib');

const { systemId, exists } = require('../scripts/sys');
const { findSettingsDir } = require('../scripts/search');

const RELEASES = process.env.GHIDRAJS_RELEASES || 'https://github.com/vaguue/Ghidra.js/releases/latest/download';
const RELEASES_API = process.env.GHIDRAJS_RELEASES_API || 'https://api.github.com/repos/vaguue/Ghidra.js/releases/latest';
const EXTENSION = 'Ghidra.js';

function readProperties(text) {
  const props = {};
  for (const line of text.split(/\r?\n/)) {
    const idx = line.indexOf('=');
    if (idx > 0 && !line.trimStart().startsWith('#')) {
      props[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    }
  }
  return props;
}

async function ghidraVersion(ghidraDir) {
  const text = await fsp.readFile(path.join(ghidraDir, 'Ghidra', 'application.properties'), 'utf8').catch(() => '');
  return readProperties(text)['application.version'] || null;
}

async function extensionDirs(ghidraDir) {
  const dirs = [path.join(ghidraDir, 'Ghidra', 'Extensions')];
  const settings = await findSettingsDir(ghidraDir);
  if (settings) dirs.unshift(path.join(settings, 'Extensions'));
  return dirs;
}

async function installedVersion(dir) {
  const text = await fsp.readFile(path.join(dir, EXTENSION, 'extension.properties'), 'utf8').catch(() => null);
  return text === null ? null : readProperties(text).version || 'unknown';
}

// ---- zip ----

// Reads a zip archive held in memory: the central directory at its end lists
// every entry with the offset of its local header.
function unzip(buffer) {
  let eocd = -1;
  for (let i = buffer.length - 22; i >= Math.max(0, buffer.length - 65557); i--) {
    if (buffer.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd === -1) throw new Error('not a zip archive');
  const count = buffer.readUInt16LE(eocd + 10);
  let offset = buffer.readUInt32LE(eocd + 16);
  const entries = [];
  for (let n = 0; n < count; n++) {
    if (buffer.readUInt32LE(offset) !== 0x02014b50) throw new Error('broken zip central directory');
    const method = buffer.readUInt16LE(offset + 10);
    const compressedSize = buffer.readUInt32LE(offset + 20);
    const nameLength = buffer.readUInt16LE(offset + 28);
    const extraLength = buffer.readUInt16LE(offset + 30);
    const commentLength = buffer.readUInt16LE(offset + 32);
    const localOffset = buffer.readUInt32LE(offset + 42);
    const name = buffer.toString('utf8', offset + 46, offset + 46 + nameLength);
    offset += 46 + nameLength + extraLength + commentLength;

    const localNameLength = buffer.readUInt16LE(localOffset + 26);
    const localExtraLength = buffer.readUInt16LE(localOffset + 28);
    const start = localOffset + 30 + localNameLength + localExtraLength;
    const raw = buffer.subarray(start, start + compressedSize);
    entries.push({
      name,
      data: () => {
        if (method === 0) return raw;
        if (method === 8) return zlib.inflateRawSync(raw);
        throw new Error(`unsupported zip compression ${method} for ${name}`);
      },
    });
  }
  return entries;
}

async function extract(buffer, target) {
  for (const entry of unzip(buffer)) {
    const name = entry.name.replace(/\\/g, '/');
    if (name.startsWith('/') || name.split('/').includes('..')) {
      throw new Error(`refusing to unpack ${entry.name}`);
    }
    const out = path.join(target, name);
    if (name.endsWith('/')) {
      await fsp.mkdir(out, { recursive: true });
      continue;
    }
    await fsp.mkdir(path.dirname(out), { recursive: true });
    await fsp.writeFile(out, entry.data());
  }
}

// ---- installing ----

const compareVersions = (a, b) => {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const diff = (pa[i] || 0) - (pb[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
};

// CI names assets <platform>-Ghidra.js-Javet-Ghidra_<Ghidra version>.zip.
async function pickAsset(platform, version) {
  const exact = `${platform}-Ghidra.js-Javet-Ghidra_${version}.zip`;
  let assets;
  try {
    const response = await fetch(RELEASES_API, { headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'ghidra.js' } });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    assets = (await response.json()).assets || [];
  }
  catch (err) {
    // Without the list, try the build for this exact version by its name.
    return { name: exact, url: `${RELEASES}/${exact}` };
  }
  const builds = assets
    .map((asset) => ({ asset, match: asset.name.match(new RegExp(`^${platform}-Ghidra\\.js-Javet-Ghidra_([\\d.]+)\\.zip$`, 'i')) }))
    .filter(({ match }) => match !== null)
    .map(({ asset, match }) => ({ name: asset.name, url: asset.browser_download_url, builtFor: match[1] }));
  if (builds.length === 0) {
    throw new Error(`the latest Ghidra.js release has no build of the extension for ${platform}`);
  }
  const chosen = builds.find((build) => build.builtFor === version) ||
    builds.sort((a, b) => compareVersions(b.builtFor, a.builtFor))[0];
  return { name: chosen.name, url: chosen.url };
}

async function download(platform, version) {
  if (process.env.GHIDRAJS_EXTENSION_ZIP) {
    return { name: path.basename(process.env.GHIDRAJS_EXTENSION_ZIP), data: await fsp.readFile(process.env.GHIDRAJS_EXTENSION_ZIP) };
  }
  const { name, url } = await pickAsset(platform, version);
  let response;
  try {
    response = await fetch(url, { redirect: 'follow' });
  }
  catch (err) {
    throw new Error(`could not download ${url}: ${err.message}`);
  }
  if (!response.ok) {
    throw new Error(`could not download ${url}: HTTP ${response.status}`);
  }
  return { name, data: Buffer.from(await response.arrayBuffer()) };
}

// Returns null when the extension is already installed, or a sentence saying
// what was installed.
async function ensureExtension(ghidraDir) {
  const version = await ghidraVersion(ghidraDir);
  if (version === null) {
    throw new Error(`${ghidraDir} does not look like a Ghidra installation (no Ghidra/application.properties)`);
  }
  const dirs = await extensionDirs(ghidraDir);
  for (const dir of dirs) {
    if (await installedVersion(dir) !== null) return null;
  }

  const [platform] = systemId().split('-');
  const manual = 'Install it by hand: npm install -g ghidra.js, or File > Install Extensions in Ghidra with the release zip.';
  let archive;
  try {
    archive = await download(platform, version);
  }
  catch (err) {
    throw new Error(`The Ghidra.js extension is not installed in Ghidra ${version}, and ${err.message}. ${manual}`);
  }

  const target = dirs[0];
  const staging = await fsp.mkdtemp(path.join(os.tmpdir(), 'ghidrajs-extension-'));
  let builtFor;
  try {
    await extract(archive.data, staging);
    builtFor = await installedVersion(staging);
    if (builtFor === null) throw new Error(`${archive.name} has no ${EXTENSION}/extension.properties`);
    await fsp.mkdir(target, { recursive: true });
    const destination = path.join(target, EXTENSION);
    if (!await exists(destination)) {
      await fsp.cp(path.join(staging, EXTENSION), destination, { recursive: true });
    }
  }
  catch (err) {
    const denied = err.code === 'EACCES' || err.code === 'EPERM';
    throw new Error(`Could not install the Ghidra.js extension into ${target}: ${err.message}.` +
      (denied ? ' Launch Ghidra once so it creates your user settings folder, or give write access to that folder.' : '') +
      ` ${manual}`);
  }
  finally {
    await fsp.rm(staging, { recursive: true, force: true });
  }

  const other = builtFor !== version ? ` It is the build for Ghidra ${builtFor}; the release has none for ${version}, and Ghidra usually runs it.` : '';
  return `Installed the Ghidra.js extension (${archive.name}) into ${target}.${other}`;
}

module.exports = { ensureExtension };
