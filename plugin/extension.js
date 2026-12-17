// Installs the Ghidra.js extension into Ghidra when it is missing or built for
// another Ghidra version, so the plugin needs nothing but Ghidra itself. It
// takes the release asset built for the installed Ghidra version and unpacks
// it where scripts/install.js does. No dependencies: fetch, and zlib for the
// zip.

const os = require('os');
const path = require('path');
const fs = require('fs');
const fsp = require('fs/promises');
const zlib = require('zlib');

const { systemId, exists } = require('../scripts/sys');
const { findSettingsDir } = require('../scripts/search');

const RELEASES = process.env.GHIDRAJS_RELEASES || 'https://github.com/vaguue/Ghidra.js/releases/latest/download';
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

async function download(asset) {
  if (process.env.GHIDRAJS_EXTENSION_ZIP) {
    return fsp.readFile(process.env.GHIDRAJS_EXTENSION_ZIP);
  }
  const url = `${RELEASES}/${asset}`;
  let response;
  try {
    response = await fetch(url, { redirect: 'follow' });
  }
  catch (err) {
    throw new Error(`could not download ${url}: ${err.message}`);
  }
  if (response.status === 404) {
    throw new Error(`the latest Ghidra.js release has no build of the extension for this Ghidra (${asset} at ${RELEASES})`);
  }
  if (!response.ok) {
    throw new Error(`could not download ${url}: HTTP ${response.status}`);
  }
  return Buffer.from(await response.arrayBuffer());
}

// Returns null when the extension is already there for this Ghidra version,
// or a sentence saying what was installed.
async function ensureExtension(ghidraDir) {
  const version = await ghidraVersion(ghidraDir);
  if (version === null) {
    throw new Error(`${ghidraDir} does not look like a Ghidra installation (no Ghidra/application.properties)`);
  }
  const dirs = await extensionDirs(ghidraDir);
  const found = [];
  for (const dir of dirs) {
    const installed = await installedVersion(dir);
    if (installed !== null) found.push({ dir, installed });
  }
  if (found.some(({ installed }) => installed === version)) {
    return null;
  }

  const [platform] = systemId().split('-');
  const asset = `${platform}-Ghidra.js-Javet-Ghidra_${version}.zip`;
  const manual = 'Install it by hand: npm install -g ghidra.js, or File > Install Extensions in Ghidra with the release zip.';
  let archive;
  try {
    archive = await download(asset);
  }
  catch (err) {
    throw new Error(`The Ghidra.js extension is not installed in Ghidra ${version}, and ${err.message}. ${manual}`);
  }

  const target = dirs[0];
  const staging = await fsp.mkdtemp(path.join(os.tmpdir(), 'ghidrajs-extension-'));
  try {
    await extract(archive, staging);
    const unpacked = await installedVersion(staging);
    if (unpacked === null) throw new Error(`${asset} has no ${EXTENSION}/extension.properties`);
    if (unpacked !== version) throw new Error(`${asset} is built for Ghidra ${unpacked}, not ${version}`);

    await fsp.mkdir(target, { recursive: true });
    for (const { dir } of found) {
      await fsp.rm(path.join(dir, EXTENSION), { recursive: true, force: true });
    }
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

  const replaced = found.length > 0 ? ` (replacing the one built for Ghidra ${found.map(({ installed }) => installed).join(', ')})` : '';
  return `Installed the Ghidra.js extension for Ghidra ${version} into ${target}${replaced}.`;
}

module.exports = { ensureExtension };
