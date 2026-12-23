// A small zip reader with no dependencies, for the extension archive (held in
// memory) and Ghidra's javadoc archive (read from disk one entry at a time).
// The central directory at the end of the archive lists every entry with the
// offset of its local header.

const fs = require('fs');
const zlib = require('zlib');

function readEntries(read, size) {
  const tailLength = Math.min(size, 65557);
  const tail = read(size - tailLength, tailLength);
  let eocd = -1;
  for (let i = tail.length - 22; i >= 0; i--) {
    if (tail.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd === -1) throw new Error('not a zip archive');
  const count = tail.readUInt16LE(eocd + 10);
  const directorySize = tail.readUInt32LE(eocd + 12);
  const directory = read(tail.readUInt32LE(eocd + 16), directorySize);
  const entries = [];
  let offset = 0;
  for (let n = 0; n < count; n++) {
    if (directory.readUInt32LE(offset) !== 0x02014b50) throw new Error('broken zip central directory');
    const nameLength = directory.readUInt16LE(offset + 28);
    entries.push({
      name: directory.toString('utf8', offset + 46, offset + 46 + nameLength),
      method: directory.readUInt16LE(offset + 10),
      compressedSize: directory.readUInt32LE(offset + 20),
      localOffset: directory.readUInt32LE(offset + 42),
    });
    offset += 46 + nameLength + directory.readUInt16LE(offset + 30) + directory.readUInt16LE(offset + 32);
  }
  return entries;
}

function entryData(read, entry) {
  const header = read(entry.localOffset, 30);
  const start = entry.localOffset + 30 + header.readUInt16LE(26) + header.readUInt16LE(28);
  const raw = read(start, entry.compressedSize);
  if (entry.method === 0) return raw;
  if (entry.method === 8) return zlib.inflateRawSync(raw);
  throw new Error(`unsupported zip compression ${entry.method} for ${entry.name}`);
}

function zipFromBuffer(buffer) {
  const read = (offset, length) => buffer.subarray(offset, offset + length);
  const entries = readEntries(read, buffer.length);
  return { entries, data: (entry) => entryData(read, entry) };
}

function zipFromFile(file) {
  const fd = fs.openSync(file, 'r');
  const size = fs.fstatSync(fd).size;
  const read = (offset, length) => {
    const buffer = Buffer.alloc(length);
    fs.readSync(fd, buffer, 0, length, offset);
    return buffer;
  };
  const entries = readEntries(read, size);
  return { entries, data: (entry) => entryData(read, entry), close: () => fs.closeSync(fd) };
}

module.exports = { zipFromBuffer, zipFromFile };
