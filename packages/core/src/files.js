import fs from 'node:fs';

/**
 * Writing a log's files so that a crash, a full disk or a reader looking at
 * the wrong moment never leaves less than there was.
 *
 * Two shapes of file, two ways to write them. The append-only ones
 * (receipts, checkpoints, salts) can end in half a line when a writer dies
 * mid-write; `mendTail` deals with that before the next line goes on the end
 * of it. The ones rewritten whole (checkpoints gaining a signature, salts
 * losing the shredded ones, the keyring) go through `replaceFile`, so a
 * reader sees the old file or the new one and never an empty one.
 *
 * Everything here expects the caller to hold the log's writer lock.
 */

const NAP = new Int32Array(new SharedArrayBuffer(4));

/**
 * Replace a file's contents in one step.
 *
 * @param {string} file
 * @param {string} text
 * @param {{ mode?: number }} [opts]  Defaults to the mode it already has.
 */
export function replaceFile(file, text, opts = {}) {
  let target = file;
  let mode = opts.mode;
  try {
    // Through a symlink, not over it.
    target = fs.realpathSync(file);
    mode ??= fs.statSync(target).mode & 0o777;
  } catch {
    // Not there yet.
  }
  const tmp = `${target}.${process.pid}.tmp`;
  const fd = fs.openSync(tmp, 'w', mode ?? 0o666);
  try {
    fs.writeFileSync(fd, text);
    fs.fsyncSync(fd);
  } catch (err) {
    fs.closeSync(fd);
    fs.rmSync(tmp, { force: true });
    throw err;
  }
  fs.closeSync(fd);
  for (let attempt = 0; ; attempt++) {
    try {
      fs.renameSync(tmp, target);
      return;
    } catch (err) {
      const code = /** @type {NodeJS.ErrnoException} */ (err).code;
      // On Windows a file someone is reading cannot be replaced until they
      // close it, which is a moment.
      if (attempt < 50 && (code === 'EPERM' || code === 'EACCES' || code === 'EBUSY')) {
        Atomics.wait(NAP, 0, 0, 20);
        continue;
      }
      fs.rmSync(tmp, { force: true });
      throw err;
    }
  }
}

/**
 * Make a line-based file end in a newline, so the next line starts on its own.
 *
 * A last line with no newline is one of two things. If it parses, only its
 * newline is missing, and is added. If it does not, a writer died partway
 * through it (nothing else can be writing: the caller holds the lock). Left
 * there, the next receipt would be glued onto it and the log would read as
 * corrupt for good. It is moved to `<file>.torn` instead, not deleted: it is
 * the only trace of what was being written.
 *
 * @param {string} file
 * @param {{ keep?: boolean }} [opts]  `keep: false` drops the fragment. For
 *   the salts, where a set-aside piece would be one a later shred missed.
 * @returns {{ bytes: number, savedTo: string | null } | null}  What was set
 *   aside, or null when the file was already sound.
 */
export function mendTail(file, opts = {}) {
  let fd;
  try {
    fd = fs.openSync(file, 'r+');
  } catch (err) {
    if (/** @type {NodeJS.ErrnoException} */ (err).code === 'ENOENT') return null;
    throw err;
  }
  try {
    const { size } = fs.fstatSync(fd);
    if (size === 0) return null;
    const last = Buffer.alloc(1);
    fs.readSync(fd, last, 0, 1, size - 1);
    if (last[0] === 0x0a) return null; // The usual case, and all it costs.

    const start = lastNewline(fd, size) + 1;
    const fragment = Buffer.alloc(size - start);
    fs.readSync(fd, fragment, 0, fragment.length, start);
    const text = fragment.toString('utf8').trim();
    if (text !== '' && parses(text)) {
      fs.writeSync(fd, '\n', size);
      return null;
    }
    let savedTo = null;
    if (text !== '' && opts.keep !== false) {
      savedTo = `${file}.torn`;
      fs.appendFileSync(savedTo, Buffer.concat([fragment, Buffer.from('\n')]), { mode: 0o600 });
    }
    fs.ftruncateSync(fd, start);
    return text === '' ? null : { bytes: fragment.length, savedTo };
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * The offset of the last newline in an open file, or -1.
 *
 * @param {number} fd
 * @param {number} size
 */
function lastNewline(fd, size) {
  const buf = Buffer.alloc(64 * 1024);
  let end = size;
  while (end > 0) {
    const from = Math.max(0, end - buf.length);
    const n = fs.readSync(fd, buf, 0, end - from, from);
    const at = buf.subarray(0, n).lastIndexOf(0x0a);
    if (at !== -1) return from + at;
    end = from;
  }
  return -1;
}

/** @param {string} text */
function parses(text) {
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
}

/**
 * Append one line, durable in the order of the calls. If only part of it could be
 * written (a full disk), that part is taken back off: the caller holds the
 * lock, so nothing can have followed it.
 *
 * @param {string} file
 * @param {string} line  Without its newline.
 * @param {{ mode?: number }} [opts]
 * @returns {number}  Bytes written.
 */
export function appendLine(file, line, opts = {}) {
  const data = Buffer.from(line + '\n', 'utf8');
  const fd = fs.openSync(file, 'a', opts.mode ?? 0o666);
  try {
    const before = fs.fstatSync(fd).size;
    let written = 0;
    try {
      while (written < data.length) written += fs.writeSync(fd, data, written);
    } catch (err) {
      try {
        fs.ftruncateSync(fd, before);
      } catch {
        // Still torn; `mendTail` sets it aside before the next write.
      }
      throw err;
    }
    return data.length;
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * A line-based JSON file's rows. A last line with no newline that does not
 * parse is one still being written, or cut short: it is left out, since it
 * says nothing yet. Anything else that does not parse is an error.
 *
 * @param {string} file
 * @returns {any[]}
 */
export function readRows(file) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (err) {
    if (/** @type {NodeJS.ErrnoException} */ (err).code === 'ENOENT') return [];
    throw err;
  }
  const lines = text.split('\n');
  const rows = [];
  for (const [i, line] of lines.entries()) {
    if (line.trim() === '') continue;
    try {
      rows.push(JSON.parse(line));
    } catch (err) {
      if (i === lines.length - 1) break;
      throw new Error(`${file} line ${i + 1} is not valid JSON: ${/** @type {Error} */ (err).message}`);
    }
  }
  return rows;
}

/**
 * What a log directory asks git to leave alone. Written into the directory
 * itself, so it holds wherever the log is and however it was made: a coding
 * agent's hook makes one in the project it is working in, and the next
 * `git add -A` would otherwise publish the signing key.
 */
export const LOG_GITIGNORE = `# Vouchwell. The signing key and the commitment salts are never committed.
key.pem
salts.jsonl
# Working files, remade as needed.
append-state.json*
hook-pending.json*
hub-policy.json
hook.lock
*.torn
*.tmp
`;

/**
 * Write that file, unless there is one.
 *
 * @param {string} dir
 */
export function ignoreSecrets(dir) {
  try {
    fs.writeFileSync(`${dir}/.gitignore`, LOG_GITIGNORE, { flag: 'wx' });
  } catch (err) {
    if (/** @type {NodeJS.ErrnoException} */ (err).code !== 'EEXIST') throw err;
  }
}
