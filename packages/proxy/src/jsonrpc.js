/**
 * Newline-delimited JSON-RPC framing, as MCP's stdio transport defines it.
 *
 * The only subtlety is that a stream boundary falls wherever the OS decides,
 * not on message boundaries: a single `data` event can carry half a message,
 * three messages, or three and a half. Buffering until a newline is the whole
 * job, and getting it wrong shows up as rare, unreproducible corruption under
 * load — so it lives here, alone, with tests.
 */

import { StringDecoder } from 'node:string_decoder';

export class LineFramer {
  constructor() {
    /**
     * A line still arriving, in the pieces it came in. Joined only once it is
     * whole: searching or copying it again for every chunk made one large
     * message cost the square of its size.
     * @type {string[]}
     */
    this._parts = [];
    // A chunk boundary can fall inside a multi-byte UTF-8 character. Decoding
    // each chunk on its own turned the two halves into U+FFFD, and the proxy
    // forwarded the mangled text upstream. The decoder holds the first half
    // back until the rest arrives.
    this._decoder = new StringDecoder('utf8');
  }

  /**
   * Feed a chunk; get back whatever complete messages it completed.
   *
   * Malformed lines are returned as `{ raw, error }` rather than thrown. A
   * proxy that dies on one bad line takes the agent down with it, and the
   * upstream server is not ours to trust.
   *
   * @param {string|Buffer} chunk
   * @returns {{ message?: unknown, raw: string, error?: Error }[]}
   */
  push(chunk) {
    const text = typeof chunk === 'string' ? chunk : this._decoder.write(chunk);
    const out = [];
    let start = 0;
    let nl;
    while ((nl = text.indexOf('\n', start)) !== -1) {
      this._parts.push(text.slice(start, nl));
      const read = readLine(this._take());
      if (read) out.push(read);
      start = nl + 1;
    }
    if (start < text.length) this._parts.push(start === 0 ? text : text.slice(start));
    return out;
  }

  /**
   * What is left when the stream ends: a last message whose sender did not
   * finish it with a newline.
   *
   * @returns {{ message?: unknown, raw: string, error?: Error }[]}
   */
  end() {
    this._parts.push(this._decoder.end());
    const read = readLine(this._take());
    return read ? [read] : [];
  }

  /** The line so far, which is then no longer held. @returns {string} */
  _take() {
    const line = this._parts.length === 1 ? this._parts[0] : this._parts.join('');
    this._parts = [];
    return line;
  }

  /** @returns {string} Any trailing partial line, for diagnostics on exit. */
  get pending() {
    return this._parts.join('');
  }
}

/**
 * @param {string} line
 * @returns {{ message?: unknown, raw: string, error?: Error } | null}  null for a blank one.
 */
function readLine(line) {
  const raw = line.replace(/\r$/, '');
  if (raw.trim() === '') return null;
  try {
    return { message: JSON.parse(raw), raw };
  } catch (err) {
    return { raw, error: /** @type {Error} */ (err) };
  }
}

/**
 * @param {unknown} msg
 * @returns {string}
 */
export function encode(msg) {
  return JSON.stringify(msg) + '\n';
}

/**
 * A request is a message with both a method and an id. Notifications have a
 * method and no id; responses have an id and no method.
 *
 * @param {any} msg
 * @returns {boolean}
 */
export function isRequest(msg) {
  return Boolean(msg) && typeof msg === 'object' && 'method' in msg && 'id' in msg && msg.id !== null;
}

/**
 * Whether a message asks for a tool to be run, answerable or not. `isRequest`
 * is not the question to ask of one: a `tools/call` with no id, or a null
 * one, is no request by the letter of JSON-RPC, and a server may run it
 * anyway.
 *
 * @param {any} msg
 * @returns {boolean}
 */
export function isToolCall(msg) {
  return Boolean(msg) && typeof msg === 'object' && !Array.isArray(msg) && msg.method === 'tools/call';
}

/**
 * @param {any} msg
 * @returns {boolean}
 */
export function isResponse(msg) {
  return (
    Boolean(msg) &&
    typeof msg === 'object' &&
    !('method' in msg) &&
    'id' in msg &&
    ('result' in msg || 'error' in msg)
  );
}

/**
 * Build the MCP-shaped "the tool did not run" reply.
 *
 * This is deliberately a successful JSON-RPC response carrying `isError`,
 * not a JSON-RPC error. The distinction matters: a protocol-level error is
 * invisible to the model, while this reaches it as tool output, so the agent
 * learns it was refused and why, and can choose a different course instead of
 * retrying the same blocked call in a loop.
 *
 * @param {string|number} id
 * @param {string} text
 * @returns {object}
 */
export function toolRefusal(id, text) {
  return {
    jsonrpc: '2.0',
    id,
    result: {
      content: [{ type: 'text', text }],
      isError: true,
    },
  };
}
