/**
 * Numbers from the environment, and timers made from them.
 *
 * `Number('six')` is NaN, and NaN is worse than an error: it compares false
 * with everything, so a typo in the retention interval turned retention off,
 * `setInterval` takes it as one millisecond, and "keep the newest NaN
 * backups" kept none. Every numeric setting is read through here.
 */

/**
 * A numeric setting, or its default when unset. Anything that is not a number,
 * or is below `min`, is an error naming the variable.
 *
 * @param {string} name
 * @param {{ min?: number, fallback?: number, env?: Record<string, string | undefined> }} [opts]
 * @returns {number}
 */
export function numberFrom(name, opts = {}) {
  const { min = 0, fallback = NaN, env = process.env } = opts;
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < min) {
    throw new Error(`${name} must be a number, ${min} or more; got ${JSON.stringify(raw)}`);
  }
  return n;
}

/** The longest delay a Node timer takes. Past it, the timer fires every millisecond. */
const LONGEST_TIMER_MS = 2 ** 31 - 1;

/**
 * Run a job on an interval, one run at a time. A failure is reported and the
 * next run still happens: an error thrown out of a timer ends the process.
 *
 * @param {number} ms
 * @param {string} name  For the log line when it fails: `<name>.failed`.
 * @param {() => unknown} job
 * @returns {NodeJS.Timeout}
 */
export function every(ms, name, job) {
  let running = false;
  const timer = setInterval(async () => {
    if (running) return;
    running = true;
    try {
      await job();
    } catch (err) {
      console.error(JSON.stringify({ level: 'error', event: `${name}.failed`, message: /** @type {Error} */ (err).message }));
    } finally {
      running = false;
    }
  }, Math.min(Math.max(ms, 1000), LONGEST_TIMER_MS));
  timer.unref();
  return timer;
}
