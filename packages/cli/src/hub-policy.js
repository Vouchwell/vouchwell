import fs from 'node:fs';
import path from 'node:path';
import { Policy } from '@vouchwell/core';
import { fetchPolicy } from '@vouchwell/proxy/remote';

/**
 * The organisation's policy, from the hub, or from the last time it was.
 *
 * An agent whose hub is unreachable keeps running. It should also keep to the
 * rules it had yesterday: falling back to whatever policy file is in the
 * project, usually the starter `vw init` wrote, let a hub outage change what
 * agents were allowed to do. So the policy last fetched is kept beside the log
 * and used until the hub answers again.
 */

const FILE = 'hub-policy.json';

/**
 * @param {{ url: string, token: string, slug: string, dir: string }} a
 * @returns {Promise<{ policy: Policy | null, version?: number, fetchedAt?: string, problem?: string }>}
 *   `policy` null with no `problem`: the hub answered, and has no such policy.
 */
export async function hubPolicy(a) {
  const file = path.join(a.dir, FILE);
  let problem;
  try {
    const active = await fetchPolicy({ url: a.url, token: a.token, slug: a.slug });
    if (!active) return { policy: null };
    const policy = new Policy(active.policy);
    try {
      // Written beside and renamed, so an interrupted write is not what the
      // next outage finds.
      const tmp = `${file}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify({
        url: a.url, slug: a.slug, version: active.version, fetchedAt: new Date().toISOString(), policy: active.policy,
      }, null, 2) + '\n');
      fs.renameSync(tmp, file);
    } catch {
      // Only the next outage would miss it, and this session has the policy.
    }
    return { policy, version: active.version };
  } catch (e) {
    problem = /** @type {Error} */ (e).message;
  }
  try {
    const kept = JSON.parse(fs.readFileSync(file, 'utf8'));
    // From this hub, under this name: another's rules are not these.
    if (kept.url === a.url && kept.slug === a.slug) {
      return { policy: new Policy(kept.policy), version: kept.version, fetchedAt: kept.fetchedAt, problem };
    }
  } catch {
    // None kept, or it no longer loads.
  }
  return { policy: null, problem };
}
