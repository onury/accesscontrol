/**
 *  Attribute lists for the fuzz tests, and what they hold, worked out per path
 *  and without the glob library, so that its reading can be checked against it.
 */

/** Deterministic RNG (mulberry32). */
export function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const KEYS = ['a', 'b', 'c'];

/** An object nested to the given depth; each leaf is its own path. */
export const tree = (depth: number, path: string = ''): any =>
  depth === 0
    ? path
    : Object.fromEntries(KEYS.map((k) => [k, tree(depth - 1, path ? `${path}.${k}` : k)]));

export const leaves = (v: unknown): string[] =>
  typeof v === 'object' && v !== null ? Object.values(v).flatMap(leaves) : [String(v)];

const trim = (g: string) => g.replace(/(\.\*)+$/, '');

const covers = (g: string, path: string) => {
  const [notes, keys] = [g.split('.'), path.split('.')];
  return notes.length <= keys.length && notes.every((n, i) => n === '*' || n === keys[i]);
};

/** Whether a grant's list holds the path: the glob with more
 * levels decides, then the one with fewer wildcards, then the one that isn't
 * negated; but the exact negated of a glob wins over it. */
export function holds(list: string[], path: string): boolean {
  const rank = (g: string) =>
    g.split('.').length * 100 - (g.match(/\*/g) ?? []).length * 10 + (g[0] === '!' ? 0 : 1);
  const trimmed = list.map((g) => (g[0] === '!' ? g : trim(g)));
  const last = trimmed
    .filter((g) => covers(g.replace('!', ''), path) && !trimmed.includes(`!${g}`))
    .sort((a, b) => rank(a) - rank(b))
    .pop();
  return last !== undefined && last[0] !== '!';
}

/** Whether a deny names the path, and makes no exception for it. */
export function denies(list: string[], path: string): boolean {
  const exceptions = list.filter((e) => e[0] === '!').map((e) => trim(e.slice(1)));
  return list
    .filter((d) => d[0] !== '!')
    .map(trim)
    .some((d) => {
      const own = exceptions.filter((e) => covers(d, e) && !covers(e, d));
      return covers(d, path) && !own.some((e) => covers(e, path));
    });
}

/** A random attribute list: up to three levels, wildcards and negations. */
export function globs(r: () => number): string[] {
  const pick = () => KEYS[(r() * KEYS.length) | 0];
  if (r() < 0.2) return ['*'];
  const list = Array.from({ length: 1 + ((r() * 4) | 0) }, () => {
    const notes = Array.from({ length: 1 + ((r() * 3) | 0) }, () => (r() < 0.25 ? '*' : pick()));
    return (r() < 0.3 ? '!' : '') + notes.join('.');
  });
  return list.every((g) => g[0] === '!') ? ['*', ...list] : list;
}
