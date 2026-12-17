// dep modules
import { NotationGlob } from 'notation';

// ----------------------
// AC ATTRIBUTE-SET UTILS
// ----------------------

/** A glob with its negation stripped, kept apart from the sign it carried. */
interface SignedGlob {
  /**
   * Always in negated form (`!x.y`), whatever the sign: `NotationGlob` drops
   * the trailing wildcards of a positive glob, which would turn `x.*` into `x`.
   */
  matcher: NotationGlob;
  positive: boolean;
}

/** Whether an attribute set grants access (≥1 non-negated attribute). */
export function hasGrant(attributes: string[]): boolean {
  return attributes.some((a: string) => !a.trim().startsWith('!'));
}

/** Parses a normalized attribute list, keeping its (loose to verbose) order. */
function parse(attributes: string[]): SignedGlob[] {
  return attributes.map((a: string) => {
    const positive = !a.startsWith('!');
    return { matcher: new NotationGlob(positive ? `!${a}` : a), positive };
  });
}

/**
 * Whether the list holds the attribute(s) the given glob stands for. The last
 * glob that covers it decides, as in `Notation#filter()`; none means no.
 */
function holds(list: SignedGlob[], glob: string): boolean {
  let held = false;
  for (const item of list) {
    if (item.matcher.covers(glob)) held = item.positive;
  }
  return held;
}

/**
 * The attributes both globs cover, as a (negated-form) glob; `undefined` when
 * they have none in common.
 */
function intersect(a: NotationGlob, b: NotationGlob): string | undefined {
  const [short, long] = a.notes.length <= b.notes.length ? [a.notes, b.notes] : [b.notes, a.notes];
  const notes: string[] = [];
  for (let i = 0; i < long.length; i++) {
    if (i >= short.length || new NotationGlob(`!${short[i]}`).covers(`!${long[i]}`)) {
      notes.push(long[i]);
    } else if (new NotationGlob(`!${long[i]}`).covers(`!${short[i]}`)) {
      notes.push(short[i]);
    } else {
      return undefined;
    }
  }
  // a bracketed note (`[0]`, `["x-y"]`) takes no dot
  return `!${notes.map((n, i) => (i === 0 || n.startsWith('[') ? n : `.${n}`)).join('')}`;
}

/**
 * Normalizes the attributes of a single deny rule. A negated attribute in it is
 * an exception: something this rule leaves alone. An exception for `x.*` is one
 * for `x`, and one that is also denied outright is dropped (deny wins).
 */
function normalizeDenied(denied: string[]): string[] {
  const list = denied.map((a: string) => a.trim());
  const positives = new Set(
    list.filter((a) => !a.startsWith('!')).map((a) => new NotationGlob(a).glob)
  );
  const exceptions = list
    .filter((a) => a.startsWith('!'))
    .map((a) => new NotationGlob(a.slice(1)).glob)
    .filter((a) => !positives.has(a));
  return NotationGlob.normalize([...positives, ...exceptions.map((a) => `!${a}`)]);
}

/**
 * Reduces a sorted list to the globs that matter: one that repeats what the
 * looser ones already decide is left out. (`NotationGlob.normalize()` can't do
 * this: it also drops negations that still matter, e.g. `!a.b` next to `!a`
 * when only `*.b` is allowed.)
 *
 * `Notation#filter()` ignores a negation that a looser negation covers, even
 * when an attribute between the two re-allows it (`!a`, `a.*.c`, `!a.b.c`).
 * Such a re-allowing attribute is left out as well: the list then holds less
 * than it could, never more than it should.
 */
function reduce(list: SignedGlob[]): SignedGlob[] {
  const net: SignedGlob[] = [];
  for (const item of list) {
    const { glob } = item.matcher;
    if (holds(net, glob) === item.positive) continue;
    const covering = net.filter((n) => n.matcher.covers(glob));
    if (!item.positive && covering.some((n) => !n.positive)) {
      const from = covering.findIndex((n) => !n.positive);
      const readded = covering.slice(from).filter((n) => n.positive);
      return reduce(list.filter((n) => !readded.includes(n)));
    }
    net.push(item);
  }
  return net;
}

/**
 * Subtracts the attributes of a single deny rule from the allowed ones: the
 * result holds exactly what `allowed` holds and `denied` does not, so a deny
 * can only ever take away. Both are glob lists that may carry negations; e.g.
 * allow `['*']` minus deny `['x']` → `['*', '!x']`, allow `['name', 'x.a']`
 * minus deny `['x']` → `['name']`.
 *
 * Every glob of both lists, and every intersection of them, is tested against
 * both lists and signed with the answer. For any attribute, the intersection of
 * all the globs covering it is in that set and is the most specific of them, so
 * it is the one that decides when the result is read.
 */
export function subtractAttributes(allowed: string[], denied: string[]): string[] {
  const allow = NotationGlob.normalize(allowed);
  const deny = normalizeDenied(denied);
  if (!hasGrant(allow)) return [];
  if (deny.length === 0) return allow;
  // a deny of everything, whatever the shape (object or array) of the data
  if (deny.length === 1 && (deny[0] === '*' || deny[0] === '[*]')) return [];

  const allowList = parse(allow);
  const denyList = parse(deny);

  const globs = new Map<string, NotationGlob>();
  for (const { matcher } of [...allowList, ...denyList]) globs.set(matcher.glob, matcher);
  // a Map visits the entries added while it is iterated, which closes the set
  for (const [, a] of globs) {
    for (const b of [...globs.values()]) {
      const common = intersect(a, b);
      if (common !== undefined && !globs.has(common)) globs.set(common, new NotationGlob(common));
    }
  }

  const signed = NotationGlob.sort([...globs.keys()]).map((glob) => ({
    matcher: globs.get(glob) as NotationGlob,
    positive: holds(allowList, glob) && !holds(denyList, glob)
  }));
  const net = reduce(signed);
  // normalized as `filter()` will read it, so that a list it can't read fails
  // the check itself
  return NotationGlob.normalize(
    net.map(({ matcher, positive }) => (positive ? matcher.absGlob : matcher.glob))
  );
}
