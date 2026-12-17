// dep modules
import { NotationGlob } from 'notation';

// ----------------------
// AC ATTRIBUTE-SET UTILS
// ----------------------

// An attribute list is read as `Notation#filter()` reads it: sorted from loose
// to verbose, the last glob that covers an attribute decides whether the list
// holds it.
//
// `NotationGlob`'s own `union()` and `normalize()` are not safe on lists that
// carry negations: they may drop one that still matters. The functions here
// never hold more than they should; where a list can't be put in a form that
// `filter()` reads right, they hold less.

/**
 * A glob without its sign, kept in negated form (`!x.y`): `NotationGlob` drops
 * the trailing wildcards of a positive one, which would turn `x.*` into `x`.
 */
type Bare = NotationGlob;

/** A glob with the sign it has in a list. */
interface Signed {
  glob: Bare;
  positive: boolean;
}

/** One denied glob, with the exceptions its own rule makes under it. */
interface Denied {
  glob: Bare;
  exceptions: Bare[];
}

/** Whether an attribute set grants access (≥1 non-negated attribute). */
export function hasGrant(attributes: string[]): boolean {
  return attributes.some((a: string) => !a.trim().startsWith('!'));
}

/** Drops the sign of an attribute; trailing wildcards are kept. */
function bare(attribute: string): Bare {
  return new NotationGlob(attribute.startsWith('!') ? attribute : `!${attribute}`);
}

/** Splits a list by sign. A positive `x.*` is the same as `x`. */
function split(attributes: string[]): { positive: Bare[]; negative: Bare[] } {
  const list = attributes.map((a: string) => a.trim());
  return {
    positive: list.filter((a) => !a.startsWith('!')).map((a) => bare(new NotationGlob(a).glob)),
    negative: list.filter((a) => a.startsWith('!')).map(bare)
  };
}

/** The glob for what both globs cover; `undefined` if they have none in common. */
function intersect(a: Bare, b: Bare): Bare | undefined {
  const notes: string[] = [];
  for (let i = 0; i < Math.max(a.notes.length, b.notes.length); i++) {
    const [noteA, noteB] = [a.notes[i], b.notes[i]];
    if (noteA === undefined || noteA === noteB) notes.push(noteB);
    else if (noteB === undefined || bare(noteB).covers(`!${noteA}`)) notes.push(noteA);
    else if (bare(noteA).covers(`!${noteB}`)) notes.push(noteB);
    else return undefined;
  }
  // a bracketed note (`[0]`, `["x-y"]`) takes no dot
  return bare(notes.map((n, i) => (i === 0 || n.startsWith('[') ? n : `.${n}`)).join(''));
}

/** Whether a sorted list holds the attribute(s) the given glob stands for. */
function holds(list: Signed[], glob: Bare): boolean {
  let held = false;
  for (const item of list) if (item.glob.covers(glob.glob)) held = item.positive;
  return held;
}

/** A set of globs, each kept once. */
class Globs {
  private _map = new Map<string, Bare>();

  add(...globs: Bare[]): this {
    for (const g of globs) this._map.set(g.glob, g);
    return this;
  }

  /**
   * Signs each glob by the given verdict and sorts them in reading order. The
   * sign comes first, as it is part of the order: of two globs that are equally
   * specific, the negated one is read last.
   */
  sign(verdict: (glob: Bare) => boolean): Signed[] {
    const signed = new Map(
      [...this._map.values()].map((glob) => {
        const positive = verdict(glob);
        return [positive ? glob.absGlob : glob.glob, { glob, positive }];
      })
    );
    return NotationGlob.sort([...signed.keys()]).map((key) => signed.get(key) as Signed);
  }
}

/**
 * Throws if some of the globs are for array data (`[0].x`) and others for an
 * object: they can't both be meant for the same resource.
 */
function assertSameRoot(globs: Bare[]): void {
  const isArray = (g: Bare) => /^!\[[^'"]/.test(g.glob);
  const other = globs.find((g) => isArray(g) !== isArray(globs[0]));
  if (other) NotationGlob.normalize([globs[0].absGlob, other.absGlob]);
}

/** Parses a list in reading order; a negation wins over an equal positive glob. */
function parse(attributes: string[]): Signed[] {
  const { positive, negative } = split(attributes);
  const negated = new Set(negative.map((g) => g.glob));
  return new Globs().add(...positive, ...negative).sign((g) => !negated.has(g.glob));
}

/**
 * Parses a deny rule. A negated attribute in it is an exception to the globs of
 * the same rule that are looser and cover it. It does not touch one that is as
 * narrow, or that it only overlaps: there, the deny wins.
 */
function parseDenied(attributes: string[]): Denied[] {
  const { positive, negative } = split(attributes);
  const exceptions = split(negative.map((g) => g.absGlob)).positive;
  return positive.map((glob) => ({
    glob,
    exceptions: exceptions.filter((e) => glob.covers(e.glob) && !e.covers(glob.glob))
  }));
}

/**
 * Reduces a sorted list to the globs that matter: one that repeats what the
 * looser ones already decide is left out.
 *
 * `Notation#filter()` ignores a negation that a looser one covers, even when an
 * attribute between the two re-allows some of it (`!a`, `a.*.c`, `!a.b.c`). Such
 * a re-allowing attribute is left out as well.
 */
function reduce(list: Signed[]): Signed[] {
  const net: Signed[] = [];
  for (const item of list) {
    const { glob, positive } = item;
    if (holds(net, glob) === positive) continue;
    if (!positive) {
      const from = net.findIndex((n) => !n.positive && n.glob.covers(glob.glob));
      const readded = net.filter(
        (n, i) => from >= 0 && i > from && n.positive && intersect(n.glob, glob)
      );
      if (readded.length > 0) return reduce(list.filter((n) => !readded.includes(n)));
    }
    net.push(item);
  }
  return net;
}

/**
 * Writes a signed list out. `NotationGlob.normalize()`, which `filter()` runs,
 * never ends on a negation and an attribute that overlap without one covering
 * the other, unless a negation of the overlap is in the list; it is only looked
 * up there and doesn't change how the list is read.
 */
function write(list: Signed[]): string[] {
  const net = reduce(list);
  const positives = net.filter((n) => n.positive);
  if (positives.length === 0) return [];
  const spelled = new Set(net.map((n) => n.glob.glob));
  const pending = net.filter((n) => !n.positive).map((n) => n.glob);
  const overlaps: string[] = [];
  for (const n of pending) {
    for (const { glob } of positives) {
      const overlap = n.covers(glob.glob) || glob.covers(n.glob) ? undefined : intersect(n, glob);
      if (!overlap || spelled.has(overlap.glob)) continue;
      spelled.add(overlap.glob);
      overlaps.push(overlap.glob);
      pending.push(overlap);
    }
  }
  const attributes = [...net.map((n) => (n.positive ? n.glob.absGlob : n.glob.glob)), ...overlaps];
  // should it not end all the same, let it throw here, at the check, rather
  // than in a `filter()` that follows a granted one
  if (overlaps.length > 0) NotationGlob.normalize(attributes);
  return attributes;
}

/**
 * Subtracts deny rules from the allowed attributes: the result never holds an
 * attribute that `allowed` doesn't hold, or that one of the rules denies. e.g.
 * `['*']` minus `['x']` → `['*', '!x']`; `['name', 'x.a']` minus `['x']` →
 * `['name']`.
 *
 * The result is made of the allowed globs, narrowed to each denied glob and to
 * each exception, every one signed by whether it is allowed and not denied. A
 * glob narrowed to an exception comes with its overlap with each glob that may
 * still rule it out. An overlap is at least as specific as the globs it is made
 * of, so it is read after them and wins: nothing is re-allowed by accident.
 */
export function subtractAttributes(allowed: string[], denials: string[][]): string[] {
  const denied = denials.flatMap(parseDenied);
  if (denied.length === 0) return allowed;
  // a deny of everything, whatever the shape (object or array) of the data
  const all = denied.some((d) => ['!*', '![*]'].includes(d.glob.glob) && d.exceptions.length === 0);
  if (all) return [];

  const list = parse(allowed);
  const allow = list.filter((n) => n.positive).map((n) => n.glob);
  if (allow.length === 0) return [];
  const rulesOut = [
    ...list.filter((n) => !n.positive).map((n) => n.glob),
    ...denied.map((d) => d.glob)
  ];
  assertSameRoot([...list.map((n) => n.glob), ...denials.flat().map((a) => bare(a.trim()))]);

  const verdict = (glob: Bare) =>
    holds(list, glob) &&
    !denied.some((d) => d.glob.covers(glob.glob) && !d.exceptions.some((e) => e.covers(glob.glob)));
  const globs = new Globs().add(...list.map((n) => n.glob));
  const narrow = (glob: Bare, to: Bare) => {
    const overlap = intersect(glob, to);
    if (overlap && !verdict(overlap)) globs.add(overlap);
  };
  for (const p of allow) {
    for (const g of rulesOut) narrow(p, g);
    for (const e of denied.flatMap((d) => d.exceptions)) {
      const kept = intersect(p, e);
      if (!kept || !verdict(kept)) continue;
      globs.add(kept);
      for (const g of rulesOut) narrow(kept, g);
    }
  }
  return write(globs.sign(verdict));
}

/**
 * Unions two attribute lists: the result never holds an attribute that neither
 * of them holds.
 *
 * Made like the subtraction: every glob that holds something in either list
 * comes with its overlap with the negations of both that rule it out.
 */
export function unionAttributes(a: string[], b: string[]): string[] {
  if (!hasGrant(a)) return hasGrant(b) ? NotationGlob.union([], b) : [];
  if (!hasGrant(b)) return a;
  if (![...a, ...b].some((x) => x.trim().startsWith('!'))) return NotationGlob.union(a, b);

  const [listA, listB] = [parse(a), parse(b)];
  assertSameRoot([...listA, ...listB].map((n) => n.glob));
  const verdict = (glob: Bare) => holds(listA, glob) || holds(listB, glob);
  const all = [...listA, ...listB].map((n) => n.glob);
  const [negA, negB] = [listA, listB].map((l) => l.filter((n) => !n.positive).map((n) => n.glob));
  const globs = new Globs().add(...all);
  const narrow = (glob: Bare, to: Bare) => {
    const overlap = intersect(glob, to);
    if (overlap && !verdict(overlap)) globs.add(overlap);
    return overlap;
  };
  const held = all.filter(verdict);
  // what a list holds of a glob that the other one only partly rules out
  for (const p of [...held]) {
    for (const n of [...negA, ...negB]) {
      const overlap = p.covers(n.glob) || n.covers(p.glob) ? undefined : intersect(p, n);
      if (overlap && verdict(overlap)) held.push(overlap);
    }
  }
  globs.add(...held);
  for (const p of held) {
    for (const n of negB) narrow(p, n);
    for (const n of negA) {
      const overlap = narrow(p, n);
      if (overlap) for (const m of negB) narrow(overlap, m);
    }
  }
  return write(globs.sign(verdict));
}
