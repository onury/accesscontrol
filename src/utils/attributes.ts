// dep modules
import { NotationGlob } from 'notation';

// ----------------------
// AC ATTRIBUTE-SET UTILS
// ----------------------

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

/**
 * Parses a normalized list in the order `Notation#filter()` reads it: more levels
 * come after less, less wildcards after more, and of two that are equal in both,
 * the one that isn't negated comes last. The last one that covers an attribute
 * decides.
 */
function parse(attributes: string[]): Signed[] {
  const wildcards = (glob: Bare) => glob.notes.filter((n) => n === '*' || n === '[*]').length;
  return attributes
    .map((a: string) => ({ glob: bare(a), positive: !a.startsWith('!') }))
    .sort(
      (a, b) =>
        a.glob.notes.length - b.glob.notes.length ||
        wildcards(b.glob) - wildcards(a.glob) ||
        Number(a.positive) - Number(b.positive)
    );
}

/** The glob for what both globs cover; `undefined` if they have none in common. */
function intersect(a: Bare, b: Bare): Bare | undefined {
  const notes: string[] = [];
  for (let i = 0; i < Math.max(a.notes.length, b.notes.length); i++) {
    const [noteA, noteB] = [a.notes[i], b.notes[i]];
    if (noteA === undefined) notes.push(noteB);
    else if (noteB === undefined || bare(noteB).covers(`!${noteA}`)) notes.push(noteA);
    else if (bare(noteA).covers(`!${noteB}`)) notes.push(noteB);
    else return undefined;
  }
  // a bracketed note (`[0]`, `["x-y"]`) takes no dot
  return bare(notes.map((n, i) => (i === 0 || n.startsWith('[') ? n : `.${n}`)).join(''));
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
 * Subtracts deny rules from the allowed attributes: the result never holds an
 * attribute that `allowed` doesn't hold, or that one of the rules denies. e.g.
 * `['*']` minus `['x']` → `['*', '!x']`; `['name', 'x.a']` minus `['x']` →
 * `['name']`.
 *
 * Rules that make exceptions and overlap are taken one by one, each from what the
 * ones before it left. So what all of them leave alone is still there: `['*']` minus
 * `['*', '!a']` and `['*', '!*.x']` → `['a.x']`. With too many of them for that (see
 * `MAX_EXCEPTIONS`), the result can hold less; never more.
 */
export function subtractAttributes(allowed: string[], denials: string[][]): string[] {
  const rules = denials.map(parseDenied);
  const denied = rules.flat();
  if (denied.length === 0) return allowed;
  const allow = NotationGlob.normalize(allowed);
  if (allow.length === 0) return [];
  // a deny of everything, whatever the shape (object or array) of the data
  const all = denied.some((d) => ['!*', '![*]'].includes(d.glob.glob) && d.exceptions.length === 0);
  if (all) return [];
  // throws if some are for array data and others for an object: they can't both
  // be meant for the same resource
  NotationGlob.normalize([allow[0], ...denials.flat()]);

  const isPlain = (d: Denied) => d.exceptions.length === 0;
  let left = subtractBatch(allow, denied.filter(isPlain));
  for (const batch of batchesOf(rules.map((rule) => rule.filter((d) => !isPlain(d))))) {
    const exceptions = Math.max(...batch.map((d) => d.exceptions.length));
    // all at once, then: what only several exceptions together leave is not kept
    if (left.filter((a) => !a.startsWith('!')).length * exceptions > MAX_EXCEPTIONS) {
      return subtractBatch(allow, denied);
    }
    left = subtractBatch(left, batch);
  }
  return left;
}

/**
 * What several rules all leave alone is each exception of one narrowed to each of the
 * others', so their numbers multiply. Up to this many, a check takes a few milliseconds at
 * most (about 3 ms at 100, on a laptop).
 */
const MAX_EXCEPTIONS = 100;

/** Puts the rules that have nothing in common together: they can be taken at once. */
function batchesOf(rules: Denied[][]): Denied[][] {
  const batches: Denied[][] = [];
  for (const rule of rules.filter((r) => r.length > 0)) {
    const isApart = (batch: Denied[]) =>
      !batch.some((a) => rule.some((b) => mayOverlap(a.glob, b.glob)));
    const batch = batches.find(isApart);
    if (batch) batch.push(...rule);
    else batches.push([...rule]);
  }
  return batches;
}

/** Whether the globs can cover the same attribute; a quick check, `true` if in doubt. */
function mayOverlap(a: Bare, b: Bare): boolean {
  const isName = (note: string) => /^[^*[]/.test(note);
  return a.notes.every((note, i) => {
    const other = b.notes[i] ?? note;
    return note === other || !isName(note) || !isName(other);
  });
}

/**
 * Subtracts the denied globs from a normalized list.
 *
 * The result is made of the allowed globs, narrowed to each denied glob and to
 * each exception, every one signed by whether it is allowed and not denied. A
 * glob narrowed to an exception comes with its overlap with each glob that may
 * still rule it out. An overlap is narrower than the globs it is made of, so it
 * is read after them and wins: nothing is re-allowed by accident.
 */
function subtractBatch(allow: string[], denied: Denied[]): string[] {
  if (denied.length === 0 || allow.length === 0) return allow;
  const list = parse(allow);
  const isHeld = (glob: Bare) => {
    const last = list.filter((n) => n.glob.covers(glob.glob)).pop();
    const isDenied = denied.some(
      (d) => d.glob.covers(glob.glob) && !d.exceptions.some((e) => e.covers(glob.glob))
    );
    return last?.positive === true && !isDenied;
  };
  const net = new Set<string>();
  const add = (glob: Bare) => net.add(isHeld(glob) ? glob.absGlob : glob.glob);
  const leaveOut = (glob: Bare | undefined) => {
    if (glob && !isHeld(glob)) add(glob);
  };

  const rulesOut = [
    ...list.filter((n) => !n.positive).map((n) => n.glob),
    ...denied.map((d) => d.glob)
  ];
  list.forEach((n) => {
    add(n.glob);
  });
  for (const { glob: p } of list.filter((n) => n.positive)) {
    for (const d of denied) {
      leaveOut(intersect(p, d.glob));
      for (const e of d.exceptions) {
        const kept = intersect(p, e);
        if (!kept || !isHeld(kept)) continue;
        add(kept);
        for (const g of rulesOut) leaveOut(intersect(kept, g));
      }
    }
  }
  return NotationGlob.normalize([...net]);
}
