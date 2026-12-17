/**
 *  Test Suite: attribute-set utils (subtraction and union of attribute lists).
 */

import { AccessControl } from '../src/index.js';
import { hasGrant, subtractAttributes, unionAttributes } from '../src/utils/index.js';
import { denies, globs, holds, leaves, rng, tree } from './globs.js';

/** The paths a list lets through, as `filter()` reads it. */
const kept = (attributes: string[]) => leaves(AccessControl.filter(tree(3), attributes)).sort();
const PATHS = leaves(tree(3));

/** Runs `check` over random lists; a list that can't be read (it throws) is skipped. */
function fuzz(seeds: number, check: (lists: string[][], label: string) => boolean) {
  const count = { read: 0, exact: 0 };
  for (let seed = 1; seed <= seeds; seed++) {
    const r = rng(seed * 104729);
    const lists = [globs(r), globs(r), globs(r)];
    try {
      // a list misread on its own, before anything is combined, says nothing here
      if (lists.some((l) => kept(l).some((p) => !holds(l, p)))) continue;
      if (check(lists, JSON.stringify({ seed, lists }))) count.exact++;
      count.read++;
    } catch (e) {
      if (!(e instanceof RangeError)) throw e;
    }
  }
  return count;
}

describe('Test Suite: attribute sets', () => {
  test('hasGrant()', () => {
    expect(hasGrant([])).toBe(false);
    expect(hasGrant(['!a', ' !b'])).toBe(false);
    expect(hasGrant(['!a', 'b'])).toBe(true);
  });

  test('subtractAttributes() never leaves what a rule denies, and rarely less than it could', () => {
    const { read, exact } = fuzz(700, ([allow, ...rules], label) => {
      const left = kept(subtractAttributes(allow, rules));
      const truth = PATHS.filter((p) => holds(allow, p) && !rules.some((d) => denies(d, p)));
      expect(
        left.filter((p) => !truth.includes(p)),
        label
      ).toEqual([]);
      return left.length === truth.length;
    });
    expect(read).toBeGreaterThan(600);
    expect(exact / read).toBeGreaterThan(0.98);
  });

  test('unionAttributes() never holds what neither list does, and rarely less than it could', () => {
    const { read, exact } = fuzz(700, ([a, b], label) => {
      const union = kept(unionAttributes(a, b));
      const truth = PATHS.filter((p) => holds(a, p) || holds(b, p));
      expect(
        union.filter((p) => !truth.includes(p)),
        label
      ).toEqual([]);
      return union.length === truth.length;
    });
    expect(read).toBeGreaterThan(600);
    expect(exact / read).toBeGreaterThan(0.9);
  });

  test('lists for array data and for an object are not combined', () => {
    for (const combine of [
      () => subtractAttributes(['*'], [['[0]']]),
      () => subtractAttributes(['a', 'b'], [['a', '![0]']]),
      () => subtractAttributes(['[*].id'], [['id']]),
      () => unionAttributes(['*', '!a'], ['[*].id'])
    ]) {
      expect(combine).toThrow('Integrity failed');
    }
    expect(subtractAttributes(['["0"].a'], [['b']])).toEqual(['["0"].a']); // a quoted key
  });

  test('lists come out in their shortest form', () => {
    expect(subtractAttributes(['*'], [['a'], ['b', 'a.x']])).toEqual(['*', '!a', '!b']);
    expect(subtractAttributes(['a', 'b'], [['c', 'b.x']])).toEqual(['a', 'b', '!b.x']);
    expect(subtractAttributes(['a', '!a.x'], [['a.x']])).toEqual(['a', '!a.x']);
    expect(subtractAttributes(['a'], [[]])).toEqual(['a']);
    expect(subtractAttributes(['!a'], [['b']])).toEqual([]); // holds nothing to take from
    expect(subtractAttributes(['a', '!a'], [['b']])).toEqual([]);
    expect(subtractAttributes(['a'], [['a'], ['b']])).toEqual([]);
    expect(subtractAttributes(['[*].a'], [['[*]'], ['[0].b']])).toEqual([]);
    expect(subtractAttributes(['*'], [['[*]']])).toEqual([]);
    expect(subtractAttributes(['["x-y"].a'], [['["x-y"].b']])).toEqual(['["x-y"].a']);
    expect(unionAttributes(['*', '!a'], ['a'])).toEqual(['*']);
    expect(unionAttributes(['*', '!a'], ['!b'])).toEqual(['*', '!a']);
    expect(unionAttributes(['!b'], ['*', '!a'])).toEqual(['*', '!a']);
    expect(unionAttributes(['!b'], ['!a'])).toEqual([]);
    expect(unionAttributes(['a', 'b.x'], ['b', 'c'])).toEqual(['a', 'b', 'c']);
  });
});
