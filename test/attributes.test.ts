/**
 *  Test Suite: attribute-set utils (subtraction and union of attribute lists).
 */

import { NotationGlob } from 'notation';
import { AccessControl } from '../src/index.js';
import { hasGrant, subtractAttributes } from '../src/utils/index.js';
import { denies, globs, holds, leaves, rng, tree } from './globs.js';

/** The paths a list lets through, as `filter()` reads it. */
const kept = (attributes: string[]) => leaves(AccessControl.filter(tree(3), attributes)).sort();
const PATHS = leaves(tree(3));

/** Runs `check` over random lists, and counts the ones where it holds all it could. */
function fuzz(seeds: number, check: (lists: string[][], label: string) => boolean) {
  let exact = 0;
  for (let seed = 1; seed <= seeds; seed++) {
    const r = rng(seed * 104729);
    const lists = [globs(r), globs(r), globs(r)];
    if (check(lists, JSON.stringify({ seed, lists }))) exact++;
  }
  return exact / seeds;
}

describe('Test Suite: attribute sets', () => {
  test('hasGrant()', () => {
    expect(hasGrant([])).toBe(false);
    expect(hasGrant(['!a', ' !b'])).toBe(false);
    expect(hasGrant(['!a', 'b'])).toBe(true);
  });

  test('subtractAttributes() leaves all that no rule denies, and nothing else', () => {
    const exact = fuzz(700, ([allow, ...rules], label) => {
      const left = kept(subtractAttributes(allow, rules));
      const truth = PATHS.filter((p) => holds(allow, p) && !rules.some((d) => denies(d, p)));
      expect(
        left.filter((p) => !truth.includes(p)),
        label
      ).toEqual([]);
      return left.length === truth.length;
    });
    expect(exact).toBe(1);
  });

  test('the union of two lists never holds what neither list does, and rarely less than it could', () => {
    const exact = fuzz(700, ([a, b], label) => {
      const union = kept(NotationGlob.union(a, b));
      const truth = PATHS.filter((p) => holds(a, p) || holds(b, p));
      expect(
        union.filter((p) => !truth.includes(p)),
        label
      ).toEqual([]);
      return union.length === truth.length;
    });
    expect(exact).toBeGreaterThan(0.9);
  });

  test('lists for array data and for an object are not combined', () => {
    for (const combine of [
      () => subtractAttributes(['*'], [['[0]']]),
      () => subtractAttributes(['a', 'b'], [['a', '![0]']]),
      () => subtractAttributes(['[*].id'], [['id']]),
      () => NotationGlob.union(['*', '!a'], ['[*].id'])
    ]) {
      expect(combine).toThrow('Integrity failed');
    }
    expect(subtractAttributes(['["0"].a'], [['b']])).toEqual(['["0"].a']); // a quoted key
  });

  test('what an exception leaves alone is read off the grant, in its order', () => {
    const left = (allow: string[], exception: string) =>
      subtractAttributes(allow, [['*', `!${exception}`]]);
    expect(left(['*', '!a', 'a.b'], 'a.b')).toEqual(['a.b']); // more levels
    expect(left(['*', '!a.b'], 'a.b')).toEqual([]);
    expect(left(['*.*.x', '!a.b.*'], 'a.b.x')).toEqual([]); // fewer wildcards
    expect(left(['!*.*.x', 'a.b'], 'a.b.x')).toEqual([]);
    expect(left(['*', '!a.*', '*.x'], 'a.x')).toEqual(['a.x']); // a tie: not negated
    expect(left(['[*]', '![*].*.x', '[0].y.*'], '[0].y.x')).toEqual([]);
  });

  test('what several rules all leave alone is still there', () => {
    expect(
      subtractAttributes(
        ['*'],
        [
          ['*', '!a'],
          ['*', '!*.x']
        ]
      )
    ).toEqual(['a.x']);
    expect(
      subtractAttributes(
        ['*'],
        [
          ['*', '!*.b'],
          ['*', '!a.*']
        ]
      )
    ).toEqual(['a.b']);
    expect(
      subtractAttributes(
        ['*'],
        [
          ['*', '!a'],
          ['*', '!*.x'],
          ['*', '!*.*.y']
        ]
      )
    ).toEqual(['a.x.y']);
    expect(
      subtractAttributes(
        ['*'],
        [
          ['*', '!a'],
          ['*', '!b']
        ]
      )
    ).toEqual([]);
    expect(subtractAttributes(['*'], [['*', '!a'], ['a.b']])).toEqual(['a', '!a.b']);
  });

  test('with too many exceptions to combine, the result holds less, and a check stays fast', () => {
    const many = (n: number, glob: (i: number) => string) => [
      '*',
      ...Array.from({ length: n }, (_, i) => `!${glob(i)}`)
    ];
    const rules = (n: number) => [
      many(n, (i) => `a${i}`),
      many(n, (i) => `*.b${i}`),
      many(n, (i) => `*.*.c${i}`)
    ];
    expect(subtractAttributes(['*'], rules(4))).toHaveLength(4 ** 3);
    expect(subtractAttributes(['*'], rules(4))).toContain('a1.b2.c3');
    // at the limit, and over it
    expect(subtractAttributes(['*'], rules(10).slice(0, 2))).toHaveLength(100);
    expect(subtractAttributes(['*'], rules(11).slice(0, 2))).toEqual([]);
    const start = performance.now();
    expect(subtractAttributes(['*'], rules(40))).toEqual([]);
    // rules that have nothing in common are taken at once, however many
    const groups = Array.from({ length: 200 }, (_, i) => [`g${i}.*`, `!g${i}.ok`]);
    const left = subtractAttributes(['*'], groups);
    expect(left).toHaveLength(401);
    expect(left).toEqual(expect.arrayContaining(['*', '!g7', 'g7.ok']));
    expect(performance.now() - start).toBeLessThan(1500);
  });

  test('rules that overlap are never taken at once, however their globs are written', () => {
    for (const [one, two, kept] of [
      [['a', '!a.b'], ['a', '!a.*.c'], 'a.b.c'],
      [['*.a', '!*.a.b'], ['x', '!x.a'], 'x.a.b'],
      [['["a"]', '!a.b'], ['a', '!a.*.c'], 'a.b.c'],
      [['a.b', '!a.b.c'], ['a', '!a.*.c.d'], 'a.b.c.d'],
      [['z', '!z.y'], ['a', '!a.b'], 'a.b']
    ] as const) {
      // an object with nothing but that path
      const data = kept.split('.').reduceRight<any>((value, key) => ({ [key]: value }), 1);
      for (const rules of [
        [[...one], [...two]],
        [[...two], [...one]]
      ]) {
        expect(AccessControl.filter(data, subtractAttributes(['*'], rules)), kept).toEqual(data);
      }
    }
  });

  test('a deny that contradicts itself denies', () => {
    expect(subtractAttributes(['*'], [['a', '!a']])).toEqual(['*', '!a']);
    expect(subtractAttributes(['*'], [['a', '!a.*']])).toEqual(['*', '!a']);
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
    expect(NotationGlob.union(['*', '!a'], ['a'])).toEqual(['*']);
    expect(NotationGlob.union(['*', '!a'], ['!b'])).toEqual(['*', '!a']);
    expect(NotationGlob.union(['!b'], ['*', '!a'])).toEqual(['*', '!a']);
    expect(NotationGlob.union(['!b'], ['!a'])).toEqual([]);
    expect(NotationGlob.union(['a', 'b.x'], ['b', 'c'])).toEqual(['a', 'b', 'c']);
  });
});
