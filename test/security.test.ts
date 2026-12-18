/**
 *  Test Suite: adversarial / security.
 *
 *  These tests assert *negative-space* guarantees — properties that 100% line
 *  coverage and mutation testing cannot establish, because they concern inputs
 *  the implementation never explicitly mentions: prototype-pollution gadget
 *  keys, inherited object members used as names, context that tries to spoof the
 *  query, immutability after lock(), and the "a deny/require can never widen
 *  access" safety direction. For an authorization library, a wrong answer here
 *  is a vulnerability, not a bug.
 */

import { runInNewContext } from 'node:vm';
import { AccessControl } from '../src/index.js';

/** Runs `fn`, returns the thrown error (fails if it doesn't throw). */
function grab(fn: () => unknown): any {
  try {
    fn();
  } catch (e) {
    return e;
  }
  throw new Error('expected function to throw');
}

const PROTO_GADGETS = ['__proto__', 'prototype', 'constructor'];
// inherited Object/Function members that are valid per the charset but must
// never be read off a prototype by the engine.
const INHERITED_KEYS = [
  'toString',
  'valueOf',
  'hasOwnProperty',
  'isPrototypeOf',
  'propertyIsEnumerable',
  'toLocaleString'
];

describe('Security: prototype-pollution gadget names are rejected', () => {
  test('reserved names throw at grant/deny/check/extend/setup/define time', () => {
    for (const bad of PROTO_GADGETS) {
      const ac = new AccessControl();
      expect(grab(() => ac.grant(bad).readAny('post', ['*'])).message).toContain('Reserved');
      expect(grab(() => ac.grant('u').readAny(bad, ['*'])).message).toContain('Reserved');
      expect(grab(() => ac.grant('u').action(bad, 'post', ['*'])).message).toContain('Reserved');
      expect(grab(() => ac.can(bad).readAny('post')).message).toContain('Reserved');
      expect(grab(() => ac.can('u').readAny(bad)).message).toContain('Reserved');
    }
  });

  test('reserved names rejected inside qualified group/category segments', () => {
    const ac = new AccessControl();
    expect(grab(() => ac.grant('u').readAny(`__proto__/x`)).message).toContain('Reserved');
    expect(grab(() => ac.grant('u').readAny(`x/constructor`)).message).toContain('Reserved');
  });

  test('reserved keys in a setGrants payload (DB/JSON import) are rejected', () => {
    const ac = new AccessControl();
    // an own "__proto__" key, as produced by JSON.parse (not an object literal)
    const payload = JSON.parse('{"__proto__":{"post":{"read":[{"attributes":["*"]}]}}}');
    expect(grab(() => ac.setGrants(payload)).message).toContain('Reserved');
    expect(
      grab(() => ac.setGrants({ constructor: { post: { read: [{ attributes: ['*'] }] } } } as any))
        .message
    ).toContain('Reserved');
  });

  test('no global prototype pollution after touching gadget keys', () => {
    const ac = new AccessControl();
    // each of these throws, but assert the environment stays clean regardless
    for (const bad of PROTO_GADGETS) {
      try {
        ac.grant(bad).readAny('post', ['*']);
      } catch {
        /* expected */
      }
    }
    expect(({} as any).post).toBeUndefined();
    expect(({} as any).readAny).toBeUndefined();
    expect(Object.hasOwn(Object.prototype, 'post')).toBe(false);
  });
});

describe('Security: inherited object members are safe resource/group/category names', () => {
  test('checking a resource named like an inherited member returns false, never throws', () => {
    const ac = new AccessControl();
    ac.grant('u').readAny('post', ['*']);
    for (const key of INHERITED_KEYS) {
      expect(ac.can('u').readAny(key).granted).toBe(false);
      expect(ac.check({ role: 'u', resource: key, action: 'read:any' }).granted).toBe(false);
      // and they genuinely work when actually granted
      const ac2 = new AccessControl();
      ac2.grant('u').readAny(key, ['*']);
      expect(ac2.can('u').readAny(key).granted).toBe(true);
      expect(ac2.getResources()).toContain(key);
    }
  });

  test('group()/category() introspection on inherited names yields empty, not a crash', () => {
    const ac = new AccessControl();
    ac.grant('u').readAny('post', ['*']);
    for (const key of INHERITED_KEYS) {
      expect(ac.group(key).getRoles()).toEqual([]);
      expect(ac.category(key).getResources()).toEqual([]);
    }
  });

  test('a require() gate on an inherited category name does not poison other checks', () => {
    const ac = new AccessControl();
    ac.grant('u').readAny('post', ['*']);
    ac.category('toString').require('$.x == 1'); // pathological but must not crash
    expect(ac.can('u', { x: 1 }).readAny('post').granted).toBe(true);
  });

  test('a custom-fn condition named like an inherited member is "unknown", not a builtin', async () => {
    const ac = new AccessControl();
    ac.grant('u').where({ fn: 'toString' }).readAny('post', ['*']);
    await expect(ac.can('u').readAny('post').grantedAsync).rejects.toThrow(
      'Unknown condition function'
    );
  });
});

describe('Security: context cannot spoof the query metadata', () => {
  test('context.role/resource/action/possession never override the actual query', () => {
    const ac = new AccessControl();
    ac.grant('admin').readAny('secret', ['*']);
    ac.grant('user').readAny('post', ['*']);

    // a condition reading $.role must see the *queried* role, not context.role
    const ac2 = new AccessControl();
    ac2.grant('user').where('$.role == admin').readAny('post', ['*']);
    expect(ac2.can('user', { role: 'admin' }).readAny('post').granted).toBe(false);

    // spoofing resource/action/possession in context changes nothing
    const spoof = { resource: 'secret', action: 'read', possession: 'any', roles: ['admin'] };
    expect(ac.can('user', spoof).readAny('post').granted).toBe(true); // real query still 'post'
    expect(ac.can('user', spoof).readAny('secret').granted).toBe(false); // user can't read secret
  });

  test('reserved $.now / $.tz context keys are derived, not blindly trusted for identity', () => {
    const ac = new AccessControl();
    ac.grant('u').where('$.now.year > 1999').readAny('post', ['*']);
    expect(ac.can('u').readAny('post').granted).toBe(true);
  });
});

describe('Security: notation path resolution is pollution-safe', () => {
  test('a condition path through __proto__ does not pollute or grant', () => {
    const ac = new AccessControl();
    ac.grant('u').where('$.input.__proto__.polluted == yes').readAny('post', ['*']);
    expect(ac.can('u', { input: {} }).readAny('post').granted).toBe(false);
    expect(({} as any).polluted).toBeUndefined();
  });

  test('missing / nullish paths evaluate to a clean false, not a throw', () => {
    const ac = new AccessControl();
    ac.grant('u').where('$.a.b.c.d == 1').readAny('post', ['*']);
    expect(ac.can('u', {}).readAny('post').granted).toBe(false);
    expect(ac.can('u', { a: null }).readAny('post').granted).toBe(false);
  });
});

describe('Security: lock() is a real immutability boundary', () => {
  test('getGrants() returns a frozen deep clone that cannot mutate the engine', () => {
    const ac = new AccessControl();
    ac.grant('u').readAny('post', ['*', '!secret']);
    const g = ac.getGrants() as any;
    expect(Object.isFrozen(g)).toBe(true);
    // attempting to widen via the returned object must throw (frozen) or no-op
    expect(() => {
      g.u.post.read[0].attributes.push('secret');
    }).toThrow();
    // engine decision is unchanged
    expect(ac.can('u').readAny('post').filter({ id: 1, secret: 2 })).toEqual({ id: 1 });
  });

  test('after lock(), every mutator throws and the model is frozen', () => {
    const ac = new AccessControl();
    ac.grant('u').readAny('post', ['*']);
    ac.lock();
    expect(ac.isLocked).toBe(true);
    expect(Object.isFrozen((ac as any)._grants)).toBe(true);
    expect(grab(() => ac.grant('x')).message).toContain('locked');
    // a locked instance still answers checks correctly
    expect(ac.can('u').readAny('post').granted).toBe(true);
  });

  test('Permission.attributes/roles are frozen copies (no live-reference leak)', () => {
    const ac = new AccessControl();
    ac.grant('u').readAny('post', ['*', '!secret']);
    const p = ac.can('u').readAny('post');
    expect(Object.isFrozen(p.attributes)).toBe(true);
    expect(Object.isFrozen(p.roles)).toBe(true);
    expect(() => (p.attributes as string[]).push('secret')).toThrow();
    // mutating the returned array (frozen) cannot affect a fresh query
    expect(ac.can('u').readAny('post').attributes).toEqual(['*', '!secret']);
  });
});

describe('Security: deny-overrides and wildcards never leak', () => {
  test('a negated attribute is never returned, even with a "*" grant', () => {
    const ac = new AccessControl();
    ac.grant('u').readAny('post', ['*', '!ssn']);
    const out = ac.can('u').readAny('post').filter({ id: 1, ssn: '123-45-6789' }) as any;
    expect(out.ssn).toBeUndefined();
    expect(out.id).toBe(1);
  });

  test('deny always wins over grant for the same possession (deny-overrides)', () => {
    const ac = new AccessControl();
    ac.grant('u').readAny('post', ['*']);
    ac.deny('u').readAny('post', ['secret']);
    const out = ac.can('u').readAny('post').filter({ id: 1, secret: 2 }) as any;
    expect(out.secret).toBeUndefined();
    expect(out.id).toBe(1);
  });

  test('a grant for one resource never leaks to another', () => {
    const ac = new AccessControl();
    ac.grant('u').readAny('post', ['*']);
    expect(ac.can('u').readAny('comment').granted).toBe(false);
  });

  test('a grant for one role never leaks to a sibling role', () => {
    const ac = new AccessControl();
    ac.grant('admin').readAny('post', ['*']);
    ac.grant('guest').readAny('comment', ['*']);
    expect(ac.can('guest').readAny('post').granted).toBe(false);
  });
});

describe('Security: introspection getters are inert; the engine is fault-isolated', () => {
  test('getRequirements() cannot be used to neuter a live require() gate', () => {
    const ac = new AccessControl();
    ac.grant('u').readAny('post', ['*']);
    ac.require('$.x == 1');
    expect(ac.can('u', { x: 2 }).readAny('post').granted).toBe(false); // gate active

    const req = ac.getRequirements() as any;
    // try to rewrite the returned gate to something always-true
    req.global[0][2] = 2;
    req.global.push(['$.y', '==', 1]);
    // the live gate is unchanged
    expect(ac.can('u', { x: 2 }).readAny('post').granted).toBe(false);
    expect(ac.can('u', { x: 1 }).readAny('post').granted).toBe(true);
  });

  test('a throwing audit/error listener never breaks (or alters) a decision', () => {
    const ac = new AccessControl();
    ac.grant('u').readAny('post', ['*']);
    ac.on('access', () => {
      throw new Error('boom');
    });
    ac.on('change', () => {
      throw new Error('boom');
    });
    expect(ac.can('u').readAny('post').granted).toBe(true);
    // a change-emitting mutation also survives a faulty listener
    expect(() => ac.grant('u2').readAny('post', ['*'])).not.toThrow();
  });

  test('a CIDR range read from the context never matches with a malformed or out-of-range prefix', () => {
    const ac = new AccessControl();
    ac.grant('u').where('$.ip cidr $.net').readAny('server');
    const ok = (net: string) => ac.can('u', { ip: '1.2.3.4', net }).readAny('server').granted;
    for (const net of ['10.0.0.0/', '10.0.0.0/-0', '10.0.0.0/33', '10.0.0.0/99', '10.0.0.0/ 8']) {
      expect(ok(net)).toBe(false);
    }
    expect(ok('1.2.3.0/24')).toBe(true);
    expect(ok('0.0.0.0/0')).toBe(true);
    expect(ok('1.2.3.4/32')).toBe(true);
    const inList = new AccessControl();
    inList.grant('u').where('$.ip in [$.net, 192.168.0.0/16]').readAny('server');
    expect(inList.can('u', { ip: '1.2.3.4', net: '10.0.0.0/99' }).readAny('server').granted).toBe(
      false
    );
  });

  test('an IPv4 octet with a leading zero is invalid: never matched, rejected as a literal', () => {
    const ac = new AccessControl();
    ac.grant('u').where('$.ip cidr 10.0.0.0/8').readAny('server');
    expect(ac.can('u', { ip: '10.0.0.1' }).readAny('server').granted).toBe(true);
    expect(ac.can('u', { ip: '010.0.0.1' }).readAny('server').granted).toBe(false);
    expect(ac.can('u', { ip: '10.0.00.1' }).readAny('server').granted).toBe(false);
    expect(ac.can('u', { ip: '10.0.0.0' }).readAny('server').granted).toBe(true);
    const ctx = new AccessControl();
    ctx.grant('u').where('$.ip cidr $.net').readAny('server');
    expect(ctx.can('u', { ip: '10.0.0.1', net: '010.0.0.0/8' }).readAny('server').granted).toBe(
      false
    );
    expect(
      grab(() => new AccessControl().grant('u').where('$.ip cidr 010.0.0.0/8').readAny('server'))
        .code
    ).toBe('INVALID_CONDITION');
  });

  test('permission.filter() never mutates or shares the record it is given (issue #153)', () => {
    const ac = new AccessControl();
    ac.grant('user').readAny('account', ['profile.*', '!profile.secret']);
    const record = { id: 1, profile: { name: 'x', secret: 's' } };
    const out = ac.can('user').readAny('account').filter(record) as any;
    expect(out).toEqual({ profile: { name: 'x' } });
    expect(record).toEqual({ id: 1, profile: { name: 'x', secret: 's' } });
    expect(out.profile).not.toBe(record.profile);
  });

  test('permission.filter() with a wildcard glob keeps keys that are not identifiers (notation#47)', () => {
    const ac = new AccessControl();
    ac.grant('user').readAny('account', ['*', '!name', '!items[*].brand']);
    const record = {
      name: 'Fred',
      'prop/1': 1,
      items: [
        { brand: 'Apple', model: 'iPhone' },
        { brand: 'Samsung', model: 'S26' }
      ]
    };
    expect(ac.can('user').readAny('account').filter(record)).toEqual({
      'prop/1': 1,
      items: [{ model: 'iPhone' }, { model: 'S26' }]
    });
  });

  test('permission.filter() strips a denied field under any key, special ones included (notation 3.0.4)', () => {
    const ac = new AccessControl();
    ac.grant('user').readAny('account', ['*', '!*.secret']);
    const permission = ac.can('user').readAny('account');
    ['prop/1', '', 'x\'"]y', 'a"]b', "a']b", 'a\nb'].forEach((key) => {
      const record = { [key]: { name: 'x', secret: 's' }, other: { secret: 's' } };
      expect(permission.filter(record)).toEqual({ [key]: { name: 'x' }, other: {} });
    });
  });

  test('an IP gate never opens for an address with an octet over 255 (issue #153)', () => {
    const ac = new AccessControl();
    ac.grant('admin').readAny('server');
    ac.require('$.ip cidr 10.0.0.0/8');
    expect(ac.can('admin', { ip: '10.0.0.1' }).readAny('server').granted).toBe(true);
    for (const ip of ['9.256.0.1', '9.255.255.256', '10.0.0.999']) {
      expect(ac.can('admin', { ip }).readAny('server').granted).toBe(false);
    }
    const ac2 = new AccessControl();
    ac2.grant('u').where('$.ip in ["192.168.0.0/16"]').readAny('server');
    expect(ac2.can('u', { ip: '192.168.0.1' }).readAny('server').granted).toBe(true);
    expect(ac2.can('u', { ip: '192.167.256.1' }).readAny('server').granted).toBe(false);
  });

  test('pathologically deep condition trees are rejected, not stack-overflowed', () => {
    let cond: any = ['$.x', '==', 1];
    for (let i = 0; i < 500; i++) cond = { and: [cond] };
    const ac = new AccessControl();
    expect(grab(() => ac.grant('u').where(cond).readAny('post', ['*'])).message).toContain(
      'nesting too deep'
    );
    // also rejected on the bulk import path
    expect(
      grab(
        () =>
          new AccessControl({
            u: { post: { read: [{ attributes: ['*'], condition: cond }] } }
          } as any)
      ).message
    ).toContain('nesting too deep');
  });
});

describe('Security: a deferred decision stays bound to the query that made it', () => {
  /** `user` may read `public` and delete `vault`, each behind an async condition. */
  function policy(): AccessControl {
    const ac = new AccessControl();
    ac.defineCondition('vip', async (ctx: any) => ctx.user?.vip === true);
    ac.defineCondition('admin', async (ctx: any) => ctx.user?.admin === true);
    ac.grant('user').where({ fn: 'vip' }).readAny('public', ['*']);
    ac.grant('user').where({ fn: 'admin' }).deleteAny('vault', ['*']);
    return ac;
  }
  const ctx = { user: { vip: true, admin: false } };

  test('reusing a fluent query never turns a pending deny into an allow', async () => {
    const q = policy().can('user', ctx);
    const del = q.deleteAny('vault');
    const read = q.readAny('public');
    expect(del.action).toBe('delete');
    expect(del.resource).toBe('vault');
    expect(await del.grantedAsync).toBe(false);
    expect(await read.grantedAsync).toBe(true);
  });

  test('reusing a fluent query never turns a pending allow into a deny', async () => {
    const q = policy().can('user', ctx);
    const read = q.readAny('public');
    const del = q.deleteAny('vault');
    expect(await read.grantedAsync).toBe(true);
    expect(await del.grantedAsync).toBe(false);
  });

  test('a later role set on the query never reaches a pending permission', async () => {
    const ac = policy();
    ac.grant('admin').where({ fn: 'vip' }).deleteAny('vault', ['*']);
    const q = ac.can('user', ctx);
    const del = q.deleteAny('vault');
    q.role('admin');
    expect(await del.grantedAsync).toBe(false);
  });

  test('the caller’s query object is never written into, and later changes to it never reach a check', async () => {
    const info: any = { role: 'user', resource: 'vault' };
    const del = policy().can(info, ctx).deleteAny();
    expect(info).toEqual({ role: 'user', resource: 'vault' });
    info.resource = 'public';
    info.action = 'read';
    expect(await del.grantedAsync).toBe(false);
  });

  test('a change to the caller’s query object before the action method never reaches the query', async () => {
    const ac = policy();
    ac.grant('guest').where({ fn: 'admin' }).readAny('public', ['*']);
    const info: any = { role: 'guest', resource: 'vault' };
    const q = ac.can(info, ctx);
    info.role = 'user';
    info.resource = 'public';
    expect(await q.readAny().grantedAsync).toBe(false); // guest on vault: no grant

    const arr: any = { role: ['guest'] };
    const q2 = ac.can(arr, ctx);
    arr.role.push('user');
    const p = q2.readAny('public');
    expect(p.roles).toEqual(['guest']);
    expect(await p.grantedAsync).toBe(false);

    const roles = ['guest'];
    const q3 = ac.can('user', ctx).role(roles);
    roles[0] = 'user';
    expect(await q3.readAny('public').grantedAsync).toBe(false);
  });

  test('a later change to the role array a check was made with never reaches it, its getters or its audit event', async () => {
    const ac = policy();
    // `guest` reaches `public` only behind a condition this context fails
    ac.grant('guest').where({ fn: 'admin' }).readAny('public', ['*']);
    const logged: string[][] = [];
    ac.on('access', (e: any) => logged.push(e.roles));
    const roles = ['guest'];
    const checked = ac.check({ role: roles, resource: 'public', action: 'read:any', context: ctx });
    const fluent = ac.can(roles, ctx).readAny('public');
    roles[0] = 'user';
    expect(checked.roles).toEqual(['guest']);
    expect(fluent.roles).toEqual(['guest']);
    expect(await checked.grantedAsync).toBe(false);
    expect(await fluent.grantedAsync).toBe(false);
    expect(logged).toEqual([['guest'], ['guest']]);
  });

  test('an access listener never reaches a permission’s state or a sibling check’s context', async () => {
    const ac = policy();
    ac.grant('user').readAny('plain', ['title']);
    ac.on('access', (e: any) => {
      e.roles.push('admin');
      e.attributes.push('secret');
      if (e.context?.user) e.context.user = { admin: true };
    });
    const q = ac.can('user', { user: { admin: false } });
    const del = q.deleteAny('vault'); // deferred
    const plain = q.readAny('plain'); // sync: emits now
    expect(plain.attributes).toEqual(['title']);
    expect(plain.roles).toEqual(['user']);
    expect(await del.grantedAsync).toBe(false);
  });
});

describe('Adversarial: a deny takes away exactly what it names', () => {
  /** The attributes left for `readAny` after one grant and one deny. */
  const net = (allow: string[], deny?: string[]) => {
    const ac = new AccessControl();
    ac.grant('u').readAny('post', allow).deny('u').readAny('post', deny);
    return ac.can('u').readAny('post');
  };

  test('a deny of everything revokes a grant of named attributes', () => {
    for (const deny of [undefined, ['*']]) {
      const p = net(['id', 'title', 'meta.a'], deny);
      expect(p.granted).toBe(false);
      expect(p.attributes).toEqual([]);
      expect(p.reason).toBe('no_grant');
    }
    // ... and one on array data, whose root wildcard is `[*]`
    expect(net(['[*].id'], ['[*]']).granted).toBe(false);
    expect(net(['[*].id'], ['*']).granted).toBe(false);
  });

  test('a deny reaches the narrower attributes a grant names under it', () => {
    expect(net(['id', 'meta.a'], ['meta']).attributes).toEqual(['id']);
    expect(net(['id', 'meta.a'], ['meta.*']).attributes).toEqual(['id']);
    expect(net(['id', 'meta.a'], ['*.a']).filter({ id: 1, meta: { a: 1 } })).toEqual({ id: 1 });
    expect(net(['items[0].id'], ['items[*]']).granted).toBe(false);
    expect(net(['meta["x-y"].a'], ['meta["x-y"]']).granted).toBe(false);
  });

  test('a deny and a grant that only overlap: the overlap goes', () => {
    const data = () => ({ meta: { a: 1, b: 2 }, info: { a: 3, b: 4 } });
    expect(net(['*.a'], ['meta']).filter(data())).toEqual({ meta: {}, info: { a: 3 } });
    expect(net(['meta'], ['*.a']).filter(data())).toEqual({ meta: { b: 2 } });
    expect(net(['*.a', '*.b'], ['meta']).filter(data())).toEqual({
      meta: {},
      info: { a: 3, b: 4 }
    });
  });

  test('a negated attribute on a deny is an exception, never a grant', () => {
    const data = () => ({ name: 1, secret: 2, meta: { a: 3, secret: 4 } });
    // never granted, so the exception has nothing to leave alone
    expect(net(['name'], ['meta.*', '!meta.secret']).attributes).toEqual(['name']);
    expect(net(['name'], ['!secret']).granted).toBe(false);
    expect(net(['*', '!meta'], ['meta', '!meta.secret']).filter(data())).toEqual({
      name: 1,
      secret: 2
    });
    // granted, so the deny leaves it as it was
    expect(net(['*'], ['meta.*', '!meta.secret']).filter(data())).toEqual({
      name: 1,
      secret: 2,
      meta: { secret: 4 }
    });
    expect(net(['*'], ['!secret']).filter(data())).toEqual({ secret: 2 });
    expect(net(['*'], [' !secret ']).filter(data())).toEqual({ secret: 2 });
  });

  test('an exception for the contents is one for the whole; also denied, it is dropped', () => {
    const data = () => ({ name: 1, meta: { a: 2 } });
    expect(net(['*'], ['*', '!meta.*']).filter(data())).toEqual({ meta: { a: 2 } });
    expect(net(['*'], ['meta', '!meta']).filter(data())).toEqual({ name: 1 });
    expect(net(['*'], ['meta', '!meta.*']).filter(data())).toEqual({ name: 1 });
  });

  test('denies add up: a later one never gives back what an earlier one took', () => {
    const data = () => ({ id: 1, secret: 2, salary: 3, meta: { a: 4, b: 5 } });
    const ac = new AccessControl();
    ac.grant('u').readAny('emp').deny('u').readAny('emp', ['secret']);
    ac.deny('u').readAny('emp', ['salary']);
    ac.deny({ role: 'u', resource: 'emp', action: 'read:any', attributes: ['meta', '!meta.b'] });
    ac.deny('u').readAny('emp', ['salary']); // once more, no new rule
    ac.deny('u').readAny('emp', []); // denies nothing, and lifts nothing
    expect(ac.can('u').readAny('emp').filter(data())).toEqual({ id: 1, meta: { b: 5 } });
    expect((ac.getGrants() as any).u.emp.read).toHaveLength(5);
    // and through the list form, both ways
    const rebuilt = new AccessControl(ac.getGrantsList());
    expect(rebuilt.getGrants()).toEqual(ac.getGrants());
    expect(rebuilt.can('u').readAny('emp').filter(data())).toEqual({ id: 1, meta: { b: 5 } });
    // a grant is still replaced
    ac.grant('u').readAny('emp', ['id']);
    expect(ac.can('u').readAny('emp').attributes).toEqual(['id']);
  });

  test('an attribute written in bracket notation is the same one', () => {
    const data = () => ({ id: 1, meta: { ssn: 's', a: 1 } });
    expect(net(['id', 'meta.ssn'], ['meta["ssn"]']).attributes).toEqual(['id']);
    expect(net(['id', "meta['ssn']"], ['meta.ssn']).attributes).toEqual(['id']);
    expect(net(['*', 'meta.ssn', '!meta["ssn"]'], ['id']).filter(data())).toEqual({
      meta: { a: 1 }
    });
  });

  test('a grant that layers negations holds what it says', () => {
    const list = ['*', '!meta', 'meta.profile', '!meta.profile.ssn'];
    const ac = new AccessControl();
    ac.grant('u').readAny('user', list);
    const user = { id: 1, meta: { profile: { name: 'n', ssn: 's' }, other: 1 } };
    const out = { id: 1, meta: { profile: { name: 'n' } } };
    expect(ac.can('u').readAny('user').filter(user)).toEqual(out);
    expect(AccessControl.filter(user, list)).toEqual(out);
  });

  test('an exception on one deny rule does not soften another', () => {
    const ac = new AccessControl();
    ac.grant('u').readAny('post').deny('u').readAny('post', ['meta.*', '!meta.secret']);
    ac.grant('v').extend('u').deny('v').readAny('post', ['meta.secret']);
    const p = ac.can('v').readAny('post');
    expect(p.filter({ id: 1, meta: { a: 1, secret: 2 } })).toEqual({ id: 1 });
  });

  test('a deny inside a re-allowed wildcard holds (fails closed)', () => {
    // allowed: all but `a`, though `a.*.c` is; denied: `a.b`
    const p = net(['*', '!a', 'a.*.c'], ['a.b']);
    const out = p.filter({ id: 1, a: { b: { c: 'denied' }, x: { c: 'ok', d: 'no' } } }) as any;
    expect(out.id).toBe(1);
    expect(JSON.stringify(out)).not.toContain('denied');
    expect(JSON.stringify(out)).not.toContain('no');
  });
});

describe('Adversarial: attribute lists that carry negations', () => {
  const user = () => ({ id: 1, meta: { profile: { name: 'n', ssn: 's' }, other: 1 } });

  test('a repeated exception does not undo a narrower deny of the same rule', () => {
    const deny = ['*', 'a.x', '!a', '!a'];
    const data = () => ({ a: { x: 'secret', y: 'ok' }, b: 'blocked' });
    const built = new AccessControl();
    built.grant('u').readAny('r').deny('u').readAny('r', deny);
    const listed = new AccessControl([
      { role: 'u', resource: 'r', action: 'read:any', attributes: ['*'] },
      { role: 'u', resource: 'r', action: 'read:any', attributes: deny, effect: 'deny' }
    ]);
    const given = new AccessControl({
      u: { r: { read: [{ attributes: ['*'] }, { attributes: deny, effect: 'deny' }] } }
    });
    for (const ac of [built, listed, given]) {
      expect(ac.can('u').readAny('r').filter(data())).toEqual({ a: { y: 'ok' } });
    }
  });

  test('a union of roles never brings back what each of them denies', () => {
    const ac = new AccessControl();
    ac.grant('r1').readAny('user').deny('r1').readAny('user', ['meta']);
    ac.grant('r2').readAny('user', ['meta.profile']);
    ac.deny('r2').readAny('user', ['meta.profile.ssn']);
    for (const roles of [
      ['r1', 'r2'],
      ['r2', 'r1']
    ]) {
      const out = ac.can(roles).readAny('user').filter(user());
      expect(out).toEqual({ id: 1, meta: { profile: { name: 'n' } } });
    }
  });

  test('neither does the union of an `any` and an `own` grant, or of inherited ones', () => {
    const own = new AccessControl();
    own.grant('u').readAny('user', ['*', '!meta']);
    own.grant('u').readOwn('user', ['meta.profile', '!meta.profile.ssn']);
    const inherited = new AccessControl();
    inherited.grant('a').readAny('user', ['*', '!meta']);
    inherited.grant('u').extend('a').readAny('user', ['meta.profile', '!meta.profile.ssn']);
    for (const ac of [own, inherited]) {
      expect(JSON.stringify(ac.can('u').readOwn('user').filter(user()))).not.toContain('ssn');
    }
  });

  test('a union keeps what only one of the lists holds', () => {
    const union = (a: string[], b: string[], data: object) => {
      const ac = new AccessControl();
      ac.grant('r1').readAny('x', a).grant('r2').readAny('x', b);
      return ac.can(['r1', 'r2']).readAny('x').filter(data);
    };
    const data = () => ({ a: { x: 1, y: 2 }, b: { x: 3, y: 4 } });
    expect(union(['*', '!a.x'], ['a'], data())).toEqual(data());
    expect(union(['*', '!a'], ['a.x'], data())).toEqual({ a: { x: 1 }, b: { x: 3, y: 4 } });
    expect(union(['*', '!*.x'], ['a'], data())).toEqual({ a: { x: 1, y: 2 }, b: { y: 4 } });
    expect(union(['*', '!a'], ['*', '!b'], data())).toEqual(data());
    expect(union(['*', '!a'], ['*', '!a.x'], data())).toEqual({
      a: { y: 2 },
      b: { x: 3, y: 4 }
    });
    expect(union(['*', '!a'], [], data())).toEqual({ b: { x: 3, y: 4 } });
    expect(union([], ['*', '!a'], data())).toEqual({ b: { x: 3, y: 4 } });
  });

  test('wildcards at every level do not make a check explode', () => {
    const deny = Array.from({ length: 10 }, (_, i) => ['a', 'b'].map((k) => '*.'.repeat(i) + k));
    const ac = new AccessControl();
    ac.grant('u').readAny('x').deny('u').readAny('x', deny.flat());
    const start = performance.now();
    expect(ac.can('u').readAny('x').attributes).toEqual(['*', ...deny.flat().map((d) => `!${d}`)]);
    expect(performance.now() - start).toBeLessThan(1000);
  });

  test('overlapping wildcards are spelled out, so that the list can be read', () => {
    const ac = new AccessControl();
    ac.grant('u').readAny('x', ['*.*.c.x', '*.b.*.x']).deny('u').readAny('x', ['z']);
    const of = (k: string) => ({ [k]: { b: { c: { x: 1 } } } });
    expect(
      ac
        .can('u')
        .readAny('x')
        .filter({ ...of('a'), ...of('z') })
    ).toEqual({
      ...of('a'),
      z: { b: { c: {} } }
    });
  });

  test('attributes for array data against ones for an object fail the check', () => {
    const mixed = new AccessControl();
    mixed.grant('u').readAny('x').deny('u').readAny('x', ['[0]']);
    mixed.grant('v').readAny('x', ['[*].id']).deny('v').readAny('x', ['id']);
    for (const role of ['u', 'v']) {
      expect(() => mixed.can(role).readAny('x')).toThrow('Integrity failed');
      expect(mixed.tryCan(role).readAny('x').granted).toBe(false);
    }
  });
});

describe('Adversarial: `deny any` and the cascade of an `any` grant into `own`', () => {
  const POLICY = { policy: { ownerField: 'ownerId' } };
  const theirs = { user: { id: 1 }, post: { ownerId: 2 } };
  const mine = { user: { id: 1 }, post: { ownerId: 1 } };

  test('an `any` grant revoked by a child role does not come back as `own`', async () => {
    const ac = new AccessControl({}, POLICY);
    ac.grant('user')
      .deleteAny('post')
      .grant('trainee')
      .extend('user')
      .deny('trainee')
      .deleteAny('post');
    for (const ctx of [theirs, mine]) {
      const p = ac.can('trainee', ctx).deleteOwn('post');
      expect(p.granted).toBe(false);
      expect(p.possession).toBe('own');
      expect(p.reason).toBe('no_grant');
      expect(await ac.can('trainee', ctx).deleteOwn('post').grantedAsync).toBe(false);
      const query = { role: 'trainee', resource: 'post', action: 'delete:own', context: ctx };
      expect((await ac.checkAsync(query)).granted).toBe(false);
    }
    expect(ac.can('user', theirs).deleteOwn('post').granted).toBe(true);
  });

  test('a field denied on `any` is stripped from an `own` read of the same grant', () => {
    const ac = new AccessControl();
    ac.grant('u').readAny('post').deny('u').readAny('post', ['secret']);
    expect(ac.can('u').readOwn('post').filter({ id: 1, secret: 2 })).toEqual({ id: 1 });
  });

  test('an explicit `own` grant is still left alone by a `deny any`', () => {
    const ac = new AccessControl({}, POLICY);
    ac.grant('u').readAny('post').readOwn('post', ['title']).deny('u').readAny('post');
    const p = ac.can('u', mine).readOwn('post');
    expect(p.attributes).toEqual(['title']);
    expect(p.possession).toBe('own');
    expect(ac.can('u', theirs).readOwn('post').granted).toBe(false);
    expect(ac.can('u', theirs).readOwn('post').reason).toBe('ownership_failed');
  });

  test('`deny own` takes from both the `own` grant and the cascading `any` grant', () => {
    const ac = new AccessControl({}, POLICY);
    ac.grant('u')
      .readAny('post', ['a', 'x'])
      .readOwn('post', ['b', 'x'])
      .deny('u')
      .readOwn('post', ['x']);
    expect([...ac.can('u', mine).readOwn('post').attributes].sort()).toEqual(['a', 'b']);
    expect(ac.can('u', mine).readOwn('post').possession).toBe('any');
    // neither the deny nor the grant on `own` reaches someone else's record, or `any`
    expect([...ac.can('u', theirs).readOwn('post').attributes].sort()).toEqual(['a', 'x']);
    expect([...ac.can('u', mine).readAny('post').attributes].sort()).toEqual(['a', 'x']);
  });
});

describe('Adversarial: a rule means the same however it is written, or it is refused', () => {
  const POLICY = { policy: { ownerField: 'ownerId' } };
  const theirs = { user: { id: 1 }, post: { ownerId: 2 } };
  const mine = { user: { id: 1 }, post: { ownerId: 1 } };
  const list = (rows: unknown) => () => new AccessControl(rows as any);

  test('action(): a possession with a typo never becomes `any`', () => {
    for (const spec of ['update:OWN', 'update:onw', 'update:', 'update:own:x', ':own']) {
      for (const rule of ['grant', 'deny'] as const) {
        const ac = new AccessControl({}, POLICY);
        const code = spec === ':own' ? 'INVALID_NAME' : 'INVALID_ACTION';
        expect(grab(() => ac[rule]('u').action(spec, 'post')).code).toBe(code);
        expect(grab(() => ac[rule]('u').do(spec, 'post')).code).toBe(code);
        expect(ac.getGrants()).toEqual({ u: {} });
      }
    }
    // spaces are trimmed, as everywhere else
    const ac = new AccessControl({}, POLICY);
    ac.grant('u').action(' update : own ', 'post');
    expect(ac.can('u', theirs).updateAny('post').granted).toBe(false);
    expect(ac.can('u', theirs).updateOwn('post').granted).toBe(false);
    expect(ac.can('u', mine).updateOwn('post').granted).toBe(true);
    expect(ac.getGrants()).toEqual({
      u: { post: { update: [{ attributes: ['*'], possession: 'own' }] } }
    });
  });

  test('an unknown `effect` is refused in every form, never read as a grant', () => {
    const row = { role: 'u', resource: 'p', action: 'read:any' };
    for (const effect of ['DENY', 'Deny', 'deny ', 'denied', true]) {
      expect(grab(list([{ ...row, effect }])).code).toBe('INVALID_GRANT');
      expect(grab(list({ u: { p: { read: [{ effect }] } } })).code).toBe('INVALID_GRANT');
      expect(grab(() => new AccessControl().grant({ ...row, effect } as any)).code).toBe(
        'INVALID_GRANT'
      );
    }
    for (const effect of [undefined, null, 'grant', '']) {
      expect(
        list([{ ...row, effect }])()
          .can('u')
          .readAny('p').granted
      ).toBe(true);
    }
    const ac = list([row, { ...row, effect: 'deny' }])();
    expect(ac.can('u').readAny('p').granted).toBe(false);
  });

  test('attributes that are not a list of strings are refused in every form', () => {
    const row = { role: 'u', resource: 'p', action: 'read:any' };
    for (const attributes of [{}, 1, true, [1], ['a', ''], 'a,'] as any[]) {
      for (const effect of ['grant', 'deny'] as const) {
        expect(grab(list([{ ...row, effect, attributes }])).code).toBe('INVALID_GRANT');
        const rule = { effect, attributes };
        expect(grab(list({ u: { p: { read: [rule] } } })).code).toBe('INVALID_GRANT');
        const ac = new AccessControl();
        expect(grab(() => ac[effect]('u').readAny('p', attributes)).code).toBe('INVALID_GRANT');
        expect(grab(() => ac[effect]({ ...row, attributes })).code).toBe('INVALID_GRANT');
        expect(grab(() => ac[effect]('u').attributes(attributes).readAny('p')).code).toBe(
          'INVALID_GRANT'
        );
      }
    }
  });

  test('an empty string is an empty list: a grant of nothing, and no way to lift a deny', () => {
    const info = { role: 'u', resource: 'p', action: 'read:any', attributes: '' };
    const all = (effect: 'grant' | 'deny') => {
      const chain = (write: (ac: AccessControl) => unknown) => () => {
        const ac = new AccessControl();
        write(ac);
        return ac;
      };
      return [
        chain((ac) => ac[effect]('u').readAny('p', '')),
        chain((ac) => ac[effect]('u').attributes(' ').readAny('p')),
        chain((ac) => ac[effect](info as any)),
        list([{ ...info, effect }]),
        list({ u: { p: { read: [{ effect, attributes: '' }] } } })
      ];
    };
    for (const make of all('grant')) {
      expect(make().can('u').readAny('p').granted).toBe(false);
      expect(make().can('u').readAny('p').attributes).toEqual([]);
    }
    for (const make of all('deny')) expect(grab(make).code).toBe('INVALID_GRANT');
  });

  test('an info object can be used again: grant() and deny() leave it as it is', () => {
    const info = Object.freeze({
      role: 'u',
      resource: 'p',
      action: 'read:any',
      attributes: Object.freeze(['title'])
    }) as any;
    const before = JSON.stringify(info);
    for (let i = 0; i < 2; i++) {
      const ac = new AccessControl();
      ac.grant(info);
      ac.grant(info);
      expect(ac.can('u').readAny('p').attributes).toEqual(['title']);
      ac.deny(info);
      expect(ac.can('u').readAny('p').granted).toBe(false);
    }
    expect(JSON.stringify(info)).toBe(before);
    // also when the chain goes on from it
    const part = { role: 'u', resource: 'p', attributes: ['title'] };
    const ac = new AccessControl();
    ac.grant(part).readAny().readOwn();
    ac.grant(part).updateAny();
    expect(ac.can('u').updateAny('p').attributes).toEqual(['title']);
    expect(part).toEqual({ role: 'u', resource: 'p', attributes: ['title'] });
  });

  test('what is stored is a copy: changing the list it came from changes no rule', () => {
    const condition = { and: [['$.role', 'in', ['u']]] } as any;
    const make = (attributes: string[]) => {
      const row = { role: 'u', resource: 'p', action: 'read:any' };
      const chain = new AccessControl();
      chain.grant('u').readAny('p').deny('u').where(condition).readAny('p', attributes);
      const info = new AccessControl();
      info
        .grant('u')
        .readAny('p')
        .deny({ ...row, attributes, condition });
      return [
        chain,
        info,
        list([row, { ...row, effect: 'deny', attributes, condition }])(),
        list({ u: { p: { read: [{}, { effect: 'deny', attributes, condition }] } } })()
      ];
    };
    const attributes = ['secret'];
    const all = make(attributes);
    attributes[0] = 'other';
    attributes.length = 0;
    condition.and[0][2][0] = 'nobody';
    for (const ac of all) {
      expect(ac.can('u').readAny('p').attributes).toEqual(['*', '!secret']);
      ac.lock();
    }
    attributes.push('still mine'); // not frozen by lock()
    condition.and[0][2].push('x');

    // nor does one that is used for the next rule
    const ac = new AccessControl();
    const reused = ['a'];
    ac.grant('u').readAny('p').deny('u').readAny('p', reused);
    reused[0] = 'b';
    ac.deny('u').readAny('p', reused);
    expect(ac.can('u').readAny('p').attributes).toEqual(['*', '!a', '!b']);

    // nor a listener that edits the event
    const heard = new AccessControl();
    heard.on('change', (e: any) => {
      if (e.detail?.attributes) e.detail.attributes.length = 0;
    });
    heard.grant('u').readAny('p').deny('u').readAny('p', ['secret']);
    expect(heard.can('u').readAny('p').attributes).toEqual(['*', '!secret']);
  });

  test('two keys for the same name are refused: the second would replace the denies of the first', () => {
    const deny = [{}, { effect: 'deny', attributes: ['s'] }];
    for (const grants of [
      { u: { p: { read: deny, 'read ': [{}] } } },
      { u: { p: { read: deny }, ' p': { read: [{}] } } },
      { u: { p: { read: deny } }, 'u ': { p: { read: [{}] } } }
    ]) {
      const e = grab(list(grants));
      expect(e.code).toBe('INVALID_GRANT');
      expect(e.message).toBe('Invalid grants object. The same name is defined twice.');
      const verbose = grab(
        () => new AccessControl(grants as any, { engine: { safeErrors: false } })
      );
      expect(verbose.message).toMatch(/Got: "(read|p|u)"/);
    }
  });

  test('a condition function that returns a value that is not a boolean is an error', async () => {
    const ac = new AccessControl();
    let result: unknown;
    ac.defineCondition('fn', async () => result as boolean);
    ac.grant('u').readAny('p').deny('u').where({ fn: 'fn' }).readAny('p');
    ac.grant('v')
      .where({ not: { fn: 'fn' } })
      .readAny('p');
    for (result of [1, 'yes', {}, []]) {
      for (const role of ['u', 'v']) {
        await expect(ac.can(role).readAny('p').grantedAsync).rejects.toMatchObject({
          code: 'INVALID_CONDITION',
          message: 'Condition function should return a boolean: "fn".'
        });
        expect(await ac.tryCan(role).readAny('p').grantedAsync).toBe(false);
      }
    }
    for (result of [false, undefined, null, 0, '']) {
      expect(await ac.can('u').readAny('p').grantedAsync).toBe(true);
    }
    result = true;
    expect(await ac.can('u').readAny('p').grantedAsync).toBe(false);
    expect(await ac.can('v').readAny('p').grantedAsync).toBe(false);
  });
});

describe('Adversarial: what a policy is made of can not be changed or lost on the way in', () => {
  const row = { role: 'u', resource: 'p', action: 'read:any' };
  const list = (rows: unknown) => () => new AccessControl(rows as any);

  test('a require() gate is a copy, in every scope, and lock() freezes it', async () => {
    const scopes: Array<(ac: AccessControl, c: any) => unknown> = [
      (ac, c) => ac.require(c),
      (ac, c) => ac.category('m').require(c),
      (ac, c) => ac.resource('m/p').require(c),
      (ac, c) => {
        const from = new AccessControl();
        from.grant('u').readAny('m/p');
        from.require(c);
        const snapshot = from.snapshot();
        ac.restore(snapshot);
        (snapshot.requirements.global[0] as any).not[2].length = 0;
      }
    ];
    for (const add of scopes) {
      const banned = ['x'];
      const gate = { not: ['$.s', 'in', banned] };
      const ac = new AccessControl();
      ac.grant('u').readAny('m/p');
      add(ac, gate);
      const isGranted = (s: string) => ac.can('u', { s }).readAny('m/p').granted;
      expect([isGranted('x'), isGranted('y')]).toEqual([false, true]);
      banned.length = 0;
      gate.not[1] = '==';
      expect([isGranted('x'), isGranted('y')]).toEqual([false, true]);
      ac.lock();
      expect(Object.isFrozen((ac as any)._requirements.global)).toBe(true);
      expect([isGranted('x'), isGranted('y')]).toEqual([false, true]);
    }
    const fn = { fn: 'no', args: { list: ['a'] } };
    const ac = new AccessControl();
    ac.defineCondition('no', async () => false).defineCondition('yes', async () => true);
    ac.grant('u').readAny('p');
    ac.require(fn);
    fn.fn = 'yes';
    fn.args.list.length = 0;
    expect(await ac.can('u').readAny('p').grantedAsync).toBe(false);
    expect(ac.getRequirements().global).toEqual([{ fn: 'no', args: { list: ['a'] } }]);
  });

  test('a date in a condition is copied; an instance of a class is passed on as it is', async () => {
    const date = new Date('2020-01-01');
    const ac = new AccessControl();
    ac.grant('u')
      .where(['$.d', '<', date] as any)
      .readAny('p')
      .lock();
    date.setFullYear(2030);
    expect((ac as any)._grants.u.p.read[0].condition[2]).toEqual(new Date('2020-01-01'));
    class Args {
      ok(): boolean {
        return true;
      }
    }
    const fn = new AccessControl();
    fn.defineCondition('ask', async (_ctx, args: any) => args.ok());
    fn.grant('u').where({ fn: 'ask', args: new Args() }).readAny('p');
    expect(await fn.can('u').readAny('p').grantedAsync).toBe(true);
  });

  test('a listener that edits the roles or resources of an event does not change the chain', () => {
    const ac = new AccessControl();
    ac.grant('admin');
    ac.on('change', (e: any) => {
      if (Array.isArray(e.detail?.role)) e.detail.role.push('admin');
      if (Array.isArray(e.detail?.resource)) e.detail.resource.push('secret');
    });
    const roles = ['u'];
    const chain = ac.grant(roles).readAny(['p']);
    roles.push('admin');
    chain.updateAny();
    ac.grant({ role: ['v'], resource: ['p'], action: 'read' }).updateAny();
    expect(ac.getGrants().admin).toEqual({});
    expect(ac.getResources()).toEqual(['p']);
  });

  test('a grants list row with an empty `$extend` is the rule it says', () => {
    for (const $extend of [undefined, null, [], '', ' ']) {
      const ac = list([row, { ...row, effect: 'deny', $extend }])();
      expect(ac.can('u').readAny('p').granted).toBe(false);
    }
    // a row for a role to extend, with the columns of a rule empty
    const empty = { resource: null, action: null, attributes: null, condition: null };
    const ac = list([row, { role: 'v', $extend: ['u'], ...empty }])();
    expect(ac.can('v').readAny('p').granted).toBe(true);
    const blank = { resource: '', action: '', attributes: '', possession: '' };
    const fromCsv = list([row, { role: 'v', $extend: 'u', ...blank }])();
    expect(fromCsv.can('v').readAny('p').granted).toBe(true);
    for (const $extend of [[], '']) {
      expect(list([row, { role: 'w', $extend }])().getGrants().w).toEqual({});
      expect(list({ w: { $extend } })().getGrants()).toEqual({ w: {} });
    }
    // a role without rules, as from a join: nothing but its name
    const empties = { resource: null, action: null, attributes: null, effect: null };
    const joined = list([
      { role: 'w', ...empties, $extend: null },
      row,
      { role: 'v', $extend: ['w', 'u'] }
    ])();
    expect(joined.getGrants().w).toEqual({});
    expect(joined.can('v').readAny('p').granted).toBe(true);
    for (const part of [{ attributes: ['x'] }, { effect: 'deny' }, { condition: '$.x == 1' }]) {
      const e = grab(list([{ role: 'w', ...empties, $extend: null, ...part }]));
      expect(e.message).toBe('Invalid resource(s).');
    }
    // a role without rules is in the list too, so the ones that extend it can be loaded
    const bare = new AccessControl();
    bare.grant('base').grant('v').extend('base');
    expect(list(bare.getGrantsList())().getGrants()).toEqual(bare.getGrants());
    // one that is both is refused
    for (const part of [{}, { resource: null }, { action: null }]) {
      const e = grab(list([row, { ...row, ...part, effect: 'deny', $extend: 'u' }]));
      expect(e.code).toBe('INVALID_GRANT');
      expect(e.message).toContain('not both');
    }
    // and one that is neither
    expect(grab(list([{ role: 'u' }])).code).toBe('INVALID_NAME');
  });

  test('an `$extend` that is not a role or a list of them is refused, not read as none', () => {
    for (const $extend of [{ 0: 'b' }, new Set(['b']), 1, true]) {
      expect(grab(list({ b: {}, a: { $extend } })).code).toBe('INVALID_INHERITANCE');
      const e = grab(list([{ role: 'a', $extend }]));
      expect(e.code).toBe('INVALID_INHERITANCE');
      expect(e.message).toBe('Invalid $extend, expected a role or an array of roles.');
    }
    const verbose = () =>
      new AccessControl({ a: { $extend: 1 } } as any, { engine: { safeErrors: false } });
    expect(grab(verbose).message).toContain('Got: 1.');
    const grouped = list([row, { ...row, role: 'g/u' }, { role: 'a', $extend: 'g/u' }])();
    expect(grouped.can('a').readAny('p').granted).toBe(true);
    expect(list({ b: {}, a: { $extend: 'b' } })().getInheritedRolesOf('a')).toEqual(['b']);
  });

  test('a possession given twice has to agree; an empty one is an omitted one', () => {
    const own = { ...row, action: 'read:own' };
    const possessions = (input: unknown) =>
      (list([input])().getGrants().u as any).p.read.map((r: any) => r.possession);
    for (const possession of ['', ' ', null, undefined, 'own', ' own ']) {
      expect(possessions({ ...own, possession })).toEqual(['own']);
    }
    expect(possessions({ ...row, action: 'read', possession: '' })).toEqual(['any']);
    expect(possessions({ ...row, action: 'read', possession: 'own' })).toEqual(['own']);
    const e = grab(list([{ ...own, possession: 'any' }]));
    expect(e.code).toBe('INVALID_ACTION');
    expect(e.message).toBe('Invalid action possession, given twice.');
    const ac = list([row])();
    expect(grab(() => ac.check({ ...row, possession: 'own' } as any)).code).toBe('INVALID_ACTION');
  });

  test('action() keeps the possession of the info object it follows, once', () => {
    const ac = new AccessControl();
    ac.grant({ role: 'u', resource: 'p', possession: 'own' } as any)
      .action('update')
      .action('read');
    expect((ac.getGrants().u as any).p.update[0].possession).toBe('own');
    expect((ac.getGrants().u as any).p.read[0].possession).toBe('any');
    const chain = () =>
      new AccessControl().grant({ role: 'u', resource: 'p', possession: 'own' } as any);
    expect(grab(() => chain().action('update:any')).code).toBe('INVALID_ACTION');
    expect(grab(() => chain().updateAny()).code).toBe('INVALID_ACTION'); // the method says another
  });

  test('a check refuses a possession with a typo in every form, and tryCan() denies it', () => {
    const ac = list([row])();
    for (const action of ['read:', 'read:own:x', 'read:OWN']) {
      expect(grab(() => ac.can('u').action(action, 'p').granted).code).toBe('INVALID_ACTION');
      expect(grab(() => ac.check({ role: 'u', resource: 'p', action })).code).toBe(
        'INVALID_ACTION'
      );
      expect(ac.tryCan('u').do(action, 'p').granted).toBe(false);
      expect(ac.tryCan('u').do(action, 'p').possession).toBe('any');
    }
    expect(ac.can('u').action('read: any ', 'p').granted).toBe(true);
  });

  test('grant() with `effect: deny` is a deny all along the chain', () => {
    const deny = { role: 'u', effect: 'deny' } as any;
    const ac = new AccessControl();
    const types: string[] = [];
    ac.on('change', (e: any) => {
      types.push(e.detail?.type ?? e.type);
    });
    ac.grant('u').readAny('p');
    expect(grab(() => ac.grant(deny).readAny('p', '')).code).toBe('INVALID_GRANT');
    expect(ac.grant(deny).denied).toBe(true);
    ac.grant(deny).readAny('p');
    expect(ac.can('u').readAny('p').granted).toBe(false);
    // so is `denied`, in every form
    for (const [value, granted] of [
      [true, false],
      [1, false],
      [false, true],
      [0, true],
      [null, true]
    ]) {
      const denied = { ...row, denied: value } as any;
      const chained = list([row])();
      chained.grant(denied);
      for (const same of [
        list([row, denied])(),
        list({ u: { p: { read: [{}, { denied: value }] } } })(),
        chained
      ]) {
        expect(same.can('u').readAny('p').granted, String(value)).toBe(granted);
      }
    }
    const typo = { ...row, denied: 'yes' } as any;
    for (const make of [
      list([typo]),
      list({ u: { p: { read: [{ denied: 'yes' }] } } }),
      () => new AccessControl().grant(typo)
    ]) {
      expect(grab(make).code).toBe('INVALID_GRANT');
    }
    expect(grab(() => ac.grant({ role: 'u', effect: 'DENY' } as any)).code).toBe('INVALID_GRANT');
  });

  test('a row with `$extend` can not also be a deny or have a condition', () => {
    for (const part of [
      { effect: 'deny' },
      { condition: '$.x == 1' },
      { denied: true },
      { denied: 1 }
    ]) {
      const e = grab(list([row, { role: 'v', $extend: ['u'], ...part }]));
      expect(e.message).toContain('not both');
    }
    const fine = list([row, { role: 'v', $extend: ['u'], effect: 'grant', condition: '' }])();
    expect(fine.can('v').readAny('p').granted).toBe(true);
  });

  test('empty columns are omitted ones, in both forms', () => {
    const blank = { denied: '', condition: '', effect: '', possession: ' ' };
    expect(
      list([{ ...row, ...blank }])()
        .can('u')
        .readAny('p').granted
    ).toBe(true);
    const { possession, ...rest } = blank;
    expect(
      list({ u: { p: { read: [{ ...rest, possession }] } } })()
        .can('u')
        .readAny('p').granted
    ).toBe(true);
    expect(rest.denied).toBe('');
  });

  test('the possession of an info object and of the method that follows have to agree', () => {
    const info = { role: 'u', resource: 'p', possession: 'own' } as any;
    for (const method of ['update', 'updateAny', 'readAny'] as const) {
      const e = grab(() => new AccessControl().grant(info)[method]());
      expect(e.code).toBe('INVALID_ACTION');
    }
    const ac = new AccessControl();
    ac.grant(info).updateOwn().readAny(); // only for the first
    expect((ac.getGrants().u as any).p.update[0].possession).toBe('own');
  });

  test('the condition of a deny by an info object is for that deny only', () => {
    const ac = new AccessControl();
    ac.grant('u').readAny('p').deleteAny('p');
    ac.deny({ ...row, condition: '$.x == 1' } as any).deleteAny('p');
    expect(ac.can('u').readAny('p').granted).toBe(true);
    expect(ac.can('u', { x: 1 }).readAny('p').granted).toBe(false);
    expect(ac.can('u').deleteAny('p').granted).toBe(false);
    // a grant keeps it, which allows less
    ac.grant({ ...row, role: 'v', condition: '$.x == 1' } as any).deleteAny('p');
    expect(ac.can('v').deleteAny('p').granted).toBe(false);
  });

  test('no listener hears of a restore() that fails, or of one that is not done yet', () => {
    const from = list([row])();
    from.setup({ roles: ['u'] });
    from.require('$.mfa == true');
    const good = from.snapshot();
    const ac = new AccessControl();
    const mirror = new AccessControl();
    const heard: string[] = [];
    ac.on('change', (e: any) => {
      heard.push(e.type);
      mirror.restore(ac.snapshot());
      if (e.type !== 'lock') expect(mirror.can('u').readAny('p').granted).toBe(false);
    });
    const bad = { ...good, requirements: { ...good.requirements, resources: { p: ['x'] } } };
    grab(() => ac.restore(bad));
    expect(heard).toEqual([]);
    ac.restore(good);
    expect(heard).toEqual(['reset', 'set_grants', 'setup', 'require']);
    expect(mirror.snapshot()).toEqual(good);
    ac.lock();
    expect(grab(() => ac.restore(good)).code).toBe('LOCKED');
    // with its own engine options
    const at = new AccessControl({}, { engine: { pathPrefix: '@', errorCodePrefix: 'X_' } });
    at.grant('u').where('@.a == 1').readAny('p');
    expect(at.restore(at.snapshot()).can('u', { a: 1 }).readAny('p').granted).toBe(true);
    expect(grab(() => at.restore(good)).code).toBe('X_INVALID_CONDITION');
  });

  test('restore() is all or nothing: one that fails leaves the gates as they were', () => {
    const good = list([row])().snapshot();
    for (const broken of [
      { ...good, requirements: undefined },
      { ...good, requirements: { global: ['nonsense'], categories: {}, resources: {} } },
      { ...good, vocabulary: { roles: { 'bad name': [] } } },
      { ...good, grants: 1 }
    ] as any[]) {
      const ac = new AccessControl();
      ac.setup({ roles: ['u'], actions: ['publish'] });
      ac.grant('u').readAny('p', ['id']);
      ac.require('$.mfa == true');
      const before = JSON.stringify(ac.snapshot());
      grab(() => ac.restore(broken));
      expect(JSON.stringify(ac.snapshot())).toBe(before);
      expect(ac.can('u').readAny('p').granted).toBe(false);
      expect(ac.can('u', { mfa: true }).readAny('p').attributes).toEqual(['id']);
      ac.restore(good);
      expect(ac.can('u').readAny('p').attributes).toEqual(['*']);
    }
  });

  test('a string condition is one comparison: more of them are refused, not read as a literal', () => {
    for (const condition of [
      '$.role != "guest" && $.active == true',
      '$.role != guest && active',
      '$.role != guest || active',
      '$.role != guest&&$.active == true',
      '$.role != guest&&active',
      '$.n != 1&&$.b==2',
      '$.role != guest||$.x != 1',
      '$.role != guest and active == true',
      '$.role != guest or age >= 18',
      '$.role == admin || $.role == editor',
      '$.role != $.a $.b',
      '$.role != "a" "b"',
      "$.role != 'a' b",
      '$.role not in [a] [b]'
    ]) {
      const ac = new AccessControl();
      expect(grab(() => ac.grant('u').where(condition).readAny('p')).code).toBe(
        'INVALID_CONDITION'
      );
      expect(grab(() => ac.require(condition)).message).toContain('a single comparison');
    }
    const ac = new AccessControl();
    ac.grant('u').where('$.status == in review').readAny('p'); // words, as before
    ac.grant('w').where('$.status == research and development').readAny('p');
    expect(ac.can('w', { status: 'research and development' }).readAny('p').granted).toBe(true);
    const regex = new AccessControl({}, { engine: { allowRegex: true } });
    regex.grant('u').where('$.x matches ^(a||b)<=$').readAny('p');
    expect(regex.can('u', { x: 'a<=' }).readAny('p').granted).toBe(true);
    ac.grant('v').where('$.status == "a && b"').during('T0000:2400 E1:7').readAny('p');
    expect(ac.can('u', { status: 'in review' }).readAny('p').granted).toBe(true);
    expect(ac.can('v', { status: 'a && b' }).readAny('p').granted).toBe(true);
  });

  test('a condition that reads nothing from the context is refused: it would be a constant', () => {
    for (const condition of [
      'env != "dev"',
      'user.status == suspended',
      'role in [a, b]',
      ['role', '!=', 'guest'],
      ['a', 'in', ['a', 'b']],
      { not: ['env', '==', 'dev'] },
      '[$.env] != "dev"',
      [['$.env'], '!=', 'dev'],
      { and: ['$.x == 1', 'env != dev'] }
    ] as any[]) {
      const ac = new AccessControl();
      const e = grab(() => ac.require(condition));
      expect(e.code).toBe('INVALID_CONDITION');
      expect(e.message).toContain('A path starts with "$."');
      expect(grab(() => ac.deny('u').where(condition).readAny('p')).code).toBe('INVALID_CONDITION');
    }
    // either side will do, and a path in a list
    const ac = new AccessControl();
    ac.require('admin in $.roles').require(['x', 'in', ['$.a', '$.b']]);
    ac.grant('u').readAny('p');
    expect(ac.can('u', { a: 'x', b: 'y' }).readAny('p').granted).toBe(false);
  });

  test('a comparison to a list, and an empty combinator, always hold or never do', () => {
    for (const condition of [
      '$.role != [guest, banned]',
      '$.role == [guest]',
      '$.role > [1]',
      ['$.role', 'contains', ['a']]
    ] as any[]) {
      const e = grab(() => new AccessControl().require(condition));
      expect(e.code).toBe('INVALID_CONDITION');
      expect(e.message).toContain('can\'t compare to a list. Use "in" or "not in".');
    }
    for (const key of ['and', 'or']) {
      const e = grab(() => new AccessControl().require({ [key]: [] }));
      expect(e.code).toBe('INVALID_CONDITION');
      expect(e.message).toBe(`"${key}" expects at least one condition.`);
    }
    const ac = new AccessControl();
    ac.require([['a', 'b'], 'contains', '$.role']).require('$.n between [1, 5]');
    ac.grant('u').readAny('p');
    expect(ac.can('u', { role: 'a', n: 3 }).readAny('p').granted).toBe(true);
    expect(ac.can('u', { role: 'x', n: 3 }).readAny('p').granted).toBe(false);
  });

  test('`in` is for a list: anything else never holds, so it is refused', () => {
    for (const condition of ['$.role in guest', ['$.role', 'in', 'guest'], ['$.role', 'in', 1]]) {
      const e = grab(() =>
        new AccessControl()
          .deny('u')
          .where(condition as any)
          .readAny('p')
      );
      expect(e.message).toBe('"in" expects a list, or a path to one.');
    }
    const ac = new AccessControl();
    ac.grant('u').where('$.x in ["a,b", c, \'d,"e\', f\'s]').readAny('p');
    expect((ac.getGrants().u as any).p.read[0].condition).toEqual([
      '$.x',
      'in',
      ['a,b', 'c', 'd,"e', "f's"]
    ]);
  });

  test('an empty condition is never an unconditional rule', () => {
    const row = { role: 'u', resource: 'p', action: 'read' };
    for (const condition of [[], {}, [1, 2]] as any[]) {
      const forms = [
        () => new AccessControl().grant('u').where(condition).readAny('p'),
        () => new AccessControl().grant({ ...row, condition }),
        () => new AccessControl([{ ...row, condition }]),
        () => new AccessControl({ u: { p: { read: [{ condition }] } } } as any)
      ];
      for (const form of forms) expect(grab(form).code).toBe('INVALID_CONDITION');
    }
    // an empty column of a table is none, as for any other column
    for (const condition of ['', ' ', null]) {
      expect(new AccessControl([{ ...row, condition } as any]).can('u').readAny('p').granted).toBe(
        true
      );
    }
  });

  test('where() refuses a missing condition, so a typo does not make a rule unconditional', () => {
    for (const condition of [undefined, null, '', ' '] as any[]) {
      const e = grab(() => new AccessControl().grant('u').where(condition));
      expect(e.code).toBe('INVALID_CONDITION');
    }
  });

  test('a condition function gets a copy of its args, and lock() leaves an instance alone', async () => {
    const ac = new AccessControl();
    ac.defineCondition('banned', async (ctx: any, args: any) => {
      const is = args.list.includes(ctx.s);
      args.list.length = 0;
      return is;
    });
    ac.grant('u')
      .readAny('p')
      .deny('u')
      .where({ fn: 'banned', args: { list: ['x'] } })
      .readAny('p');
    for (let i = 0; i < 2; i++) {
      expect(await ac.can('u', { s: 'x' }).readAny('p').grantedAsync).toBe(false);
    }
    class Service {
      self = this;
      bytes = Buffer.from('a');
    }
    const args = new Service();
    const other = new AccessControl();
    other.grant('u').readAny('p');
    other.require({ fn: 'f', args });
    other.lock();
    expect(other.isLocked).toBe(true);
    expect(Object.isFrozen(args)).toBe(false);
    // one in a rule is frozen with it, so it can't be changed
    const limits = new (class Limits {
      max = 5;
    })();
    const rule = new AccessControl();
    rule.defineCondition('max', async (ctx: any, a: any) => ctx.n <= a.max);
    rule.grant('u').where({ fn: 'max', args: limits }).readAny('p').lock();
    expect(() => {
      limits.max = 100;
    }).toThrow(TypeError);
    expect(await rule.can('u', { n: 50 }).readAny('p').grantedAsync).toBe(false);
  });

  test('a condition that is an instance, or of another realm, is stored as our own object', async () => {
    class Condition {
      fn = 'no';
      args = { a: [1] };
    }
    const other = runInNewContext("({ fn: 'no', args: { a: [1] } })");
    for (const condition of [new Condition(), other]) {
      for (const isGate of [true, false]) {
        const ac = new AccessControl();
        ac.defineCondition('no', async () => false).defineCondition('yes', async () => true);
        if (isGate) ac.require(condition).grant('u').readAny('p');
        else ac.grant('u').where(condition).readAny('p');
        ac.lock();
        condition.fn = 'yes';
        condition.args.a.push(2);
        expect(await ac.can('u').readAny('p').grantedAsync).toBe(false);
        const stored: any = isGate
          ? ac.getRequirements().global[0]
          : (ac.getGrants().u as any).p.read[0].condition;
        expect(stored).toEqual({ fn: 'no', args: { a: [1] } });
        condition.fn = 'no';
        condition.args.a.length = 1;
      }
    }
  });

  test('a condition object says one thing: a second combinator is refused, not dropped', () => {
    for (const condition of [
      { and: ['$.x == 1'], not: '$.y == 1' },
      { or: ['$.x == 1'], and: ['$.y == 1'] },
      { fn: 'f', and: [] }
    ] as any[]) {
      const e = grab(() => new AccessControl().grant('u').where(condition).readAny('p'));
      expect(e.code).toBe('INVALID_CONDITION');
      expect(e.message).toContain('only one of');
    }
  });

  test('a null condition is none, in a list as in an object', () => {
    for (const ac of [
      list([{ ...row, condition: null }])(),
      list({ u: { p: { read: [{ condition: null }] } } })()
    ]) {
      expect(ac.can('u').readAny('p').granted).toBe(true);
      expect(ac.getGrantsList()[0]).not.toHaveProperty('condition');
    }
  });

  test('a policy.owner that is not a function is refused: it would turn ownership off', () => {
    for (const owner of ['ownerId', {}, true] as any[]) {
      const e = grab(() => new AccessControl({}, { policy: { owner } }));
      expect(e.message).toBe('Invalid policy.owner, expected a function.');
      expect(e.code).toBe('INVALID_GRANT');
    }
    for (const ownerField of ['', ' ', 1] as any[]) {
      const e = grab(() => new AccessControl({}, { policy: { ownerField } }));
      expect(e.message).toBe('Invalid policy.ownerField, expected a non-empty string.');
      expect(e.code).toBe('INVALID_GRANT');
    }
    expect(new AccessControl({}, { policy: { ownerField: undefined } }).getRoles()).toEqual([]);
    expect(new AccessControl({}, { policy: { owner: undefined } }).getRoles()).toEqual([]);
    expect(new AccessControl({}, { policy: { owner: null as any } }).getRoles()).toEqual([]);
  });

  test('the reason is not the ownership if only a deny was for the owner', () => {
    const ac = new AccessControl({}, { policy: { ownerField: 'ownerId' } });
    ac.grant('u').where('$.vip == true').readAny('p').deny('u').readOwn('p');
    const theirs = { user: { id: 1 }, p: { ownerId: 2 } };
    expect(ac.can('u', theirs).readOwn('p').reason).toBe('condition_failed');
    expect(ac.can('u', {}).readOwn('p').reason).toBe('ownership_failed');
  });
});

describe('Adversarial: what permission.filter() leaves readable', () => {
  const filter = (granted: string[], denied: string[], data: any): any => {
    const ac = new AccessControl();
    ac.grant('u').readAny('p', granted).deny('u').readAny('p', denied);
    return ac.can('u').readAny('p').filter(data);
  };

  test('a denied field is not readable through a `__proto__` key in the data', () => {
    const body = () => JSON.parse('{"name":"x","__proto__":{"isAdmin":true}}');
    const result = filter(['*'], ['isAdmin'], body());
    expect(result.isAdmin).toBeUndefined();
    // nor once it is copied, as an app does with a body
    expect(Object.hasOwn(result, '__proto__')).toBe(false);
    expect(Object.assign({ id: 1 }, result).isAdmin).toBeUndefined();
    expect({ ...result }.isAdmin).toBeUndefined();
    expect(result.name).toBe('x');
    expect(Object.getPrototypeOf(result)).toBe(Object.prototype);
    expect(filter(['*'], ['isAdmin'], [body()])[0].isAdmin).toBeUndefined();
    expect(filter(['*'], ['a.isAdmin'], { a: body() }).a.isAdmin).toBeUndefined();
  });

  test('a field denied by a wildcard is stripped whatever its value or its parent key', () => {
    for (const secret of [{}, [], [{}], null, 0, 's']) {
      for (const key of ['a', '', 'a"]b', 'x\'].y"].z', "it's"]) {
        expect(filter(['*'], ['*.secret'], { [key]: { secret, id: 1 } })).toEqual({
          [key]: { id: 1 }
        });
      }
    }
    expect(filter(['*'], ['*["it\'s"]'], { a: { "it's": 1, id: 2 } })).toEqual({ a: { id: 2 } });
  });

  test('the data is never changed: a part of an object that is not copied can not be denied', () => {
    const error = Object.assign(new Error('x'), { config: { token: 't' } });
    for (const denied of [['error.config'], ['error.message'], ['*.config']]) {
      expect(() => filter(['*'], denied, { error })).toThrow('Cannot exclude a part of a value');
    }
    expect(error.config).toEqual({ token: 't' });
    expect(filter(['*'], ['error'], { error, id: 1 })).toEqual({ id: 1 });
    expect(filter(['id', 'error.message'], ['x'], { error, id: 1 })).toEqual({
      id: 1,
      error: { message: 'x' }
    });
  });
});

describe('Adversarial: a call that is refused changes nothing, and a check asks once', () => {
  test('setup() that refuses a name declares nothing of what came before it', () => {
    const ac = new AccessControl();
    ac.grant('admins').readAny('post');
    ac.setup({ roles: { staff: ['bob'] }, actions: ['publish'] });
    expect(() => ac.setup({ roles: { admins: ['alice'] }, actions: ['bad action'] })).toThrow();
    expect(ac.hasGroup('admins')).toBe(false);
    expect(() =>
      ac.setup({ resources: { media: ['photo'] }, roles: { x: ['ok', 'not ok'] } })
    ).toThrow();
    expect(ac.hasCategory('media')).toBe(false);
    // what was declared before is still there
    expect(ac.group('staff').getRoles()).toEqual(['staff/bob']);
    expect(ac.getVocabulary()).toEqual({
      roles: { staff: ['bob'] },
      resources: {},
      actions: ['publish']
    });
  });

  test('a rule whose field is not its own is refused, in every form; so is a condition object', () => {
    const ac = new AccessControl();
    ac.defineCondition('yes', () => true);
    // an object that looks empty is not a condition
    for (const inherited of [{ fn: 'yes' }, { and: ['$.a == 1'] }, { not: '$.a == 1' }]) {
      expect(() => ac.grant('u').where(Object.create(inherited)).readAny('p')).toThrow(
        'Invalid condition'
      );
    }
    // nor what it inherits next to its own
    const own = Object.assign(Object.create({ or: [] }), { and: ['$.a == 1'] });
    ac.grant('u').where(own).readAny('c');
    expect(ac.can('u', { a: 1 }).readAny('c').granted).toBe(true);
    // inherited, a field would weaken a deny (`own`, attributes, a condition) or name a role
    const rule = { role: 'u', resource: 'p', action: 'read' };
    const inherited = (proto: object, own: object = rule) =>
      Object.assign(Object.create(proto), own);
    const refused = 'Its fields must be its own and enumerable';
    for (const proto of [
      { possession: 'own' },
      { attributes: ['x'] },
      { condition: '$.a == 1' },
      { effect: 'deny' },
      { denied: true }
    ]) {
      expect(() => ac.setGrants([inherited(proto)])).toThrow(refused);
      expect(() => ac.deny(inherited(proto))).toThrow(refused);
      expect(() => ac.grant(inherited(proto))).toThrow(refused);
      expect(() => ac.setGrants({ u: { p: { read: [inherited(proto, {})] } } })).toThrow(refused);
    }
    expect(() => ac.grant(inherited({ role: 'admin' }, { resource: 'p', action: 'read' }))).toThrow(
      refused
    );
    // nor hidden: a copy would lose it. a getter of its own is read once, into the copy
    const hidden = Object.defineProperty({ ...rule }, 'denied', { value: true });
    expect(() => ac.grant(hidden)).toThrow(refused);
    ac.grant({
      ...rule,
      resource: 'q',
      get possession() {
        return 'own';
      }
    } as any);
    expect(ac.getGrantsList().find((r) => r.resource === 'q')?.possession).toBe('own');
    ac.reset();
    // an inheritance row too, one with a type tag, and a row that is no object at all
    expect(() => ac.setGrants([rule, inherited({ $extend: ['u'] }, { role: 'v' })])).toThrow(
      refused
    );
    const tagged = inherited({ $extend: ['u'] }, { role: 'v', [Symbol.toStringTag]: 'Row' });
    expect(() => ac.setGrants([rule, tagged])).toThrow(refused);
    expect(() => ac.setGrants(['u' as any])).toThrow('Invalid IAccessInfo');
    // nor one that is not a plain object, with the fields of a rule
    // (a type tag with no word is that of a plain object)
    const wordless = { role: 'v', $extend: ['u'], [Symbol.toStringTag]: '!!' };
    expect(() => ac.setGrants([rule, wordless as any])).not.toThrow();
    for (const odd of [[], new Date(0), new Map(), { [Symbol.toStringTag]: 'Grant' }]) {
      const row = Object.assign(odd, { ...rule, attributes: ['*'] });
      expect(() => ac.setGrants([row as any])).toThrow('Invalid IAccessInfo');
    }
    // what it is, where errors may say
    const open = new AccessControl({}, { engine: { safeErrors: false } });
    expect(() => open.grant(JSON.parse('{"role":"u","__proto__":{}}'))).toThrow('__proto__');
    class Rule {
      role = 'u';
      resource = 'p';
      action = 'read';
      get attributes(): string[] {
        return ['*'];
      }
    }
    expect(() => ac.setGrants([new Rule() as any])).toThrow(refused);
    // a `__proto__` key from JSON: dropped, a stored deny would be a grant
    const json = '{"role":"u","resource":"p","action":"read","__proto__":{"effect":"deny"}}';
    expect(() => ac.setGrants([JSON.parse(json)])).toThrow(refused);
    expect(() => ac.grant(JSON.parse(json))).toThrow(refused);
    // a polluted prototype stops every rule, not some
    (Object.prototype as any).attributes = ['x'];
    try {
      expect(() => ac.deny({ role: 'u', resource: 'p', action: 'read' })).toThrow(refused);
    } finally {
      delete (Object.prototype as any).attributes;
    }
    // own fields, of a class too, are fine
    class Row {
      role = 'u';
      resource = 'p';
      action = 'read';
    }
    ac.setGrants([new Row() as any]);
    expect(ac.can('u').readAny('p').granted).toBe(true);
    // and an info object with nothing of a rule yet is one to go on with, as before
    ac.reset();
    ac.grant({ foo: 1 } as any)
      .role('u')
      .readAny('p');
    expect(ac.can('u').readAny('p').granted).toBe(true);
  });

  test('owner() is asked once in a check, so an own grant and an own deny hear the same', async () => {
    let calls = 0;
    // yes the first time, no from then on
    const owner = () => calls++ === 0;
    const ac = new AccessControl({}, { policy: { owner } });
    ac.grant('u').readOwn('post').deny('u').readOwn('post');
    expect(ac.can('u').readOwn('post').granted).toBe(false);
    expect(calls).toBe(1);
    // and in the async check, which a custom function condition needs
    ac.defineCondition('yes', () => true);
    ac.grant('u').where({ fn: 'yes' }).readOwn('note').deny('u').readOwn('note');
    calls = 0;
    expect(await ac.can('u').readOwn('note').grantedAsync).toBe(false);
    expect(calls).toBe(1);
    // each role of the query is asked on its own, as `role` is in what it's given
    calls = 0;
    ac.grant('v').readOwn('post');
    ac.can(['u', 'v']).readOwn('post');
    expect(calls).toBe(2);
  });

  test('a row with $extend has nothing else of a rule: a possession or attributes that limit it are refused', () => {
    const ac = new AccessControl();
    const base = { role: 'u', resource: 'p', action: 'read' };
    for (const extra of [
      { possession: 'own' },
      { possession: Object.create(null) },
      { attributes: ['title'] },
      { attributes: '!body' },
      { attributes: [Object.create(null)] }
    ]) {
      expect(() => ac.setGrants([base, { role: 'v', $extend: ['u'], ...extra } as any])).toThrow(
        'A row is either a rule or has "$extend"'
      );
    }
    // empty, as in a column of a table, they are fine; and so is what says all of it
    for (const extra of [
      { possession: '', attributes: [] },
      { possession: ' any ', attributes: '*' }
    ]) {
      ac.setGrants([base, { role: 'v', $extend: ['u'], ...extra } as any]);
      expect(ac.tryCan('v').readAny('p').granted).toBe(true);
    }
  });
});
