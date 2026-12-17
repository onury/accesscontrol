/**
 *  Test Suite: ownership & possession (P4, §5.7).
 *  `own` becomes an engine-enforced check: ownerField convention or owner(ctx)
 *  resolver; strict.checks governs the unverifiable case; `any` ⊇ `own` cascade.
 */

import { AccessControl } from '../src/index.js';

describe('Test Suite: ownership (P4)', () => {
  test('ownerField: granted when the record belongs to the requester', () => {
    const ac = new AccessControl({}, { policy: { ownerField: 'ownerId' } });
    ac.grant('user').updateOwn('order', ['*']);

    // record supplied in context keyed by resource name; user owns it
    expect(
      ac.can('user', { user: { id: 7 }, order: { ownerId: 7 } }).updateOwn('order').granted
    ).toBe(true);
    // someone else's record ⇒ denied
    expect(
      ac.can('user', { user: { id: 7 }, order: { ownerId: 9 } }).updateOwn('order').granted
    ).toBe(false);
  });

  test('strict.checks default (true): no record ⇒ own denied when a resolver is set', () => {
    const ac = new AccessControl({}, { policy: { ownerField: 'ownerId' } });
    ac.grant('user').readOwn('order', ['*']);
    // resolver configured but no record/owner in context ⇒ unverifiable ⇒ deny
    expect(ac.can('user', { user: { id: 7 } }).readOwn('order').granted).toBe(false);
    expect(ac.can('user').readOwn('order').granted).toBe(false);
  });

  test('strict.checks false: unverifiable falls back to v2 (own attribute set)', () => {
    const ac = new AccessControl(
      {},
      { policy: { ownerField: 'ownerId', strict: { checks: false } } }
    );
    ac.grant('user').readOwn('order', ['*', '!secret']);
    const perm = ac.can('user').readOwn('order'); // no record
    expect(perm.granted).toBe(true);
    expect(perm.attributes).toEqual(['*', '!secret']);
  });

  test('no resolver configured ⇒ own is not gated (v2 behavior, option b)', () => {
    const ac = new AccessControl(); // no policy at all
    ac.grant('user').readOwn('account', ['*']);
    expect(ac.can('user').readOwn('account').granted).toBe(true);
  });

  test('custom owner(ctx) resolver wins over ownerField', () => {
    const ac = new AccessControl(
      {},
      {
        policy: {
          ownerField: 'ownerId', // ignored because owner() is set
          owner: (ctx: any) => ctx.user?.id === ctx.order?.creatorId
        }
      }
    );
    ac.grant('user').deleteOwn('order', ['*']);
    expect(
      ac.can('user', { user: { id: 5 }, order: { creatorId: 5 } }).deleteOwn('order').granted
    ).toBe(true);
    expect(
      ac.can('user', { user: { id: 5 }, order: { creatorId: 6 } }).deleteOwn('order').granted
    ).toBe(false);
  });

  test('any ⊇ own cascade: an `any` grant satisfies an own check without ownership', () => {
    const ac = new AccessControl({}, { policy: { ownerField: 'ownerId' } });
    ac.grant('admin').updateAny('order', ['*']);
    // no record supplied, but the blanket `any` grant cascades to `own`
    expect(ac.can('admin').updateOwn('order').granted).toBe(true);
  });

  test('own grant does not satisfy an `any` check', () => {
    const ac = new AccessControl({}, { policy: { ownerField: 'ownerId' } });
    ac.grant('user').updateOwn('order', ['*']);
    expect(
      ac.can('user', { user: { id: 7 }, order: { ownerId: 7 } }).updateAny('order').granted
    ).toBe(false);
  });

  test('ownership stored as possession only (no synthetic condition)', () => {
    const ac = new AccessControl({}, { policy: { ownerField: 'ownerId' } });
    ac.grant('user').updateOwn('order', ['*']);
    const rule = (ac.getGrants() as any).user.order.update[0];
    expect(rule.possession).toBe('own');
    expect(rule.condition).toBeUndefined();
  });

  test('deny own only subtracts when the requester owns the record', () => {
    const ac = new AccessControl({}, { policy: { ownerField: 'ownerId' } });
    ac.grant('user').readAny('order', ['*']); // blanket read
    ac.deny('user').readOwn('order'); // ... but not your own

    // owns it ⇒ deny applies ⇒ subtracted from the `own` view.
    // (the `any` grant still cascades into the own check, so to see the deny we
    // compare the own-scoped resolution.)
    const owns = ac.can('user', { user: { id: 7 }, order: { ownerId: 7 } }).readOwn('order');
    const notOwns = ac.can('user', { user: { id: 7 }, order: { ownerId: 9 } }).readOwn('order');
    // not the owner ⇒ deny:own drops out ⇒ the any grant stands
    expect(notOwns.granted).toBe(true);
    // owner ⇒ deny:own subtracts everything
    expect(owns.granted).toBe(false);
  });

  test('two blank ids are a missing owner, not a match', () => {
    const check = (userId: unknown, ownerId: unknown, checks: boolean) => {
      const ac = new AccessControl({}, { policy: { ownerField: 'ownerId', strict: { checks } } });
      ac.grant('user').readOwn('order');
      return ac.can('user', { user: { id: userId }, order: { ownerId } }).readOwn('order');
    };
    for (const [userId, ownerId] of [
      [null, null],
      ['', ''],
      [null, ''],
      ['', null]
    ]) {
      expect(check(userId, ownerId, true).granted).toBe(false);
      expect(check(userId, ownerId, true).reason).toBe('ownership_failed');
    }
    expect(check(0, 0, true).granted).toBe(true); // zero is an id
    // unverifiable, so `strict.checks: false` passes it, as it does a missing id
    expect(check(null, null, false).granted).toBe(true);
    expect(check(undefined, null, false).granted).toBe(true);
    // one blank id is a mismatch, in either mode
    for (const checks of [true, false]) {
      expect(check(1, null, checks).granted).toBe(false);
      expect(check(null, 1, checks).granted).toBe(false);
    }
  });

  test('deny own applies when ownership can not be verified', () => {
    for (const checks of [true, false]) {
      const ac = new AccessControl({}, { policy: { ownerField: 'ownerId', strict: { checks } } });
      ac.grant('hr').readAny('emp').deny('hr').readOwn('emp', ['salary']);
      const attrs = (ctx: object) => ac.can('hr', ctx as any).readOwn('emp').attributes;
      const user = { id: 1 };
      expect(attrs({ user })).toEqual(['*', '!salary']); // no record
      expect(attrs({ emp: { ownerId: 1 } })).toEqual(['*', '!salary']); // no user
      expect(attrs({ user: { id: null }, emp: { ownerId: null } })).toEqual(['*', '!salary']);
      expect(attrs({ user, emp: { ownerId: 1 } })).toEqual(['*', '!salary']); // their own
      expect(attrs({ user, emp: { ownerId: 2 } })).toEqual(['*']); // someone else's
    }
    const ac = new AccessControl({}, { policy: { ownerField: 'ownerId' } });
    ac.grant('hr').readAny('emp').deny('hr').readOwn('emp');
    expect(ac.can('hr', { user: { id: 1 } }).readOwn('emp').granted).toBe(false);
    expect(ac.can('hr', { user: { id: 1 } }).readOwn('emp').reason).toBe('ownership_failed');
    // denied on a record they do own: ownership isn't what failed
    const own = ac.can('hr', { user: { id: 1 }, emp: { ownerId: 1 } }).readOwn('emp');
    expect(own.granted).toBe(false);
    expect(own.reason).toBe('no_grant');
  });

  test('an owner() that answers neither true nor false: no own grant, and deny own applies', async () => {
    for (const checks of [true, false]) {
      for (const answer of [undefined, null, 0, 1, 'yes', {}, Promise.resolve(true)]) {
        const policy = { owner: () => answer as any, strict: { checks } };
        const ac = new AccessControl({}, { policy });
        ac.grant('u').readOwn('own').readAny('emp').deny('u').readOwn('emp', ['salary']);
        expect(ac.can('u').readOwn('own').granted).toBe(false);
        expect(ac.can('u').readOwn('own').reason).toBe('ownership_failed');
        expect(ac.can('u').readOwn('emp').attributes).toEqual(['*', '!salary']);
        expect(await ac.can('u').readOwn('own').grantedAsync).toBe(false);
      }
      const owner = (ctx: any) => ctx.mine;
      const ac = new AccessControl({}, { policy: { owner, strict: { checks } } });
      ac.grant('u').readOwn('own').readAny('emp').deny('u').readOwn('emp', ['salary']);
      expect(ac.can('u', { mine: true }).readOwn('own').granted).toBe(true);
      expect(ac.can('u', { mine: false }).readOwn('own').granted).toBe(false);
      expect(ac.can('u', { mine: false }).readOwn('emp').attributes).toEqual(['*']);
    }
  });

  test('an owner() that returns a promise that rejects does not end the process', async () => {
    const unhandled: unknown[] = [];
    const listen = (reason: unknown) => unhandled.push(reason);
    process.on('unhandledRejection', listen);
    const owner = (async () => {
      throw new Error('db');
    }) as any;
    const ac = new AccessControl({}, { policy: { owner } });
    ac.grant('u').readOwn('p');
    expect(ac.can('u').readOwn('p').granted).toBe(false);
    await new Promise((resolve) => {
      setTimeout(resolve, 10);
    });
    process.off('unhandledRejection', listen);
    expect(unhandled).toEqual([]);
  });
});
