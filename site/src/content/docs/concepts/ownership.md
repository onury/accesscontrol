---
title: Ownership
description: Make own actually mean owned — configure ownerField or a custom owner resolver, pass the record, and let the engine enforce it.
---

In v2, `readOwn` / `updateOwn` only chose *which attributes* applied —
confirming the record actually belonged to the user was **your** job. v3 can
**enforce** ownership for you.

## `ownerField` (the Convention)

Tell AccessControl which field holds the owner id, then pass both the user and
the record in the check context. Ownership is
`context.user.id === context.<resource>[ownerField]`.

```js
const ac = new AccessControl({}, { policy: { ownerField: 'ownerId' } });
ac.grant('user').updateOwn('order', ['*']);

ac.can('user', { user: { id: 7 }, order: { ownerId: 7 } })
  .updateOwn('order').granted; // true  (owned)

ac.can('user', { user: { id: 7 }, order: { ownerId: 9 } })
  .updateOwn('order').granted; // false (not owned)
```

## A Custom Resolver

For anything beyond a single field (composite keys, membership, async‑free
lookups against the context), provide `policy.owner(ctx)`. It **wins** over
`ownerField`.

```js
const ac = new AccessControl({}, {
  policy: {
    owner: ({ user, doc }) => {
      if (user?.id == null || doc?.authorId == null) return undefined; // can't tell
      return doc.authorId === user.id || Boolean(doc.editors?.includes(user.id));
    }
  }
});
ac.grant('writer').updateOwn('doc', ['*', '!audit']);

ac.can('writer', { user, doc }).updateOwn('doc').granted;
```

Return `true` or `false`, and `undefined` when the context doesn't say. Anything
that isn't a boolean counts as unverified: an `own` grant doesn't apply, a
`deny own` does. That goes for a promise as well, so an `async` resolver never
grants; load what it needs first.

:::caution[Two missing ids are equal]
`ctx.doc?.authorId === ctx.user?.id` is `true` when there is neither a record nor a
user. Check that both ids are there before comparing them, as above.
:::

:::note[`any` still satisfies `own`]
A blanket `any` grant covers an `own` check regardless of ownership — if you can
update *any* order, you can update your *own*.

```js
ac.grant('admin').updateAny('order', ['*']);
ac.can('admin', { user, order }).updateOwn('order').granted; // true
```
:::

## When Ownership Can't Be Verified

With `ownerField` configured but the record (or owner) missing from the context,
the check is **denied** under the default `strict.checks: true` — fail closed. The
same goes when both ids are blank (`null` or `''`): a record without an owner
isn't a guest's own. A `deny own` rule applies in that case, so nothing it takes
away comes back for want of a record. Ids are compared with `===`: `'7'` and `7` are
two different users, and that counts as verified.

A custom `owner()` is asked whatever is missing, so what it answers is up to you.
When it doesn't answer, `strict.checks` makes no difference: the check is denied.
It is asked once for each role of a check, and only if an `own` rule applies; every
`own` grant and `own` deny of that role hears the same answer.

:::caution[Always load the record for `own` checks]
```js
// ❌ no record in context ⇒ unverifiable ⇒ denied (strict.checks default)
ac.can('user', { user }).updateOwn('order').granted; // false

// ✅ load it first
const order = await db.getOrder(id);
ac.can('user', { user, order }).updateOwn('order').granted;
```
Set `policy.strict.checks: false` to keep v2 behavior (resolve the `own`
attribute set and enforce ownership yourself). With **no** resolver configured
at all, `own` is never gated — existing v2 code isn't silently locked down.
:::

## Record-level Rules without Hand-rolled Checks

Express "can assign **own** folder to **any** user" as ownership + possession,
then let the engine decide:

```js
const ac = new AccessControl({}, { policy: { ownerField: 'ownerId' } });
ac.grant('user').createOwn('folderShare');   // own folder → any user
ac.grant('admin').createAny('folderShare');  // any folder → any user

const folder = await db.getFolder(folderId); // { ownerId: ... }
ac.can(role, { user, folderShare: folder })
  .createOwn('folderShare').granted;
```
