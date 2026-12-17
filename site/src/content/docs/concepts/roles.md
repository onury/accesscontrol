---
title: Roles & Inheritance
description: Define roles, inherit grants with extend(), and understand deny-overrides — where an explicit deny always wins.
---

A **role** models *who* is acting (a job/title). You define a role the first time
you `grant()` or `deny()` on it — or declare it up front with
[`setup()`](/accesscontrol/concepts/groups/).

```js
import { AccessControl } from 'accesscontrol';

const ac = new AccessControl();

ac.grant('user')
    .createOwn('video')
    .readAny('video')
  .grant('admin')   // switch role, keep the chain
    .extend('user') // inherit user's grants
    .deleteAny('video');
```

## Inheritance

A role inherits others with `.extend()`. Grants are **additive**: the child gets
its own grants plus everything its parents grant.

```js
ac.grant('user').readAny('post', ['*']);
ac.grant('moderator').extend('user');

ac.can('moderator').readAny('post').granted; // true (inherited)
```

You can extend multiple roles, and chains are flattened:

```js
ac.grant('support').readAny('ticket', ['*']);
ac.grant('agent').extend(['user', 'support']);
ac.grant('lead').extend('agent');   // lead → agent → user, support
```

:::caution[Cross-inheritance is rejected]
A role cannot extend itself, and two roles cannot extend each other. Such a
cycle throws `err.code === 'INVALID_INHERITANCE'`. This protects you from
infinite loops in the hierarchy.
:::

## Deny-overrides

An explicit `deny` always wins — even over an inherited grant. This lets a child
role carve a field (or action) back out:

```js
ac.grant('user').readAny('post', ['*']);
ac.grant('moderator').extend('user');
ac.deny('moderator').readAny('post', ['secret']); // carve a field back

ac.can('moderator').readAny('post').attributes;   // ['*', '!secret']
```

Denies add up: a later `deny` never gives back what an earlier one took. (A later
`grant` for the same action replaces the earlier one.)

A negated attribute on a `deny` is an exception: what that rule leaves as it was.
It never grants anything by itself. On its own it means "all but": `deny` with
`['!title']` denies everything except `title`, so to deny `title` leave out the `!`.

```js
ac.deny('moderator').readAny('post', ['meta.*', '!meta.tags']); // all of meta but its tags
```

With several denies, only what every one of them leaves alone is still granted. And a
`deny` that names the same attribute both ways (`['title', '!title']`) denies it. An
exception only counts for a looser attribute of the same rule that covers it: in
`['secret', '!*.public']`, `secret.public` is denied. Like any attribute that isn't
negated, it means the same with trailing wildcards: `!meta.*` and `!meta.*.*` leave all
of `meta` alone.

Keep the exceptions few where denies overlap. What two of them both leave alone is each
combination of their exceptions, and past 100 combinations the check stops working
them out: these attributes are then denied.

:::note[Deny and possession]
An `any` grant also satisfies an `own` check, and a `deny any` takes from both.
What it leaves alone is an explicit `own` grant: after
`deny('x').createAny('post')`, a granted `create:own` still stands. To take
that away as well, `deny` the `own` action.
:::

## Introspection

```js
ac.hasRole('admin');             // boolean (single or array)
ac.getRoles();                   // ['user', 'admin']
ac.getInheritedRolesOf('admin'); // ['user']
ac.removeRoles('admin');         // also strips it from other roles' $extend
```

## Multiple Roles in One Check

Pass an array to check "at least one of these roles allows it". Attributes are
the **union** across the roles:

```js
ac.can(['user', 'support']).readAny('ticket').granted;
```
