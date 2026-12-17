---
title: Resources, Attributes & Filtering
description: Define resources, scope access to attributes with glob notation, and filter data down to the allowed fields.
---

A **resource** is a uniquely named thing being accessed — a document, a DB
record, a file, a relationship. Whether something is a distinct resource is a
**design decision**.

```js
ac.grant('user')
  .createAny('account')
  .updateOwn('account', ['*', '!password', '!email'])
  .updateOwn('credentials');
```

A resource is defined the first time you grant/deny on it (or declared up front
with [`setup()`](/accesscontrol/concepts/groups/)).

```js
ac.hasResource('banana');               // false
ac.grant('monkey').createOwn('banana'); // defined now
ac.hasResource('banana');               // true
ac.getResources();                      // ['account', 'credentials', 'banana']
```

## Attributes (Glob Notation)

Each grant scopes access to a set of attributes using
[glob notation](https://github.com/onury/notation): `*` (all), `!` (negate),
and nested dotted paths.

```js
ac.grant('user').readOwn('account', [
  '*',          // all attributes…
  '!password',  // …except password
  'profile.*'   // (nested paths are supported)
]);
```

:::note[Negation-only implies `*`]
A list with only negations gets an implied leading `*` — `['!password']` means
"everything except password" (`['*', '!password']`), not "nothing".
:::

Omitting attributes defaults to `['*']`, for a grant and a deny alike. An
explicit empty array `[]` is preserved on every authoring path (the chain, the
`grant({ … })` object form, the grants list and the grants object): a grant
with `[]` allows **no** attributes, so `granted` is `false`, and a deny with
`[]` denies none.

## Filtering Data

`filter()` returns a **deep copy** of a record (or array of records) containing
only the allowed attributes — handy for shaping API responses.

```js
ac.grant('user').readOwn('account', ['*', '!password']);

const perm = ac.can('user').readOwn('account');
perm.attributes;            // ['*', '!password']
perm.filter(accountRecord); // a copy without `password`
```

Filtering an array maps over each element:

```js
const visible = ac.can('user').readAny('account').filter(accounts);
```

:::tip[`granted` vs `attributes`]
`granted` tells you *whether* access is allowed; `attributes` tells you *what
fields*. A grant of `['!password']` is still `granted: true` (it allows all but
one field); a grant of `[]` is `granted: false`.
:::

:::caution[Deny a nested field in every shape the data can have]
An array of records is filtered one by one, but below that an attribute has to fit the
data. `!contacts.phone` is for one object at `contacts`; if that is an array, it matches
nothing and the phone numbers stay in. A request body can have either shape, so deny
both:

```js
ac.deny('user').updateAny('account', ['contacts.phone', 'contacts[*].phone']);
```

An allow-list has no such gap: what it doesn't name is left out, whatever its shape.

This is for plain data. What isn't (an `Error`, a `Map`) is returned as it is, and
`filter()` throws if an attribute denies a property of it. The entries of a `Map` or a
`Set` are not properties, so they aren't filtered.
:::

## Categories

Related resources can share a **category** with `/` (e.g. `media/photo`,
`media/video`), enabling category‑wide grants and gates without name collisions
(`media/photo` and `legal/photo` are distinct). See
[Groups & Categories](/accesscontrol/concepts/groups/).
