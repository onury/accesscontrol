# AccessControl - Changelog

All notable changes to this project will be documented in this file. The format is based on [Keep a Changelog](http://keepachangelog.com/en/1.0.0/) and this project adheres to [Semantic Versioning](http://semver.org).


## 3.1.7 (2026-12-18)

### Fixed
- `action()` and `do()` now check the possession. Since 3.1.6, a typo in it was read as `any`: `ac.grant('u').action('update: own', 'post')` let the role update everyone's posts. The named methods (`updateOwn()` etc.) were not affected.
- A `require()` gate is stored as a copy, and `lock()` freezes it (as plain data: an instance of a class in a condition's `args` stays the caller's own). Changing the array or object you passed, or a snapshot you restored, used to change the gate: emptying a list could open it, also after `lock()`.
- The same goes for the attributes and conditions of a rule. Changing the array you passed, or the one in a `change` event, used to change the rule: emptying it lifted a deny.
- `grant(info)` and `deny(info)` no longer change the object you pass. Since 3.1.2, they erased its `attributes`, so using it again granted every attribute.
- `restore()` is all or nothing. If a part of the snapshot was invalid, it threw but left the new grants in place without their gates. The `change` events now come when all of it is done, and not at all if it fails.
- So is `setup()`. A name it refused left the groups, categories and actions before it declared, also for `strict` mode.
- A custom `policy.owner()` is asked once for each role of a check. It was asked for each `own` rule, so one that answered `true` and then `false` (or the other way) could have an `own` grant apply and the `own` deny after it not.
- An empty string for the attributes of a grant (`readAny('post', '')`) grants none, as `[]` does; it used to grant all.
- A custom `policy.owner()` that returns neither `true` nor `false` (`undefined`, or a promise) no longer lifts a `deny own`. It still never grants `own`.
- What several denies all make an exception for stays granted: `['*', '!a']` and `['*', '!*.x']` now leave `a.x`. It used to be denied. (With more than 100 combinations it still is, to keep a check fast.)
- `permission.filter()` no longer lets a denied field be read through a `__proto__` key in the data, strips a denied wildcard attribute (`!*.secret`) also when its value is `{}` or `[]` or its parent key holds both `']` and `"]`, and never changes the data you pass, which it did if there was an `Error` in it. Fixed upstream in [`notation`](https://github.com/onury/notation) 3.0.6, now the pinned version.
- The condition of a deny by an info object no longer stays in the chain: in `ac.deny({ …, condition }).deleteAny('post')`, the second deny only applied where the condition held.
- `denied: true` (or `1`) makes a deny in `grant(info)` and in a grants object, as it does in a grants list. It was ignored.
- `action()` keeps the possession of the info object before it, and any other method that says one has to agree with it: `ac.grant({ …, possession: 'own' }).action('update')` granted `update:any`.
- An `async` `policy.owner()` that fails no longer ends the process with an unhandled rejection. (It never grants `own`; see above.)
- `permission.reason` is no longer `'ownership_failed'` when the only rule for `own` was a deny and the record is someone else's.
- `condition: null` is accepted in a grants list, as it is in a grants object. So is an empty string in a column that a row doesn't use (`condition`, `effect`, `denied`, `possession`), in both forms.
- `getGrantsList()` has a row for a role without any rule. Without it, a list with a role that extends one could not be loaded.
- A comma in a quoted member of a list (`$.x in ["a,b", c]`) no longer splits it.

### Changed
Load your stored policies in a test before you upgrade. What the library used to guess at, it now refuses with an error. All of these gave a role more than the policy says, or could:
- In a grants list, an unknown `effect` such as `'DENY'` (it was read as a grant), a `denied` that is not a boolean, and a row that is both a rule and has `$extend` (the rule was dropped, a deny included; and a condition on the inheritance was ignored). With an empty `$extend`, the rule now applies.
- Attributes that are not a list of strings, e.g. `{}`; and an empty string on a deny. Both could deny nothing.
- Two keys for the same name in a grants object (`'read'` and `'read '`): the second replaced the rules of the first.
- An `$extend` that is neither a role nor an array: it was read as none.
- A rule, a grants-list row or an info object with a field that is not its own and enumerable (of a prototype, a getter of its class, or hidden), or with a `__proto__` key (as `JSON.parse()` makes). Each form read them otherwise: one dropped an inherited `effect: 'deny'`, another made a deny weaker with an inherited `possession: 'own'`, and a `__proto__` key could set the prototype. A condition object is read from its own fields: one that looked empty (`Object.create({ fn: 'yes' })`) was a condition.
- A `possession` or `attributes` on a grants-list row that has `$extend`, other than `any` and `*`. They were dropped, and the role got all that the one it extends has.
- A malformed possession, in a rule and in a check: `read:`, `read:own:x`, or an `action` of `read:own` with a `possession` of `any`. `tryCan()` denies these.
- A condition that reads nothing from the context: `env != "dev"` instead of `$.env != "dev"` compared two texts, and always held. So did a comparison to a list (`$.role != [guest, banned]`; use `not in`) and an empty `and`; an empty `or` never did.
- A string condition with more than one comparison: `$.role != "guest" && $.active == true` was read as a single one with a long literal, and always held. Use `{ and: [...] }`. A literal that has `&&`, `||` or a comparison operator in it, or a word after its first that starts with a quote or a bracket or is a path, now needs quotes around all of it (a quote inside a word is a character of the literal, as before). Also a condition object with more than one of `and`, `or`, `not` and `fn`: all but one were dropped.
- A function registered with `defineCondition()` that returns something truthy other than `true`. It was read as `false`, which skipped a deny.
- A `policy.owner` that is not a function, and an empty `policy.ownerField`: ownership was not enforced at all.
- `in` with anything but a list or a path to one, which never held; and `where()` without a condition, or an empty one (`''`, `[]`, `{}`) in any form, which made the rule unconditional. In a list row, an empty string is an empty column: no condition.
- In `permission.filter()`: an array in an array of records, which came back unfiltered; and denying a property of a value that isn't plain data, such as an `Error`, a function or a `Map`. Deny all of it, or grant only the parts that are needed. (The entries of a `Map` or a `Set` are not properties, so they aren't filtered.)

### Security
- Most of the above are authorization bypasses, under the conditions each one names. Except for the two that say since when, they are in every 3.x version before this one. A policy that now throws when it is loaded was not applied as written.
- If your `policy.owner()` compares two optional ids (`ctx.doc?.authorId === ctx.user?.id`), as an example in the docs did, it returns `true` when both are missing. Check that they exist first.

## 3.1.6 (2026-12-17)

### Fixed
- A `deny` now takes away every attribute it names, however the grant was written. It used to miss any attribute the grant named more narrowly: after `ac.grant('u').readAny('post', ['id', 'title'])`, a full `ac.deny('u').readAny('post')` changed nothing, and a deny of `['meta']` left a granted `meta.email` readable.
- A `deny any` now also holds on an `own` check. An `any` grant satisfies an `own` check, but the `any` deny was left out of it: with `deleteAny` granted and then denied (on the role or on one that extends it), `deleteOwn` still came back granted, for anyone's record and without the ownership check. A denied field was likewise readable through `readOwn`. An explicit `own` grant is still left alone by a `deny any`, as documented.
- A negated attribute on a `deny` no longer grants anything. `ac.deny('u').readAny('post', ['meta.*', '!meta.secret'])` gave `meta.secret` to a role that was only granted `['name']`. It's an exception: what that deny leaves as it was.
- Denies now add up. A second `deny` on the same role, resource and action replaced the first one, so denying `['secret']` and then `['salary']` made `secret` readable again. The same happened when a model with two such rules was rebuilt from its grants list. A grant is still replaced by a later one.
- Nested negations are no longer lost, in a single grant or when lists are combined (several roles, `any` with `own`, inherited grants). `['*', '!meta', 'meta.profile', '!meta.profile.ssn']` let `meta.profile.ssn` through. Fixed upstream in [`notation`](https://github.com/onury/notation) 3.0.5, now the pinned version.
- A check no longer throws a `RangeError` on attribute lists with overlapping wildcards, e.g. a grant of `['*.a', 'a']` with a deny of `['a.*.c']` (also `notation` 3.0.5).
- `permission.filter()` no longer returns a denied array item, or field of one, when an item before it is denied as well: `['*', '!items[0]', '!items[1].a']` missed `items[1].a` (also `notation` 3.0.5).
- With `policy.ownerField`, two blank ids (`null` or `''`) no longer match: a record without an owner isn't a guest's own. Ownership can't be verified then, so `strict.checks` (on by default) denies.
- A `deny own` now applies when ownership can't be verified (no record, owner or user id in the context). With `strict.checks` on it used to be skipped, so `readAny` with `deny readOwn ['salary']` returned `salary` when the record was missing.
- `permission.possession` is `'any'` only when an `any` grant still allows something after the denies.

### Security
- The fixes above close several authorization bypasses in 3.0.0–3.1.5. A check may now be denied, or return fewer attributes, where a `deny` in your policy was silently not applied.
- **In two cases a check allows more than before.** Combining roles now keeps what only one of them holds: `['*', '!*.password']` and `['profile']` give `profile.password`, which the second role was granted; it used to be left out. And a deny that names exceptions (`['!title']`, or `['meta.*', '!meta.tags']` over a grant of `['meta']`) could deny the exceptions too. They are now left as granted. If you wrote `['!title']` on a deny to deny `title`, drop the `!`.
- If you lifted a deny by denying `[]` in its place, that no longer works, since denies add up: leave the deny out of the model instead.

## 3.1.5 (2026-12-10)

### Fixed
- `permission.filter()` with a negated wildcard attribute (e.g. `['*', '!*.secret']`) now strips the denied field under every key. Under an empty-string key (`''`), or a key holding a quote followed by a bracket (e.g. `a"]b`), the field was kept; for the latter, 3.1.3 threw where 3.1.4 let it through. An empty-string key also no longer comes out as `undefined`, and a key with a line break no longer throws. Fixed upstream in `notation` 3.0.4, now the pinned version.

## 3.1.4 (2026-12-09)

### Fixed
- `permission.filter()` with a wildcard attribute glob (e.g. `['*', '!items[*].brand']`) no longer throws `Invalid glob notation` when the data has a key that is not a valid identifier (e.g. `'prop/1'`). Such keys are now kept, and wildcards reach into them. Fixed upstream in `notation` 3.0.3 ([notation#47](https://github.com/onury/notation/issues/47)), now the pinned version.

## 3.1.3 (2026-12-01)

### Fixed
- A `Permission` now resolves against the query it was made from. It used to keep the fluent query's own state, so building another check on the same query before reading `grantedAsync` changed what the earlier one resolved: `const q = ac.can('user', ctx); const del = q.deleteAny('vault'); q.readAny('public'); await del.grantedAsync` answered for `read` on `public`, while `del.action` and `del.resource` still said `delete` and `vault`. Only checks that defer to the async path (a rule or `require()` gate with a `{ fn }` condition, through `can()` or `tryCan()`) were affected; a sync check resolves when it is made.
- `ac.can(queryInfo)` no longer writes the action and possession into the object you pass. A later top-level change to that object, or a change to a role array you passed (there or to `role()`), no longer reaches a check made from it. The context is still copied one level deep: a change to a nested object in it reaches a check that hasn't resolved yet.
- An `access` or `error` listener gets copies of the roles and attributes, and each check from one query gets its own context copy, so a listener that edits the event no longer changes the permission or a sibling check.

### Security
- The fix above closes an authorization bypass in 3.0.0–3.1.2 (CWE-863): a reused query could turn a pending denial into an allow, or an allow into a denial. If you can't upgrade yet, make a new `ac.can(role, context)` for every check, never pass the same query object to more than one, or use `checkAsync()`.

## 3.1.2 (2026-11-14)

### Fixed
- `cidr` and the IP-aware `in` now reject a checked IP whose octet is over 255. The address from the context only had to look like a dotted quad, and an octet of 256 or more carried into the one before it, so `9.256.0.1` passed a `10.0.0.0/8` gate as if it were `10.0.0.1`. A CIDR range read from the context is held to the literal's rules too: its base octets, and its prefix, which must be 0–32 (`10.0.0.0/` used to match every address, and `/33` or `/99` far wider ranges than written). Policy literals were already validated. An octet with a leading zero (`010.0.0.1`) is now invalid too, as Node's `net.isIPv4` says, since some parsers read it as octal: such an address never matches a range, and a policy literal with one throws `INVALID_CONDITION`. Reported in [#153](https://github.com/onury/accesscontrol/issues/153).
- `permission.filter()` no longer mutates the record you pass in. With attributes that don't start with `*` (e.g. `['profile.*', '!profile.secret']`), the negated paths were removed from your own object, and the result shared its nested objects with it. It's now always a deep copy, as documented. The fix is in `notation` 3.0.2. Reported in [#153](https://github.com/onury/accesscontrol/issues/153).
- The chain's `.attributes(list)` setter now takes effect. `ac.grant('u').attributes(['title']).readAny('post')` stored `['*']`, because the action method overwrote the list with its own default; this dates back to 2.0.0. The list applies to the next action in the chain, and an attributes argument to the action method still wins. The same goes for an `IAccessInfo` object with `attributes` but no action, chained into an action method.
- Every `AccessControlError` now carries a code, as documented. The condition tokenizer and compiler, `between` bounds and IP / CIDR literal checks throw `INVALID_CONDITION`, and `lock()` on an empty model throws `INVALID_GRANT`; all take `engine.errorCodePrefix`. Some of these messages changed wording.
- Condition errors honor `engine.safeErrors`: they used to echo the raw expression no matter what. With `safeErrors` on (the default) they leave it out; turn it off to see the expression or value in a `Got: …` suffix. A `during` error then shows dtrexp's message, and an invalid `matches` pattern is never quoted (the `SyntaxError` that quotes it is the error's `cause`).
- An invalid `context.tz` now throws an `AccessControlError` (`INVALID_QUERY`, with `Intl`'s `RangeError` as its `cause`) instead of letting the `RangeError` escape `can()`, and `tryCan()` denies.
- `off(name, listener)` now removes a listener registered with `once()` that hasn't fired yet.
- `Access#extend()` now emits a `change` event (type `extend`), and `removeResources()` one of type `remove`, as the other mutators always did.
- `category(name)` now reads its resources by the trimmed name, as its `require()` already did, so `category(' media ')` no longer comes back empty.
- A `during` check with a `context.tz` that dtrexp doesn't accept (a fixed offset such as `+02:00`, or a legacy ID such as `PST`) throws `INVALID_QUERY`, like any unknown zone, instead of a raw `RangeError`. A left side that isn't a real date-time (`'2020-02-30T10:00:00Z'`) evaluates `false`, as any other value that isn't date-like does.

### Changed
- A stored policy with an IP or CIDR literal that has a leading-zero octet (`010.0.0.0/8`, `192.168.001.0/24`) now fails to load with `INVALID_CONDITION`, as one with an octet over 255 already did. Write the octets without leading zeros.
- [`dtrexp`](https://github.com/DTRExp/dtrexp-js) is now `1.3.0` (still exactly pinned). It is stricter: a tab between components, `M!*` and some expressions that can never match (e.g. `D-30 M2`, `M!4:6 Q2`) are rejected when the grant is written (`INVALID_DTREXP` / `DTREXP_NEVER_MATCHES`), and its error positions and warning messages, which those errors carry, have changed. See its [changelog](https://github.com/DTRExp/dtrexp-js/blob/main/CHANGELOG.md).

### Security
- The `cidr` fix closes a fail-open on IP gates: the checked IP often comes from a header the client controls, so a crafted address could pass a gate such as "`billing/*` only from the VPN".
- The `.attributes()` fix closes the same escalation shape as 3.1.1's: an allow-list set that way granted every attribute. **On a deny it works the other way:** `ac.deny('u').attributes(['secret']).readAny('post')` used to deny every attribute and now denies only `secret`, as written; a deny of `[]` set that way now denies nothing. If you relied on such a deny blocking everything, write `['*']` or leave the list out.
- An address with an octet over 255 or a leading zero, a malformed range read from the context, or a date-time that doesn't exist no longer matches `cidr`, `in` or `during`. A negated condition on one (`$.ip not cidr 10.0.0.0/8`, or a deny whose `.where()` uses `cidr`) therefore holds for it now, as it already did for any other value that isn't an IP or a date. Don't build a block-list on an IP the client chooses, and check ranges you put in the context: a malformed one used to deny everyone through such a deny, and now denies no one.

## 3.1.1 (2026-09-24)

### Fixed
- `grant()` and `deny()` given an `IAccessInfo` object with an explicit `attributes: []` now keep it, as the chain (`readAny('r', [])`), the grants list and the grants object always did. The object form used to turn `[]` into `['*']`, so `ac.grant({ role, resource, action, attributes: [] })` granted **every** attribute instead of none, and a deny of `[]` denied everything. Omitted attributes still default to `['*']`. This dates back to 2.0.0.
- The attribute notes in the chain's TSDoc and on `IAccessInfo.attributes` said a deny defaults to an empty array; since 3.0 an omitted list defaults to `['*']` for a deny too. They now say so, and that an explicit `[]` is kept.

### Security
- The fix above closes a privilege-escalation shape on the object form: an empty allow-list loaded from a data store could grant full access. If you relied on `attributes: []` meaning every attribute on the object form, write `['*']` or leave the field out.

## 3.1.0 (2026-07-16)

### Added
- **Temporal schedules — the `during` condition operator.** Grants (and `require()` gates) can now be constrained to real schedules — recurrences, calendar ranges, unions of windows — via [dtrexp](https://dtrexp.org) expressions: `.where('$.now during "T0900:1800 E1:5"')` means weekdays, 09:00–18:00. Joins `before` / `after` / `between` in the Time operator family; works in string sugar, canonical JSON, combinators, gates, and on both the sync and async check paths.
- **`.during(expression)` chainer** on grants — fluent shorthand that ANDs a `['$.now', 'during', …]` leaf into the grant's condition at commit; composes with `.where()` regardless of call order, and repeated calls AND together.
- **Any date-like left side.** Beyond `$.now`, the checked instant can come from context data (`'$.booking.start during "…"'`) as a `Date`, epoch milliseconds, ISO string, or `{ epochMilliseconds }` object. A non-date-like value evaluates **false** (fail-closed), never throws at check time.
- **`$.now.epochMilliseconds`** — the raw instant, now part of the derived `$.now.*` fields.
- **The `out_of_schedule` deny reason + public `permission.reason`.** When a check fails *only* because of a `during` schedule — it would be granted at a covered instant — the reason is `'out_of_schedule'` instead of the generic `'condition_failed'` / `'require_failed'`, so a UI can say *"outside your access hours"* and mean it ("granted, but not now"). If a value predicate also failed, the generic reason stands. The denial reason (previously event-only) is now also exposed as a public `reason` getter on `Permission`.
- **Error codes `INVALID_DTREXP` and `DTREXP_NEVER_MATCHES`.** Expressions are validated at every grants entry point (chainer commit, constructor, `setGrants`, grants-list, `require()`, `restore()`): malformed ones throw with dtrexp's message and character position; parseable-but-never-matching ones (`D30 M2`) are rejected as authoring bugs.

### Security
- The `during` surface is bounded like the rest of the condition DSL: expression length cap (1000 chars), commit-time validation, and a bounded FIFO parse cache — untrusted serialized grants can't reach the check path unvalidated or grow memory through distinct expression strings.
- Timezone comes from the reserved `context.tz` (IANA name), the same key `$.now.*` uses; with no `tz`, both evaluate in the **system zone** — one timezone story across the condition system.

### Changed
- **`AccessReason` is now `DenyReason`.** The type only ever describes a denial (`undefined` when granted), so it's named for what it is. `AccessReason` remains exported as a deprecated alias — existing imports keep compiling — and will be removed in v4.

### Dependencies
- Added [`dtrexp`](https://github.com/DTRExp/dtrexp-js) `1.0.1` (exactly pinned, same author, zero transitive dependencies). Engines unchanged (Node ≥ 20).

### Tooling
- **CI now enforces the full quality bar.** The workflow runs `typecheck → lint → build → cover` across the Node 20/22/24 matrix and a dedicated **mutation** job (Stryker, on Node 24) — so 100% coverage and the mutation threshold are gated on every push and PR, not just `build` + `test`.
- CI pins `TZ=Europe/Istanbul` so system-timezone default paths stay distinguishable from UTC in tests and mutation runs.


## 3.0.1 (2026-06-25)

### Added
- **`===` / `!==` condition operators.** Accepted as aliases for `==` / `!=`
  (which are already **strict** — value *and* type, no coercion). They're
  normalized to the canonical operator at compile time, so stored/serialized
  conditions are unchanged.

### Docs
- Quote string literals in condition examples and document operand **type
  inference**: a literal's type comes from how it's written (`100` is a number,
  `"100"` a string), so quote any value that could be misread as a
  number / `true`/`false`/`null` / `$.path`.


## 3.0.0 (2026-06-24)

The release that turns AccessControl from RBAC-with-attribute-filtering into a
full **policy engine** — landing the capabilities most requested since v2:
attribute conditions (ABAC), real ownership enforcement, custom (non-CRUD)
actions, deny-overrides, mandatory restriction gates, role groups & resource
categories, async checks, an audit event stream, one-call serialization, and a
hardened authorization path. The everyday API (`grant`/`deny`, `can`,
`createAny`/`readOwn`/…, `permission.granted` / `.attributes` / `.filter()`) is
unchanged — see [Migration](https://onury.io/accesscontrol/migration/) for the few breaking points and
[What's New](https://onury.io/accesscontrol/whats-new/) for worked examples.

### Added
- **Conditions (ABAC) — `.where()`.** Attach a declarative condition that decides
  whether a grant applies at check time, written as readable string sugar or
  canonical JSON. Operators: `==` `!=` `>` `>=` `<` `<=`, `in`, `contains`,
  `matches`, `startsWith`, `endsWith`, `before` / `after` / `between`, and `cidr`;
  combine with `{ and, or, not }`. The time helper `$.now.*` is auto-injected
  (overridable for deterministic tests). (fixes [#35](https://github.com/onury/accesscontrol/issues/35), [#41](https://github.com/onury/accesscontrol/issues/41))
- **Per-check context.** Supply condition data via `can(role, context)`, the
  fluent `.with(context)`, or `check({ context })`; ambient defaults via
  `new AccessControl(grants, { context })`.
- **Object-form checks — `check()` / `checkAsync()`.** Resolve an `IQueryInfo`
  (`{ role, resource, action, context }`) straight to a `Permission` — the
  programmatic alternative to the fluent `can(...).readAny(...)` chain.
- **Permission result** carries `granted` / `grantedAsync`, `attributes`,
  `roles`, `resource`, `action`, `possession` (the *resolved* possession — `any`
  when an `own` query is satisfied via an `any` grant), and `filter(data)` to
  strip a payload (object **or array of objects**) to the allowed attributes.
  (fixes [#23](https://github.com/onury/accesscontrol/issues/23), [#36](https://github.com/onury/accesscontrol/issues/36))
- **Enforced ownership.** `own` permissions now actually verify the record belongs
  to the requester. Configure once with `policy.ownerField` or a custom
  `policy.owner(ctx)` resolver; backward-compatible (with no resolver configured,
  `own` keeps v2 behavior). A blanket `any` grant still satisfies `own` via the
  cascade. (fixes [#14](https://github.com/onury/accesscontrol/issues/14), [#24](https://github.com/onury/accesscontrol/issues/24))
- **Custom (non-CRUD) actions — `.action()` / `.do()`.** Any action name works
  with the full possession / ownership / condition machinery (e.g.
  `action('publish:own', 'article')`). `.do()` is the one sanctioned alias and
  also covers CRUD. (fixes [#87](https://github.com/onury/accesscontrol/issues/87), [#46](https://github.com/onury/accesscontrol/issues/46))
- **Mandatory gates — `.require()`.** Independent restriction gates that can only
  narrow access: `granted = (a grant matches) AND (every applicable gate passes)`.
  Scoped globally, per `category()`, or per `resource()`. Exported/imported via
  `getRequirements()`.
- **Role groups & resource categories (`/`).** Declare a vocabulary with
  `setup({ roles, resources, actions })`, then grant to a group or category once
  and reach every member dynamically — a bounded, collision-free alternative to
  `*` (`media/photo ≠ legal/photo`). Introspect with `group()`, `category()`,
  `getGroups()`, `getCategories()`, `getVocabulary()`; manage with `removeGroup()`,
  `removeCategory()`. (fixes [#58](https://github.com/onury/accesscontrol/issues/58), [#103](https://github.com/onury/accesscontrol/issues/103))
- **Async checks & custom functions.** Register logic with
  `defineCondition(name, fn)` and reference it from a grant or gate as
  `{ fn, args }` (stays JSON-serializable). Resolve via `grantedAsync` /
  `checkAsync`; declarative checks stay synchronous.
- **Events & audit hooks.** A built-in, dependency-free emitter: `access` fires on
  every resolved check (granted *and* denied, with a denial `reason`), `change`
  tracks policy edits, `error` reports faults. Listeners are observational and
  isolated — a throwing listener never breaks a check. `on()` / `off()` /
  `once()`, with the `AccessControlEvent` enum.
- **One-call serialization — `snapshot()` / `restore()`.** `snapshot()` captures
  grants + gates + vocabulary as one plain-JSON object; `restore()` rebuilds the
  model exactly (a full replace through the validated `setGrants()` / `setup()` /
  `require()` paths). Survives `JSON.stringify` / a `JSONB` column.
- **Serialization primitives.** `getGrantsList()` (DB-friendly flat rows) ⇄
  `getGrants()` (object form), `getRequirements()` (gates), and `getVocabulary()`
  (the `setup()` input). The constructor accepts both object and list forms.
- **Structured options — `new AccessControl(grants, { engine, policy, context })`.**
  Three buckets: **`engine`** (mechanics & security — `pathPrefix`, `allowRegex`,
  `charset`, `safeErrors`), **`policy`** (your model — `ownerField` / `owner`,
  `strict` with `roles` / `checks` / `actions` / `resources` switches, plus
  action & resource allow-lists), and **`context`** (ambient condition data).
- **Policy lifecycle — `lock()` / `reset()`.** Freeze a finalized model against
  further edits, or clear it for a clean rebuild.
- **Introspection & management.** `getActions()` (all actions, or scoped to a
  role incl. inherited — fixes [#33](https://github.com/onury/accesscontrol/issues/33)),
  `getGroups()` / `getCategories()`, `hasGroup()` / `hasCategory()` / `hasRole()` /
  `hasResource()`, `getInheritedRolesOf()`, `removeGroup()` / `removeCategory()` /
  `removeRoles()` / `removeResources()`.
- **New named exports.** `Charset`, `ErrorCode`, `AccessControlEvent`, and the
  `AccessControlError` class, alongside `Action` / `Possession` — now real enums.
  (fixes [#90](https://github.com/onury/accesscontrol/issues/90))

### Changed
- **Grants model shape.** Possession is now a **field** and each action maps to an
  **array of rules** (`{ possession, attributes, effect?, condition? }`), so a
  single action can carry conditions, deny rules, and multiple coexisting rules —
  none of which the v2 attribute-list value had a slot for. Re-export once
  (`getGrants()` / `getGrantsList()`) to migrate persisted v2 data.
  ```js
  // v2 — possession fused into the key; value is just an attribute list (one rule):
  { user: { post: { 'read:any': ['*'] } } }

  // v3 — action key → array of rules; possession/effect/condition are fields,
  // so this is now representable (and v2 simply could not store it):
  { user: { post: { read: [
    { possession: 'any', attributes: ['*', '!secret'] },
    { possession: 'own', attributes: ['*'], condition: '$.post.status != "locked"' },
    { effect: 'deny', possession: 'any', attributes: ['ssn'] }
  ] } } }
  ```
- **Inheritance in the flat list travels as `$extend` rows**
  (`{ role, $extend: [...] }`). The programmatic `extend()` / `extendRole()` form
  is unchanged.
- **Name handling is case-preserving and charset-validated** (`[A-Za-z0-9_-]`).
  `Admin` and `admin` are now distinct; `:` `/` `$`, spaces and dots are reserved
  and rejected. Opt into international names with `engine.charset: Charset.UNICODE`.
- **`getGrants()` returns a frozen deep copy; `getGrantsList()` and
  `getRequirements()` return detached copies.** Mutate the model through the
  builder API instead.
- **`strict.roles` defaults on** (throws on an unknown role at check time, as v2
  did); set `policy.strict.roles = false` for lenient behavior.

### Removed
- **Breaking**: the default export — use the named `import { AccessControl } from 'accesscontrol'`.
- **Breaking**: static getters (`Action`, `Possession`, `Error`, …) on the
  `AccessControl` class — use the respective named imports.
- **Breaking**: redundant method aliases (`allow()`, `reject()`, `query()`,
  `inherit()`, …), in favor of canonical names — the one intentional alias kept
  is `.do()`. (fixes [#25](https://github.com/onury/accesscontrol/issues/25))

### Fixed
- **Inheritance override / deny-overrides.** An explicit `deny` now restricts
  inherited grants too — deny always wins. Grants are purely additive (a smaller
  child grant no longer shrinks an inherited one); `deny` does not cascade across
  possession (`deny create:any` still leaves `create:own`). (fixes [#34](https://github.com/onury/accesscontrol/issues/34))
- `utils.getUnionAttrsOfRoles()` no longer throws when a (flattened/extended) role
  does not define the queried resource.
- `utils.getCrossExtendingRole()` now returns `null` (instead of `false`) when no
  cross-inheritance is found.

### Security
- **`tryCan()` — fail-closed checks.** Identical to `can()` but never throws: an
  invalid query, a `strict` violation, or a custom/async condition hit on the sync
  path all resolve to `granted: false`. Prefer it on the request path so a thrown
  error can't become an accidental *allow*.
- **`strict.checks` defaults on** — if ownership is configured but the record is
  missing from the context, the check denies (secure by default).
- **Prototype-pollution-safe.** The gadget names `__proto__`, `prototype` and
  `constructor` are rejected; any name colliding with an inherited member
  (`toString`, …) is treated as plain data, never a prototype member.
- **Opt-in, ReDoS-guarded regex.** The `matches` operator is off by default
  (`engine.allowRegex`); when enabled, patterns are screened for catastrophic
  backtracking and condition nesting depth is bounded.
- **Redacted errors with stable codes.** Every `AccessControlError` carries a
  machine-readable `ErrorCode`; `engine.safeErrors` (default on) keeps
  caller-supplied values out of messages (they remain on `err.role` / etc.).
- **ASCII-by-default charset** (homograph-safe), with `Charset.UNICODE` as an
  explicit opt-in.

### Dev & environment
- **(Dev)** **Breaking**: ESM-only and requires **Node.js v20+**; the CommonJS
  build is removed (stay on v2 for CJS).
- **(Dev)** Ships an `exports` map — only the package root (`accesscontrol`) and
  `package.json` are importable; internal paths are no longer reachable.
- **(Dev)** Now built on `notation` v3 (`NotationGlob.union`, `Notation#filter`).
  (fixes [#96](https://github.com/onury/accesscontrol/issues/96))
- **(Dev)** Modernized toolchain: **TypeScript 6**, ESM-only build via `tsc` (no
  bundler), **Vitest** + istanbul coverage (from Jest/ts-jest), **Biome** lint +
  format (from ESLint/TSLint), **GitHub Actions** CI (from Travis), and shared
  config via `tsconfig-oy` / `biome-config-oy`.
- **(Dev)** Runs on **Deno** (`import … from 'npm:accesscontrol'`) and **Bun** in
  addition to Node.js ≥ 20 — a consequence of the pure-ESM, no-Node-builtins
  build. (fixes [#106](https://github.com/onury/accesscontrol/issues/106))


## v2.3.0 (2021-05-10)

### Added
- `IGrants`, `IGrantsItem`, `IGrantsList`, `IGrantsListItem` types.

### Changed
- `coveralls` and `notation` dependencies.

### Fixed
- `package-lock.json` errors.


## v2.2.1 (2018-02-24)

### Fixed
- An issue with attribute filtering caused by the core dependency Notation. Now [fixed](https://github.com/onury/notation/issues/7) and updated.
- **(Dev)** Updated dev-dependencies to latest versions. Removed yarn.


## v2.2.0 (2017-11-25)

**This release greatly improves stability!**

### Fixed
- An issue where action and possession of a permission query is not pre-normalized. Only   `#permission()` method was affected.
- An issue where it would throw even if `$extend` was used properly in the initial grants model, passed to the constructor or `#setGrants()`. Fixes [issue #22](https://github.com/onury/accesscontrol/issues/22).
- A memory leak (leading to "maximum call stack" error) occurs while processing role hierarchy.
- An issue where role validation would incorrectly return `true` in a specific case.

### Changed
- `#lock()` to throw a meaningful error if not successful.
- `#hasRole()` and `#hasResource()` methods to also accept a string array (to check for multiple at once), in addition to `string` (single).
- Various chain methods to throw when explicit invalid values are passed. e.g. `ac.grant()...` will not throw (omitted parameter allowed) but `ac.grant(undefined)...` will throw. This mitigates the chance of passing an unset variable by mistake.
- Various revisions, optimizations and clean-up.
- **(Dev)** Migrated tests to Jest. Refactored tests to TypeScript. Removed Jasmine and dependencies. 
- **(Dev)** Adapted `yarn`. Enabled test coverage via `jest`. Added `coveralls` support.
- **(Dev)** Added moooore tests. Revised code style. Improved coverage.


## v2.0.0 (2017-10-05)

### Changed
- **Breaking**: Cross role inheritance is no more allowed. Fixes [issue #18](https://github.com/onury/accesscontrol/issues/18).
- **Breaking**: Grants model cannot be emptied any more by omitting the parameter (e.g. `#setGrants()`) or passing `null`, `undefined`. This will throw. You need to either, explicitly call `#reset()` or set grants to an empty object (`{}`) in order to reset/empty grants safely. 
- **Breaking**: Renamed `#access()` to `#query()`. This is an alias for `#can()` method.
- `AccessControl` to throw if any reserved keywords are used (i.e. for role, resource names) such as `"$"`, `"$extend"`.

### Fixed
- An issue where deeper inherited roles (more than 1 level) would not be taken into account while querying for permissions. Fixes [issue #17](https://github.com/onury/accesscontrol/issues/17).
- A mutation issue occurred when resource attributes are unioned. ([Notation issue #2][notation-issue-2]).
- An issue with unioned attributes (when a role extends another and attributes (globs) are unioned for querying permissions). Fixes [issue #19](https://github.com/onury/accesscontrol/issues/19) ([Notation issue #3][notation-issue-3]).

### Added
- `AccessControl#lock()` method that freezes the underlying grants model and disables all functionality for modifying it. This is useful when you want to restrict any changes. Any attempts to modify (such as `#setGrants()`, `#grant()`, `#deny()`, etc) will throw after grants are locked. There is no `unlock()` method. It's like you lock the door and swallow the key. :yum:
- `AccessControl#isLocked` `boolean` property.
- `AccessControl#getInheritedRolesOf()` convenience method.
- The ability to detect invalid grants object passed to `AccessControl` instance. In order to prevent silent, future errors and mistakes; `AccessControl` now thoroughly inspects the grants object passed to constructor or `#setGrants()` method; and throws immediately if it has an invalid structure or configuration.
- The ability to parse comma-separated attributes. You can now use this, in addition to string arrays; for defining resource attributes.


## v1.5.4 (2017-09-22)

### Fixed
- An issue where the static method `AccessControl.filter()` does not return the filtered data properly. Fixes [issue #16](https://github.com/onury/accesscontrol/issues/16).


## v1.5.3 (2017-08-25)

### Changed
- Errors are now thrown with more [meaningful messages](https://github.com/onury/accesscontrol/issues/13#issuecomment-324755478).


## v1.5.2 (2017-07-02)

### Fixed
- An issue where the grants were not processed into the inner grants model structure; if an array is passed to `AccessControl` constructor; instead of using `.setGrants()`. Fixes [issue #10](https://github.com/onury/accesscontrol/issues/10).


## v1.5.1 (2017-05-24)

### Fixed
- TS import issue. Use `import { AccessControl } from 'accesscontrol'` in TypeScript projects.


## v1.5.0 (2017-03-08)

### Changed
- Migrated whole code base to TypeScript.
- You could grant permissions for multiple roles at once. Now, you can also grant permissions for multiple resources at the same time. This is very handy when you permit _all attributes_ of the resources; e.g. `ac.grant(['admin', 'superadmin']).readAny(['account', 'video'], ['*'])`. The caveat is that the resources (most probably) have different attributes; so you can either permit all, or only common attributes (e.g. `['id', 'name']`).
- Extending a role with a non-existent role will now throw.

### Added
- More strict validation checks. It will now throw on invalid information passed for both grants and permission checks. This helps prevent typos, unintended permission checks, etc...

### Fixed
- A bug where checking permission with multiple roles would mutate the permission attributes. Fixes [issue #2](https://github.com/onury/accesscontrol/issues/2).
- A mutation issue when an access definition object (`IAccessInfo` instead of role(s)) passed to `.grant()` or `.deny()` methods.


## v1.0.1 (2016-11-09)

### Fixed
- A syntax issue that throws when permission filter is called. Fixes [issue #1](https://github.com/onury/accesscontrol/issues/1).
- (Dev) added filter test.


## v1.0.0 (2016-09-10)

- initial release.


[notation]:https://github.com/onury/notation
[notation-issue-2]:https://github.com/onury/notation/issues/2
[notation-issue-3]:https://github.com/onury/notation/issues/3
