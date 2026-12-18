// dep modules
import { NotationGlob } from 'notation';
// own modules
import { AccessControlError } from '../core/index.js';
import { actions, ErrorCode, possessions } from '../enums/index.js';
import type {
  ConditionFunction,
  ConditionJSON,
  DenyReason,
  IAccessInfo,
  IGrant,
  IGrants,
  IGrantsItem,
  IGrantsList,
  IGrantsListItem,
  IQueryInfo,
  IResolveOptions,
  IResourceGrants,
  UnknownObject
} from '../types/index.js';
import { hasGrant, subtractAttributes } from './attributes.js';
import {
  assumeSchedules,
  compileCondition,
  evaluateCondition,
  evaluateConditionAsync
} from './condition.js';
import { EXTEND_KEY, GROUP_SEPARATOR } from './constants.js';
import { detail, eachKey, ecode, isEmptyArray, toStringArray, type } from './generic.js';
import { extendRole, getRoleHierarchyOf } from './roles.js';
import {
  type INameOptions,
  isDenyEffect,
  isMarkedDenied,
  normalizeAccessInfo,
  normalizeAttributes,
  normalizeName,
  normalizeQueryInfo,
  ruleFieldsOf,
  validName
} from './validation.js';

// ----------------------
// AC GRANTS UTILS
// ----------------------

export function eachRole(grants: IGrants, callback: (role: IGrantsItem, roleName: string) => void) {
  eachKey(grants, (name: string) => callback(grants[name], name));
}

export function eachRoleResource(
  grants: IGrants,
  callback: (role: string, resource: string, resourceInfo: IResourceGrants) => void
) {
  eachKey(grants, (role: string) => {
    const roleInfo = grants[role];
    eachKey(roleInfo, (resource: string) => {
      if (validName(resource, false, true)) {
        callback(role, resource, roleInfo[resource] as IResourceGrants);
      }
    });
  });
}

/**
 * Whether a condition is left out, or an empty column of a table. An empty list is not:
 * it is no condition, which would make the rule unconditional.
 */
const isNoCondition = (value: unknown): boolean =>
  value === undefined || value === null || (typeof value === 'string' && value.trim() === '');

/** Whether a part of a rule is left out, or is empty as in a column of a table. */
const isOmitted = (value: unknown): boolean =>
  value === undefined ||
  value === null ||
  isEmptyArray(value) ||
  (typeof value === 'string' && value.trim() === '');

/**
 * Validates and normalizes a single grant rule (`IGrant`). Any `condition` is
 * compiled to canonical JSON (and validated) using the given path prefix.
 */
function normalizeGrant(
  raw: unknown,
  action: string,
  pathPrefix: string,
  opts: INameOptions
): IGrant {
  const safe = opts.safeErrors !== false;
  if (type(raw) !== 'object') {
    throw new AccessControlError(`Invalid grant rule.${detail(safe, action)}`, {
      code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_GRANT),
      action
    });
  }
  const r = ruleFieldsOf(raw as object, opts) as Partial<IGrant>;
  const isMarked = isMarkedDenied((r as IAccessInfo).denied, opts);
  const isDeny = isDenyEffect(r.effect, opts, action) || isMarked;
  const attributes = normalizeAttributes(r.attributes, isDeny, opts, action);
  const grant: IGrant = { attributes, possession: 'any' };

  if (!isOmitted(r.possession)) {
    const p = String(r.possession).trim();
    if (possessions.indexOf(p) < 0) {
      throw new AccessControlError(`Invalid possession.${detail(safe, p)}`, {
        code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_ACTION),
        action
      });
    }
    grant.possession = p as 'own' | 'any';
  }

  if (isDeny) grant.effect = 'deny';

  if (!isNoCondition(r.condition)) {
    grant.condition = compileCondition(
      r.condition as ConditionJSON,
      pathPrefix,
      opts.errorCodePrefix,
      opts.safeErrors !== false
    );
  }

  return grant;
}

/**
 * Makes sure that a key is not defined yet. Keys are trimmed, so two of them in an
 * object can stand for the same name (`'read'` and `'read '`), and the second one
 * would replace the rules of the first, denies included.
 * @throws {AccessControlError} - If the target already has the given name.
 */
function assertUnique(target: object, name: string, opts: INameOptions): void {
  if (!Object.hasOwn(target, name)) return;
  throw new AccessControlError(
    `Invalid grants object. The same name is defined twice.${detail(opts.safeErrors !== false, name)}`,
    { code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_GRANT) }
  );
}

/**
 * Validates and normalizes a resource definition (`action → IGrant[]`).
 */
function normalizeResourceGrants(
  raw: unknown,
  pathPrefix: string,
  opts: INameOptions
): IResourceGrants {
  const safe = opts.safeErrors !== false;
  if (type(raw) !== 'object') {
    throw new AccessControlError('Invalid resource definition.', {
      code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_GRANT)
    });
  }
  const out: IResourceGrants = {};
  eachKey(raw as UnknownObject, (action: string) => {
    // any valid name is a permitted action (charset-validated); CRUD is not
    // special. Possession lives in the rule, so the key must be a bare name.
    const act = normalizeName(action, false, opts);
    assertUnique(out, act, opts);
    const rules = (raw as UnknownObject)[action];
    if (!Array.isArray(rules)) {
      throw new AccessControlError(
        `Invalid grant rules (expected an array).${detail(safe, action)}`,
        {
          code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_GRANT),
          action
        }
      );
    }
    out[act] = rules.map((rule) => normalizeGrant(rule, act, pathPrefix, opts));
  });
  return out;
}

/**
 * Inspects/normalizes a flat grants list into an `IGrants` model. Rule rows are
 * committed first; inheritance rows (`{ role, $extend }`) second — so an extended
 * role can be defined anywhere in the list (the fix).
 *
 * A row is either of them. It can have the keys of the other kind, as a row of a
 * table does, but empty.
 */
function inspectGrantsList(list: IGrantsList, pathPrefix: string, opts: INameOptions): IGrants {
  const grants: IGrants = {};
  const rows = list.filter(Boolean).map((item) => {
    if (typeof item !== 'object') return item;
    const fields = ruleFieldsOf(item, opts);
    // a row that is not a plain object goes on as it is, to be refused as such
    return type(item) === 'object' ? fields : item;
  });
  // a row with no more than a role and an empty `$extend` is for a role without rules
  const columns = [
    'resource',
    'action',
    'possession',
    'attributes',
    'condition',
    'effect'
  ] as const;
  const isRule = (item: IGrantsListItem) =>
    item.$extend === undefined ||
    !isOmitted(item.resource) ||
    !isOmitted(item.action) ||
    (isOmitted(item.$extend) && columns.some((key) => !isOmitted(item[key])));

  rows.filter(isRule).forEach((item) => {
    if (!isOmitted(item.$extend)) {
      throw new AccessControlError(
        'Invalid grants list. A row is either a rule or has "$extend", not both.',
        { code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_GRANT) }
      );
    }
    commitToGrants(grants, item, pathPrefix, opts);
  });
  rows.forEach((item) => {
    if (isRule(item)) return;
    // it would be dropped, and the inheritance wider than written
    const isDenied =
      isDenyEffect(item.effect, opts) || isMarkedDenied((item as IAccessInfo).denied, opts);
    // (`any` and all attributes say what the inheritance does)
    const isAny = (value: unknown) => typeof value === 'string' && value.trim() === 'any';
    const isAll = (value: unknown) => {
      const list = toStringArray(value);
      return list.length === 1 && list[0] === '*';
    };
    const isLimited =
      (!isOmitted(item.possession) && !isAny(item.possession)) ||
      (!isOmitted(item.attributes) && !isAll(item.attributes));
    if (!isNoCondition(item.condition) || isDenied || isLimited) {
      throw new AccessControlError(
        'Invalid grants list. A row is either a rule or has "$extend", not both.',
        { code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_GRANT) }
      );
    }
    const role = normalizeName(item.role, true, opts);
    if (!Object.hasOwn(grants, role)) grants[role] = {};
    extendRole(grants, role, extendedRoles(item.$extend, opts), opts);
  });
  return grants;
}

/**
 * Normalizes the value of `$extend`.
 * @throws {AccessControlError} - If it's neither a string nor an array: read as none,
 * it would lose the denies of the extended roles.
 */
function extendedRoles(value: unknown, opts: INameOptions): string[] {
  if (isOmitted(value)) return [];
  if (typeof value !== 'string' && !Array.isArray(value)) {
    throw new AccessControlError(
      `Invalid $extend, expected a role or an array of roles.${detail(opts.safeErrors !== false, value)}`,
      { code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_INHERITANCE) }
    );
  }
  return toStringArray(value).map((r: string) => normalizeName(r, true, opts));
}

/**
 * Inspects whether the given grants object/array has a valid structure and
 * returns a normalized `IGrants` model for internal use.
 * @throws {AccessControlError} - If the grants have an invalid structure.
 */
export function getInspectedGrants(
  o: unknown,
  pathPrefix: string = '$',
  opts: INameOptions = {}
): IGrants {
  const t = type(o);
  if (t === 'array') return inspectGrantsList(o as IGrantsList, pathPrefix, opts);
  if (t !== 'object') {
    throw new AccessControlError('Invalid grants object. Expected an array or object.', {
      code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_GRANT)
    });
  }

  const src = o as IGrants;
  const grants: IGrants = {};
  const pendingExtends: Array<{ role: string; ext: string[] }> = [];

  eachKey(src, (roleName: string) => {
    const role = normalizeName(roleName, true, opts);
    const roleObj = src[roleName];
    if (type(roleObj) !== 'object') {
      throw new AccessControlError(
        `Invalid role definition.${detail(opts.safeErrors !== false, role)}`,
        { code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_GRANT), role }
      );
    }
    assertUnique(grants, role, opts);
    grants[role] = {};

    eachKey(roleObj as UnknownObject, (key: string) => {
      if (key === EXTEND_KEY) {
        const ext = extendedRoles((roleObj as IGrantsItem).$extend, opts);
        if (ext.length > 0) pendingExtends.push({ role, ext });
      } else {
        const resource = normalizeName(key, true, opts);
        assertUnique(grants[role], resource, opts);
        grants[role][resource] = normalizeResourceGrants(
          (roleObj as UnknownObject)[key],
          pathPrefix,
          opts
        );
      }
    });
  });

  // apply inheritance after all roles exist (validates existence + cross-extend)
  pendingExtends.forEach(({ role, ext }) => {
    extendRole(grants, role, ext, opts);
  });
  return grants;
}

/**
 * Gets all the unique resources granted access for at least one role.
 */
export function getResources(grants: IGrants): string[] {
  const resources: UnknownObject = {};
  eachRoleResource(grants, (_role: string, resource: string) => {
    resources[resource] = null;
  });
  return Object.keys(resources);
}

/**
 * Gets all unique action names that appear anywhere in the grants model (the
 * strict-mode known-actions set).
 */
export function getActions(grants: IGrants, roles?: string[]): string[] {
  const out: UnknownObject = {};
  eachRoleResource(grants, (role: string, _resource: string, resInfo: IResourceGrants) => {
    if (roles && !roles.includes(role)) return;
    eachKey(resInfo, (action: string) => {
      out[action] = null;
    });
  });
  return Object.keys(out);
}

/**
 * Serializes the internal grants object into the flat **grants list** form (the
 * DB-friendly shape) — the inverse of {@link inspectGrantsList}. Each grant
 * rule becomes a row (`{ role, resource, action, possession, attributes,
 * condition?, effect? }`) and each role's `$extend` becomes one inheritance row
 * (`{ role, $extend }`). Round-trips: feeding the result back to AccessControl
 * reproduces the same model.
 */
export function toGrantsList(grants: IGrants): IGrantsList {
  const list: IGrantsListItem[] = [];
  eachKey(grants, (role: string) => {
    const roleObj = grants[role];
    const ext = (roleObj as IGrantsItem).$extend;
    if (Array.isArray(ext) && ext.length > 0) list.push({ role, $extend: [...ext] });
    // a role without any rule has a row of its own, for the ones that extend it
    else if (Object.keys(roleObj).length === 0) list.push({ role, $extend: [] });

    eachKey(roleObj as UnknownObject, (key: string) => {
      if (key === EXTEND_KEY) return;
      const resourceGrants = (roleObj as UnknownObject)[key] as IResourceGrants;
      eachKey(resourceGrants, (action: string) => {
        const rules = resourceGrants[action];
        /* istanbul ignore next -- defensive: action values are always rule arrays */
        if (!Array.isArray(rules)) return;
        rules.forEach((rule: IGrant) => {
          /* istanbul ignore next -- defensive: stored rules always carry a possession */
          const possession = rule.possession ?? 'any';
          const row: IGrantsListItem = {
            role,
            resource: key,
            action,
            possession,
            attributes: [...rule.attributes]
          };
          if (rule.condition !== undefined) row.condition = structuredClone(rule.condition);
          if (rule.effect === 'deny') row.effect = 'deny';
          list.push(row);
        });
      });
    });
  });
  return list;
}

/**
 * Commits the given access info to the grants model by pushing an `IGrant` rule
 * onto `grants[role][resource][action]` (an array — Option B, multiple rules
 * per action). Omitted attributes default to `['*']`.
 *
 * The chain, an `IAccessInfo` object and a grants list row all go through here, so
 * that each is validated the same way. What is stored is a copy.
 *
 * @param grants
 * @param access
 * @throws {AccessControlError} - If the access info fails validation.
 */
export function commitToGrants(
  grants: IGrants,
  access: IAccessInfo | IGrantsListItem,
  pathPrefix: string = '$',
  opts: INameOptions = {}
) {
  const ai = normalizeAccessInfo(access, opts);
  const action = ai.action as string;
  const possession = ai.possession as 'own' | 'any';
  // Compile to canonical JSON up front so dedup (condKey) and storage compare
  // equivalent conditions consistently.
  const condition = isNoCondition(ai.condition)
    ? undefined
    : compileCondition(
        ai.condition as ConditionJSON,
        pathPrefix,
        opts.errorCodePrefix,
        opts.safeErrors !== false
      );

  (ai.role as string[]).forEach((role: string) => {
    if (!Object.hasOwn(grants, role)) grants[role] = {};
    const roleItem = grants[role];

    const effect: 'grant' | 'deny' = ai.denied ? 'deny' : 'grant';
    const condKey = condition === undefined ? '' : JSON.stringify(condition);

    (ai.resource as string[]).forEach((res: string) => {
      if (!Object.hasOwn(roleItem, res)) roleItem[res] = {};
      const resItem = roleItem[res] as IResourceGrants;
      if (!Array.isArray(resItem[action])) resItem[action] = [];

      // Re-granting the same (possession + effect + condition) replaces its
      // attributes (last-write-wins). Rules with a different condition coexist
      // as separate entries (multiple conditional rules per action). Denies add
      // up instead: a later one never gives back what an earlier one took. Each
      // stays a rule of its own, as a negated attribute is an exception to its
      // own rule only.
      const attributes = [...(ai.attributes as string[])];
      const existing = resItem[action].find(
        /* istanbul ignore next -- defensive `?? default`s: stored rules are normalized */
        (g: IGrant) =>
          (g.possession ?? 'any') === possession &&
          (g.effect ?? 'grant') === effect &&
          (g.condition === undefined ? '' : JSON.stringify(g.condition)) === condKey &&
          (effect === 'grant' || JSON.stringify(g.attributes) === JSON.stringify(attributes))
      );

      if (existing) {
        existing.attributes = attributes;
      } else {
        const grant: IGrant = { attributes, possession };
        if (condition !== undefined) grant.condition = condition;
        if (effect === 'deny') grant.effect = 'deny';
        resItem[action].push(grant);
      }
    });
  });
}

/**
 * Determines whether the requester owns the record; `undefined` when that can't
 * be verified (record, owner or user id missing, or the resolver doesn't say).
 *
 * Precedence: a custom `owner(ctx)` resolver wins (its `true` or `false`); otherwise
 * the `ownerField` convention compares `context.user.id` to
 * `context.<resource>[ownerField]`. With **no resolver configured**, ownership
 * is not enforced — an `own` rule applies as in v2 (option (b)).
 */
function ownsRecord(
  ctx: UnknownObject,
  resource: string,
  options?: IResolveOptions
): boolean | undefined {
  if (typeof options?.owner === 'function') {
    const isOwner: unknown = options.owner(ctx);
    // a promise is no answer, and no one waits for it: it should not end the process
    if (isOwner instanceof Promise) isOwner.catch(() => {});
    // anything else (nothing, or a promise) doesn't say
    return typeof isOwner === 'boolean' ? isOwner : undefined;
  }
  const ownerField = options?.ownerField;
  if (!ownerField) return true; // no resolver ⇒ no ownership gate (v2)
  // prototype-safe: only an own context property counts as the record (a
  // resource named like an inherited member must not read e.g. ctx.toString)
  const record = (Object.hasOwn(ctx, resource) ? ctx[resource] : undefined) as
    | UnknownObject
    | undefined;
  const user = ctx.user as UnknownObject | undefined;
  const ownerId = record == null ? undefined : record[ownerField];
  const userId = user == null ? undefined : user.id;
  if (ownerId === undefined || userId === undefined) return undefined;
  // two blank ids are no match: an unowned record isn't a guest's own
  const isBlank = (id: unknown) => id === null || id === '';
  if (isBlank(ownerId) && isBlank(userId)) return undefined;
  return userId === ownerId;
}

/**
 * Gets a function that asks the given one once, and gives that answer from then on.
 * Whether the requester owns the record is one fact in a check: an `owner()` that
 * answers otherwise the next time can't have an `own` grant apply and an `own` deny not.
 */
function askedOnce<T>(ask: () => T): () => T {
  let answer: { value: T } | undefined;
  return () => {
    answer ??= { value: ask() };
    return answer.value;
  };
}

/** Resolved per-check scope shared by the sync and async resolvers. */
interface ResolutionScope {
  queriedRoles: string[];
  resource: string;
  action: string;
  possession: 'own' | 'any';
  pathPrefix: string;
  baseContext: UnknownObject;
  strictRoles: boolean;
  /** Whether the `matches` regex operator is permitted (policy.allowRegex). */
  allowRegex: boolean;
  /** Charset / safe-errors policy threaded into name validation + messages. */
  nameOpts: INameOptions;
  category?: string;
  resourceKeys: string[];
  knownRoles: Set<string>;
  /** Applicable require() gates (global + category + resource), pre-collected. */
  gates: ConditionJSON[];
  /** Context used to evaluate the require() gates. */
  gateCtx: UnknownObject;
}

/**
 * Reads a requirement bucket prototype-safely: returns the bucket's **own**
 * gate array for `key`, or `[]` for any key that isn't an own property (so an
 * inherited member name like `toString` can never surface a function here and
 * crash the gate spread).
 */
function ownGates(bucket: Record<string, ConditionJSON[]>, key: string): ConditionJSON[] {
  return Object.hasOwn(bucket, key) ? bucket[key] : [];
}

/**
 * Validates the query, runs the `strict` typo-protection throws, and computes
 * the per-check scope (categories, role known-set, applicable require() gates)
 * shared by {@link getUnionAttrsOfRoles} and its async sibling.
 */
function prepareResolution(
  grants: IGrants,
  query: IQueryInfo,
  options?: IResolveOptions
): ResolutionScope {
  const nameOpts: INameOptions = {
    charset: options?.charset,
    safeErrors: options?.safeErrors,
    errorCodePrefix: options?.errorCodePrefix
  };
  const safe = options?.safeErrors !== false;
  query = normalizeQueryInfo(query, nameOpts);
  const queriedRoles = query.role as string[];
  const resource = query.resource as string;
  const action = query.action as string;
  const possession = query.possession as 'own' | 'any';
  const pathPrefix = options?.pathPrefix ?? '$';
  const baseContext = options?.context ?? {};
  const strictRoles = options?.strictRoles !== false; // default true
  const allowRegex = options?.allowRegex === true; // default false (opt-in)

  // optional typo-protection — throw on an unknown action/resource
  // instead of silently returning granted:false. Known sets derive from the
  // grants (+ CRUD for actions, + declared vocabulary, + explicit policy lists).
  if (options?.strictActions) {
    /* istanbul ignore next -- optional vocab/policy lists default to [] */
    const extra = [...(options.vocabActions ?? []), ...(options.policyActions ?? [])];
    const known = new Set([...actions, ...getActions(grants), ...extra]);
    if (!known.has(action)) {
      throw new AccessControlError(`Unknown action (strict.actions).${detail(safe, action)}`, {
        code: ecode(nameOpts.errorCodePrefix, ErrorCode.UNKNOWN_ACTION),
        action
      });
    }
  }
  if (options?.strictResources) {
    /* istanbul ignore next -- optional vocab/policy lists default to [] */
    const extra = [...(options.vocabResources ?? []), ...(options.policyResources ?? [])];
    const known = new Set([...getResources(grants), ...extra]);
    if (!known.has(resource)) {
      throw new AccessControlError(
        `Unknown resource (strict.resources).${detail(safe, resource)}`,
        {
          code: ecode(nameOpts.errorCodePrefix, ErrorCode.UNKNOWN_RESOURCE),
          resource
        }
      );
    }
  }

  // resource categories: a qualified `category/resource` check also reads
  // grants made at the category level (dynamic bulk grant). Bare resources are
  // unaffected (backward compatible).
  const category = resource.includes(GROUP_SEPARATOR)
    ? resource.split(GROUP_SEPARATOR)[0]
    : undefined;
  const resourceKeys = category ? [resource, category] : [resource];
  const knownRoles = new Set(options?.vocabRoles ?? []);

  // require() gates — applicable = global + the resource's category + the
  // resource itself. Collected here; evaluated by the caller (sync or async).
  const req = options?.requirements;
  // Prototype-safe lookups: a resource/category named like an inherited Object
  // member (`toString`, `valueOf`, `constructor`, …) must read as "no gates",
  // not the inherited function (which would throw on spread). See ownGates.
  const gates: ConditionJSON[] = req
    ? [
        ...req.global,
        ...(category ? ownGates(req.categories, category) : []),
        ...ownGates(req.resources, resource)
      ]
    : [];
  const gateCtx: UnknownObject = {
    ...baseContext,
    roles: queriedRoles,
    resource,
    action,
    possession,
    category
  };

  return {
    queriedRoles,
    resource,
    action,
    possession,
    pathPrefix,
    baseContext,
    strictRoles,
    allowRegex,
    nameOpts,
    category,
    resourceKeys,
    knownRoles,
    gates,
    gateCtx
  };
}

/**
 * For a single queried role, resolves its flattened node set (self + dynamic
 * group, each via `$extend`) and the per-role evaluation context. Returns `null`
 * when the role contributes nothing (unknown-but-lenient, or known-but-ungranted);
 * throws under `strict.roles` for a genuinely unknown role.
 */
function collectRoleResolution(
  qr: string,
  grants: IGrants,
  s: ResolutionScope
): { ctx: UnknownObject; flat: Set<string> } | null {
  const group = qr.includes(GROUP_SEPARATOR) ? qr.split(GROUP_SEPARATOR)[0] : undefined;
  const selfHas = Object.hasOwn(grants, qr);
  const groupHas = !!group && Object.hasOwn(grants, group);

  if (!selfHas && !groupHas) {
    const isKnown = s.knownRoles.has(qr) || (!!group && s.knownRoles.has(group));
    if (s.strictRoles && !isKnown) {
      throw new AccessControlError(
        `Role not found.${detail(s.nameOpts.safeErrors !== false, qr)}`,
        {
          code: ecode(s.nameOpts.errorCodePrefix, ErrorCode.ROLE_NOT_FOUND),
          role: qr
        }
      );
    }
    return null;
  }

  // query metadata wins over caller context (no spoofing what you check).
  const ctx: UnknownObject = {
    ...s.baseContext,
    role: qr,
    roles: s.queriedRoles,
    resource: s.resource,
    action: s.action,
    possession: s.possession,
    category: s.category
  };
  const flat = new Set<string>();
  if (selfHas) {
    getRoleHierarchyOf(grants, qr, s.nameOpts).forEach((r: string) => {
      flat.add(r);
    });
  }
  if (groupHas) {
    getRoleHierarchyOf(grants, group as string, s.nameOpts).forEach((r: string) => {
      flat.add(r);
    });
  }
  return { ctx, flat };
}

/** Diagnostic flags accumulated across a resolution, used to derive a reason. */
interface ResolveFlags {
  /** A rule existed for the (resource, action) — i.e. something was a candidate. */
  candidate: boolean;
  /** A candidate rule's `condition` failed. */
  condFail: boolean;
  /** A candidate rule failed *only* because of its `during` schedule. */
  schedFail: boolean;
  /** An `own` rule was skipped because ownership wasn't verified. */
  ownFail: boolean;
  /** An `any` grant still allows something once the denies are subtracted. */
  grantAny: boolean;
}

/**
 * The applicable rules of one queried role (its whole chain), by possession.
 * Grants are unioned; each deny rule keeps its own list, since a negated
 * attribute in it is an exception to that rule only.
 */
interface RoleRules {
  grantAny: string[];
  grantOwn: string[];
  denyAny: string[][];
  denyOwn: string[][];
}

/** Creates an empty {@link RoleRules} accumulator. */
function newRoleRules(): RoleRules {
  return { grantAny: [], grantOwn: [], denyAny: [], denyOwn: [] };
}

/**
 * Collects a single (already condition-filtered) rule. An `any` rule applies to
 * both kinds of query, an `own` rule only to an `own` query for a record the
 * requester owns. When that can't be verified, `strict.checks` (default `true`)
 * takes the safe side: an `own` grant is left out and an `own` deny applies.
 * With it off, both apply; a custom `owner` resolver that answers neither `true` nor
 * `false` still gets the safe side. Pure & sync.
 */
function applyRule(
  rule: IGrant,
  s: ResolutionScope,
  owns: () => boolean | undefined,
  options: IResolveOptions | undefined,
  acc: RoleRules,
  flags: ResolveFlags
): void {
  const isOwn = rule.possession !== 'any';
  if (isOwn) {
    if (s.possession === 'any') return;
    const owned = owns();
    // with the checks off, a missing owner is let through; not a resolver's non-answer
    const isLenient = options?.strictChecks === false && typeof options.owner !== 'function';
    const unverified = owned === undefined && !isLenient;
    const isDeny = rule.effect === 'deny';
    // a deny for someone else's record is no reason for a denial
    if (unverified || (owned === false && !isDeny)) flags.ownFail = true;
    if (owned === false || (unverified && !isDeny)) return;
  }
  if (rule.effect === 'deny') {
    (isOwn ? acc.denyOwn : acc.denyAny).push(rule.attributes);
  } else if (isOwn) {
    acc.grantOwn = NotationGlob.union(acc.grantOwn, rule.attributes);
  } else {
    acc.grantAny = NotationGlob.union(acc.grantAny, rule.attributes);
  }
}

/**
 * Nets one role's grants against its denies. A deny takes from the grants its
 * possession reaches: `deny any` from what `any` grants give, on an `own` query
 * too, where those grants cascade; an explicit `own` grant is left to it.
 * `deny own` takes from everything an `own` query is given.
 */
function netOfRole(acc: RoleRules, flags: ResolveFlags): string[] {
  const any = subtractAttributes(acc.grantAny, [...acc.denyAny, ...acc.denyOwn]);
  const own = subtractAttributes(acc.grantOwn, acc.denyOwn);
  if (hasGrant(any)) flags.grantAny = true;
  return unionAll([any, own].filter(hasGrant));
}

/** Unions attribute sets that are already net of their denies. */
function unionAll(sets: string[][]): string[] {
  if (sets.length === 0) return [];
  let attrs = sets[0];
  for (let i = 1; i < sets.length; i++) attrs = NotationGlob.union(attrs, sets[i]);
  return attrs;
}

/** Derives the denial reason from the final attributes + diagnostic flags. */
function reasonFor(attributes: string[], flags: ResolveFlags): DenyReason | undefined {
  if (hasGrant(attributes)) return undefined;
  if (!flags.candidate) return 'no_grant';
  if (flags.ownFail) return 'ownership_failed';
  // a rule blocked only by its schedule would grant at a covered instant —
  // "granted, but not now" outranks the generic condition failure.
  if (flags.schedFail) return 'out_of_schedule';
  if (flags.condFail) return 'condition_failed';
  return 'no_grant';
}

/**
 * Whether a just-failed condition passes with its `during` leaves assumed
 * satisfied — i.e. time was the *only* blocker ("granted, but not now").
 * Fail-safe: any evaluation error from the transformed form (e.g. an async
 * `{ fn }` reached only once a schedule is assumed true) reads as "not
 * schedule-only", so the generic reason is reported instead.
 */
function failedOnScheduleOnly(
  condition: ConditionJSON,
  ctx: UnknownObject,
  s: ResolutionScope
): boolean {
  let scheduleOnly = false;
  try {
    scheduleOnly = evaluateCondition(
      assumeSchedules(condition),
      ctx,
      s.pathPrefix,
      s.allowRegex,
      s.nameOpts.errorCodePrefix
    );
  } catch {
    // the probe reached something the real evaluation short-circuited past
    // (e.g. an async `{ fn }` behind an assumed schedule) — not provably
    // schedule-only, so the generic reason stands.
  }
  return scheduleOnly;
}

/** Async sibling of {@link failedOnScheduleOnly} (awaits `{ fn }` conditions). */
async function failedOnScheduleOnlyAsync(
  condition: ConditionJSON,
  ctx: UnknownObject,
  s: ResolutionScope,
  registry: Record<string, ConditionFunction>
): Promise<boolean> {
  let scheduleOnly = false;
  try {
    scheduleOnly = await evaluateConditionAsync(
      assumeSchedules(condition),
      ctx,
      s.pathPrefix,
      registry,
      s.allowRegex,
      s.nameOpts.errorCodePrefix
    );
  } catch {
    // see failedOnScheduleOnly — a probe error reads as "not schedule-only".
  }
  return scheduleOnly;
}

/**
 * The possession that *effectively* grants access. Since `any` ⊇ `own`, an `any`
 * grant wins when one applied; otherwise an applied `own` grant. On denial there
 * is no granting possession, so the requested one is echoed back.
 */
function possessionFor(
  attributes: string[],
  requested: 'own' | 'any',
  flags: ResolveFlags
): 'own' | 'any' {
  if (!hasGrant(attributes)) return requested;
  return flags.grantAny ? 'any' : 'own';
}

/** The result of a resolution: effective attributes, denial reason, possession. */
export interface ResolveResult {
  attributes: string[];
  reason?: DenyReason;
  /** The possession that effectively granted access (the requested one on denial). */
  possession: 'own' | 'any';
}

/**
 * Resolves the effective attributes (+ denial reason) for the given query
 * — synchronous.
 *
 * Per queried role chain: union granted attributes, subtract denied attributes
 * (deny-overrides). Grants cascade across possession (`any` ⊇ `own`), net of the
 * `any` denies; a `deny any` leaves an explicit `own` grant alone. Finally, union
 * the per-chain results across all queried roles.
 *
 * A rule whose `condition` fails for the check context is dropped from the
 * applicability set. An `own`-possession rule additionally requires
 * verified ownership. A custom/async `{ fn }` condition throws
 * `asyncRequired` — use {@link resolveAccessAsync}.
 *
 * @param grants
 * @param query
 * @param options - Resolved engine options (path prefix, context, ownership,
 * strict, vocabulary, require() gates). Query metadata is injected after the
 * caller context, so it always wins.
 */
export function resolveAccess(
  grants: IGrants,
  query: IQueryInfo,
  options?: IResolveOptions
): ResolveResult {
  const s = prepareResolution(grants, query, options);

  // gates short-circuit at the first failure (as before); the reason reflects
  // that failing gate — out_of_schedule when only its `during` schedule failed.
  for (const g of s.gates) {
    if (!evaluateCondition(g, s.gateCtx, s.pathPrefix, s.allowRegex, s.nameOpts.errorCodePrefix)) {
      return {
        attributes: [],
        reason: failedOnScheduleOnly(g, s.gateCtx, s) ? 'out_of_schedule' : 'require_failed',
        possession: s.possession
      };
    }
  }

  const flags: ResolveFlags = {
    candidate: false,
    condFail: false,
    schedFail: false,
    ownFail: false,
    grantAny: false
  };
  const perRole: string[][] = [];
  for (const qr of s.queriedRoles) {
    const r = collectRoleResolution(qr, grants, s);
    if (!r) continue;
    const acc = newRoleRules();
    const owns = askedOnce(() => ownsRecord(r.ctx, s.resource, options));
    for (const roleName of r.flat) {
      for (const resKey of s.resourceKeys) {
        const rules = (grants[roleName]?.[resKey] as IResourceGrants | undefined)?.[s.action];
        if (!Array.isArray(rules)) continue;
        for (const rule of rules) {
          flags.candidate = true;
          if (
            rule.condition !== undefined &&
            !evaluateCondition(
              rule.condition,
              r.ctx,
              s.pathPrefix,
              s.allowRegex,
              s.nameOpts.errorCodePrefix
            )
          ) {
            flags.condFail = true;
            if (failedOnScheduleOnly(rule.condition, r.ctx, s)) flags.schedFail = true;
            continue;
          }
          applyRule(rule, s, owns, options, acc, flags);
        }
      }
    }
    perRole.push(netOfRole(acc, flags));
  }
  const attributes = unionAll(perRole);
  return {
    attributes,
    reason: reasonFor(attributes, flags),
    possession: possessionFor(attributes, s.possession, flags)
  };
}

/**
 * Async sibling of {@link resolveAccess}. Identical resolution, but
 * `await`s any custom `{ fn }` conditions (rules and require() gates) against the
 * registered condition functions (`options.conditions`).
 */
export async function resolveAccessAsync(
  grants: IGrants,
  query: IQueryInfo,
  options?: IResolveOptions
): Promise<ResolveResult> {
  const s = prepareResolution(grants, query, options);
  const registry = options?.conditions ?? {};

  for (const g of s.gates) {
    if (
      !(await evaluateConditionAsync(
        g,
        s.gateCtx,
        s.pathPrefix,
        registry,
        s.allowRegex,
        s.nameOpts.errorCodePrefix
      ))
    ) {
      return {
        attributes: [],
        reason: (await failedOnScheduleOnlyAsync(g, s.gateCtx, s, registry))
          ? 'out_of_schedule'
          : 'require_failed',
        possession: s.possession
      };
    }
  }

  const flags: ResolveFlags = {
    candidate: false,
    condFail: false,
    schedFail: false,
    ownFail: false,
    grantAny: false
  };
  const perRole: string[][] = [];
  for (const qr of s.queriedRoles) {
    const r = collectRoleResolution(qr, grants, s);
    if (!r) continue;
    const acc = newRoleRules();
    const owns = askedOnce(() => ownsRecord(r.ctx, s.resource, options));
    for (const roleName of r.flat) {
      for (const resKey of s.resourceKeys) {
        const rules = (grants[roleName]?.[resKey] as IResourceGrants | undefined)?.[s.action];
        if (!Array.isArray(rules)) continue;
        for (const rule of rules) {
          flags.candidate = true;
          if (
            rule.condition !== undefined &&
            !(await evaluateConditionAsync(
              rule.condition,
              r.ctx,
              s.pathPrefix,
              registry,
              s.allowRegex,
              s.nameOpts.errorCodePrefix
            ))
          ) {
            flags.condFail = true;
            if (await failedOnScheduleOnlyAsync(rule.condition, r.ctx, s, registry)) {
              flags.schedFail = true;
            }
            continue;
          }
          applyRule(rule, s, owns, options, acc, flags);
        }
      }
    }
    perRole.push(netOfRole(acc, flags));
  }
  const attributes = unionAll(perRole);
  return {
    attributes,
    reason: reasonFor(attributes, flags),
    possession: possessionFor(attributes, s.possession, flags)
  };
}
