// own modules
import { AccessControlError } from '../core/index.js';
import { type Action, ErrorCode, Possession, possessions } from '../enums/index.js';
import type { IAccessInfo, IGrantsListItem, IQueryInfo } from '../types/index.js';
import {
  GROUP_SEPARATOR,
  GROUP_UNGROUPED,
  NAME_RE,
  POSSESSION_SEPARATOR,
  RESERVED_NAMES
} from './constants.js';
import {
  detail,
  ecode,
  hasDefined,
  impliedStar,
  inheritedFieldOf,
  isFilledStringArray,
  toStringArray,
  type
} from './generic.js';

// ----------------------
// AC VALIDATION UTILS
// ----------------------

/**
 * Per-instance name/error policy threaded into the validation helpers from the
 * engine. Defaults are secure: ASCII charset, redacted (safe) error messages.
 */
export interface INameOptions {
  /** Allowed-name pattern (`engine.charset`). Defaults to the ASCII set. */
  charset?: RegExp;
  /** `engine.safeErrors` — when `true` (default), messages omit dynamic input. */
  safeErrors?: boolean;
  /** `engine.errorCodePrefix` — prepended to every `err.code` (default `''`). */
  errorCodePrefix?: string;
}

/**
 * Checks whether the given access info can be commited to grants model.
 * @param info
 */
export function isInfoFulfilled(info: IAccessInfo | IQueryInfo): boolean {
  return hasDefined(info, 'role') && hasDefined(info, 'action') && hasDefined(info, 'resource');
}

/**
 * Validates and normalizes a single name (role, resource or action segment).
 * Case-preserving; trims ends; allows the configured charset (ASCII by default).
 * Always rejects the structural separators (`/` `:`), the `$` sigil and the
 * reserved prototype-pollution keywords (`__proto__`, `prototype`,
 * `constructor`).
 *
 * With `allowQualified` (roles/resources) a single `/` is permitted,
 * splitting a `group/role` or `category/resource` name; each side must be a
 * valid segment and the prefix may not be the reserved `_` sentinel.
 *
 * @throws {AccessControlError} - If the name is not a valid string.
 */
export function normalizeName(
  name: unknown,
  allowQualified: boolean = false,
  opts: INameOptions = {}
): string {
  const re = opts.charset ?? NAME_RE;
  const safe = opts.safeErrors !== false;
  if (typeof name !== 'string' || name.trim() === '') {
    throw new AccessControlError(
      `Invalid name, expected a non-empty string.${detail(safe, name)}`,
      {
        code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_NAME)
      }
    );
  }
  const trimmed = name.trim();
  if (allowQualified && trimmed.includes(GROUP_SEPARATOR)) {
    const parts = trimmed.split(GROUP_SEPARATOR);
    if (parts.length !== 2 || !re.test(parts[0]) || !re.test(parts[1])) {
      throw new AccessControlError(
        `Invalid qualified name. Expected "group/name" with valid segments (single level).${detail(safe, name)}`,
        { code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_NAME) }
      );
    }
    if (parts[0] === GROUP_UNGROUPED) {
      throw new AccessControlError(
        `Invalid name. "_" is reserved (ungrouped).${detail(safe, name)}`,
        { code: ecode(opts.errorCodePrefix, ErrorCode.RESERVED_NAME) }
      );
    }
    if (RESERVED_NAMES.includes(parts[0]) || RESERVED_NAMES.includes(parts[1])) {
      throw new AccessControlError(`Invalid name. Reserved keyword.${detail(safe, name)}`, {
        code: ecode(opts.errorCodePrefix, ErrorCode.RESERVED_NAME)
      });
    }
    return trimmed;
  }
  if (!re.test(trimmed)) {
    throw new AccessControlError(
      `Invalid name. Allowed characters: letters, digits, "_" and "-" (see engine.charset).${detail(safe, name)}`,
      { code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_NAME) }
    );
  }
  if (RESERVED_NAMES.includes(trimmed)) {
    throw new AccessControlError(`Invalid name. Reserved keyword.${detail(safe, name)}`, {
      code: ecode(opts.errorCodePrefix, ErrorCode.RESERVED_NAME)
    });
  }
  return trimmed;
}

/**
 * Boolean form of {@link normalizeName} — used to test/skip keys (e.g. to skip
 * `$extend` while iterating a role's resources).
 *
 * @param name - Name to be checked.
 * @param [throwOnInvalid=true] - Whether to throw if the name is not valid.
 * @param [allowQualified=false] - Whether a single `/` group/category qualifier
 * is permitted.
 * @param [opts] - Charset / safe-errors policy.
 * @throws {AccessControlError} - If `throwOnInvalid` and the name is invalid.
 */
export function validName(
  name: string,
  throwOnInvalid: boolean = true,
  allowQualified: boolean = false,
  opts: INameOptions = {}
): boolean {
  try {
    normalizeName(name, allowQualified, opts);
    return true;
  } catch (err) {
    if (!throwOnInvalid) return false;
    throw err;
  }
}

/**
 * Checks whether all of the given name(s) are valid.
 *
 * @param list - Name(s) to be checked.
 * @param [throwOnInvalid=true] - Whether to throw if a name is not valid.
 * @param [allowQualified=false] - Whether a single `/` qualifier is permitted.
 * @param [opts] - Charset / safe-errors policy.
 * @throws {AccessControlError} - If `throwOnInvalid` and a name is invalid.
 */
export function hasValidNames(
  list: string | string[],
  throwOnInvalid: boolean = true,
  allowQualified: boolean = false,
  opts: INameOptions = {}
): boolean {
  return toStringArray(list).every((name: string) =>
    validName(name, throwOnInvalid, allowQualified, opts)
  );
}

/**
 * Normalizes the action (and possession) in the given query/access info.
 * Action may carry possession via the `:own`/`:any` convention (e.g.
 * `'create:own'`) or possession may be a separate property. Possession defaults
 * to `'any'`. Any valid name is a permitted action; the CRUD `Action`
 * constants are just convenience.
 *
 * @throws {AccessControlError} - If invalid action/possession found.
 */
export function normalizeActionPossession(
  info: IQueryInfo | IAccessInfo | Partial<IGrantsListItem>,
  opts: INameOptions = {}
): IQueryInfo | IAccessInfo {
  const safe = opts.safeErrors !== false;
  if (typeof info.action !== 'string' || info.action.trim() === '') {
    throw new AccessControlError(`Invalid action.${detail(safe, info)}`, {
      code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_ACTION)
    });
  }

  const s = info.action.split(POSSESSION_SEPARATOR);
  // `read:` or `read:own:x` is a typo, and it should not be read as `read:any`.
  if (s.length > 2 || s[1]?.trim() === '') {
    throw new AccessControlError(`Invalid action possession.${detail(safe, info.action)}`, {
      code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_ACTION)
    });
  }
  // any valid name is a permitted action (not just CRUD). The `Action` enum
  // stays as CRUD convenience constants; unknown-action protection is opt-in via
  // `strict.actions`, enforced at check time.
  const action = normalizeName(s[0], false, opts);
  info.action = action as Action;

  // it can be in the action, be a property of its own, or both if they agree. a blank
  // property (e.g. an empty column) is an omitted one.
  const [inAction, own] = [s[1], (info as IAccessInfo).possession ?? ''].map((value) =>
    String(value ?? '').trim()
  );
  if (inAction && own && inAction !== own) {
    throw new AccessControlError(
      `Invalid action possession, given twice.${detail(safe, info.action)}`,
      { code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_ACTION) }
    );
  }
  const p = own || inAction;
  if (p) {
    if (possessions.indexOf(p) < 0) {
      throw new AccessControlError(`Invalid action possession.${detail(safe, p)}`, {
        code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_ACTION)
      });
    }
    (info as IAccessInfo).possession = p as Possession;
  } else {
    // if no possession is set, default to "any".
    (info as IAccessInfo).possession = Possession.ANY;
  }

  return info as IQueryInfo | IAccessInfo;
}

/**
 * Normalizes the roles, resource and action in the given `IQueryInfo`.
 * @throws {AccessControlError} - If invalid role/resource/action found.
 */
export function normalizeQueryInfo(query: IQueryInfo, opts: INameOptions = {}): IQueryInfo {
  const safe = opts.safeErrors !== false;
  if (type(query) !== 'object') {
    throw new AccessControlError(`Invalid IQueryInfo.${detail(safe, typeof query)}`, {
      code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_QUERY)
    });
  }
  query = Object.assign({}, query);

  const roles = toStringArray(query.role);
  if (roles.length === 0) {
    throw new AccessControlError(`Invalid role(s).${detail(safe, query.role)}`, {
      code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_NAME)
    });
  }
  query.role = roles.map((r: string) => normalizeName(r, true, opts));

  if (typeof query.resource !== 'string' || query.resource.trim() === '') {
    throw new AccessControlError(`Invalid resource.${detail(safe, query.resource)}`, {
      code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_NAME)
    });
  }
  query.resource = normalizeName(query.resource, true, opts);

  query = normalizeActionPossession(query, opts) as IQueryInfo;
  return query;
}

/**
 * Normalizes the attributes of a rule into a new list, whichever way the rule is
 * written. Omitted attributes are all of them (`['*']`), and a list of negations
 * only implies a leading `'*'` (e.g. `['!password']` ⇒ `['*', '!password']`).
 *
 * An explicit `[]` is kept: a grant of no attributes, or a deny of none. So is an
 * empty string on a grant. On a deny, where it would lift it, it's an error.
 *
 * @param value - The attributes as given.
 * @param isDeny - Whether the rule is a deny.
 * @param [opts] - Safe-errors policy.
 * @param [action] - Action of the rule, if known; for the error.
 * @throws {AccessControlError} - If it's not a list of (non-empty) strings.
 */
export function normalizeAttributes(
  value: unknown,
  isDeny: boolean,
  opts: INameOptions = {},
  action?: string
): string[] {
  if (value === undefined || value === null) return ['*'];
  const isBlank = typeof value === 'string' && value.trim() === '';
  if (isBlank && !isDeny) return [];
  const list = toStringArray(value);
  const isValid = Array.isArray(value) || typeof value === 'string';
  if (!isValid || !isFilledStringArray(list)) {
    throw new AccessControlError(`Invalid attributes.${detail(opts.safeErrors !== false, value)}`, {
      code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_GRANT),
      action
    });
  }
  return impliedStar([...list]);
}

/**
 * Checks the `effect` of a rule, whichever way the rule is written.
 *
 * @param value - The effect as given. Omitted, it's a grant.
 * @param [opts] - Safe-errors policy.
 * @param [action] - Action of the rule, if known; for the error.
 * @returns - Whether it's a deny.
 * @throws {AccessControlError} - If it's neither `'grant'` nor `'deny'`.
 */
export function isDenyEffect(value: unknown, opts: INameOptions = {}, action?: string): boolean {
  if (value === undefined || value === null) return false;
  // an empty column of a table is an omitted one
  if (typeof value === 'string' && value.trim() === '') return false;
  if (value !== 'grant' && value !== 'deny') {
    throw new AccessControlError(`Invalid effect.${detail(opts.safeErrors !== false, value)}`, {
      code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_GRANT),
      action
    });
  }
  return value === 'deny';
}

/**
 * Checks `denied`, the other way to mark a rule as a deny, whichever way the rule is
 * written. A database can have it as a number.
 *
 * @param value - `true` or `1` for a deny; `false`, `0` or omitted for a grant.
 * @param [opts] - Safe-errors policy.
 * @throws {AccessControlError} - If it's anything else.
 */
export function isMarkedDenied(value: unknown, opts: INameOptions = {}): boolean {
  if (value === true || value === 1) return true;
  if (value === undefined || value === null || value === false || value === 0) return false;
  // an empty column of a table is an omitted one
  if (typeof value === 'string' && value.trim() === '') return false;
  throw new AccessControlError(
    `Invalid "denied", expected a boolean.${detail(opts.safeErrors !== false, value)}`,
    { code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_GRANT) }
  );
}

/**
 * Normalizes every part of the given `IAccessInfo` into a new object: roles,
 * resources, action, possession, effect and attributes.
 *
 * @param access
 * @param [opts] - Charset / safe-errors policy.
 * @throws {AccessControlError} - If any of them is invalid.
 */
/**
 * Gets a copy of the own fields of a rule, a grants-list row or an info object.
 * @throws {AccessControlError} - If a field of the rule is not its own, or it has a
 * `__proto__` key. Read either way, it could make a deny weaker or a grant wider: an
 * inherited `possession: 'own'` narrows a grant but takes from a deny, and a `role`
 * names who is granted.
 */
export function ruleFieldsOf<T extends object>(object: T, opts: INameOptions): T {
  const key = inheritedFieldOf(object);
  if (key !== undefined) {
    throw new AccessControlError(
      `Invalid grant rule. Its fields must be values of its own, not of a prototype, a getter or hidden.${detail(opts.safeErrors !== false, key)}`,
      { code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_GRANT) }
    );
  }
  return Object.fromEntries(Object.entries(object)) as T;
}

export function normalizeAccessInfo(
  access: IAccessInfo | IGrantsListItem,
  opts: INameOptions = {}
): IAccessInfo {
  const safe = opts.safeErrors !== false;
  if (type(access) !== 'object') {
    throw new AccessControlError(`Invalid IAccessInfo.${detail(safe, typeof access)}`, {
      code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_GRANT)
    });
  }
  const accessInfo = ruleFieldsOf(access, opts) as IAccessInfo & { effect?: string };

  // a deny may be expressed via `denied` (builder) or `effect: 'deny'` (list row)
  const isMarked = isMarkedDenied(accessInfo.denied, opts);
  accessInfo.denied = isDenyEffect(accessInfo.effect, opts) || isMarked;

  const roles = toStringArray(accessInfo.role);
  if (roles.length === 0) {
    throw new AccessControlError(`Invalid role(s).${detail(safe, accessInfo.role)}`, {
      code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_NAME)
    });
  }
  accessInfo.role = roles.map((r: string) => normalizeName(r, true, opts));

  const resources = toStringArray(accessInfo.resource);
  if (resources.length === 0) {
    throw new AccessControlError(`Invalid resource(s).${detail(safe, accessInfo.resource)}`, {
      code: ecode(opts.errorCodePrefix, ErrorCode.INVALID_NAME)
    });
  }
  accessInfo.resource = resources.map((r: string) => normalizeName(r, true, opts));

  accessInfo.attributes = normalizeAttributes(accessInfo.attributes, accessInfo.denied, opts);

  return normalizeActionPossession(accessInfo, opts) as IAccessInfo;
}
