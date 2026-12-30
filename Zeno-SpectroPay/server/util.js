// Helpers that keep the Node port behaving like the original Python backend.
import {isDeepStrictEqual} from 'node:util';

export class ValidationError extends Error {}
export class ConflictError extends Error {}

export const fail = message => { throw new ValidationError(message); };
export const same = isDeepStrictEqual;
export const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v);
export const isString = v => typeof v === 'string';

/** Python `obj.get(key, fallback)`: the fallback applies only when the key is absent. */
export function get(obj, key, fallback = null) {
  if (!isObject(obj)) fail('Invalid record.');
  return Object.hasOwn(obj, key) ? obj[key] : fallback;
}

/** Python `obj[key]`: a missing key is an error. */
export function need(obj, key) {
  if (!isObject(obj) || !Object.hasOwn(obj, key)) fail(`Missing field: ${key}`);
  return obj[key];
}

/** Python truthiness: empty strings, lists and objects are false. */
export function truthy(v) {
  if (Array.isArray(v)) return v.length > 0;
  if (isObject(v)) return Object.keys(v).length > 0;
  return Boolean(v);
}

export function list(v) {
  if (!Array.isArray(v)) fail('Expected a list.');
  return v;
}

export function str(v) {
  if (!isString(v)) fail('Expected text.');
  return v;
}

export const subset = (a, b) => { for (const x of a) if (!b.has(x)) return false; return true; };
export const sameSet = (a, b) => a.size === b.size && subset(a, b);

/** Length and truncation by code point, not UTF-16 unit. */
export const length = v => (isString(v) ? [...v].length : list(v).length);
export const clip = (v, n) => [...str(v)].slice(0, n).join('');

/** Python `json.dumps(value, ensure_ascii=False)` spacing, used inside XML and CSV exports. */
export function pyJson(v) {
  if (Array.isArray(v)) return '[' + v.map(pyJson).join(', ') + ']';
  if (isObject(v)) return '{' + Object.entries(v).map(([k, x]) => JSON.stringify(k) + ': ' + pyJson(x)).join(', ') + '}';
  return JSON.stringify(v ?? null);
}

export const now = () => new Date().toISOString().replace('Z', '+00:00');
