/**
 * Keeps secrets out of the inventory. Names are kept and values replaced, so it
 * still shows which settings exist.
 *
 * This covers the places Cloudflare puts such values. It can't recognise a
 * secret someone typed into free text, such as a firewall rule that compares a
 * header with a shared key.
 *
 * @module
 */
import { isObject, type Item } from "./api.ts";

/** What a value is replaced with. */
export const REDACTED = "[redacted]";

const plain = (key: string) => key.toLowerCase().replace(/[^a-z0-9]/g, "");

/** Properties whose text is a secret. */
const SECRET_KEY =
  /(^secret|(accesskey|apikey|authkey|clientsecret|connectionstring|credentials?|passphrase|password|presharedkey|privatekey|secret|secretkey|token|ownershipchallenge)$)/;

/** `https://user:pass@host` */
const URL_LOGIN = /(\b[a-z][a-z0-9+.-]*:\/\/)[^/\s@?#]+@/gi;

function hideText(value: unknown): unknown {
  return value === null || value === undefined || value === ""
    ? value
    : REDACTED;
}

/** Pages variables: `{ NAME: { type, value } }`, or `{ NAME: "value" }`. */
function hideVariables(vars: Item): Item {
  return Object.fromEntries(
    Object.entries(vars).map(([name, v]) => [
      name,
      isObject(v) ? { ...v, value: hideText(v.value) } : hideText(v),
    ]),
  );
}

/** `header`, `headers`, and Gateway's `add_headers` and `set_headers`. */
const HEADERS_KEY = /^(add|set|request|response|custom)?headers?$/;

/**
 * Headers with their values, often a shared key. Rulesets use
 * `{ NAME: { operation, value or expression } }`, health checks and Gateway
 * `{ NAME: ["value"] }`.
 */
function hideHeaders(headers: Item): Item {
  return Object.fromEntries(
    Object.entries(headers).map(([name, v]) => {
      if (name.toLowerCase() === "host") return [name, v];
      if (isObject(v)) {
        return [name, {
          ...v,
          ...("value" in v ? { value: hideText(v.value) } : {}),
          ...("expression" in v ? { expression: hideText(v.expression) } : {}),
        }];
      }
      return [name, hideText(v)];
    }),
  );
}

function redactValue(key: string, value: unknown): unknown {
  const name = plain(key);
  if (isObject(value)) {
    if (name === "envvars") return hideVariables(value);
    // A cache key names the headers it uses; it holds no values.
    if (name === "customkey") return value;
    if (HEADERS_KEY.test(name)) return hideHeaders(value);
    return redact(value);
  }
  if (Array.isArray(value)) {
    return value.map((v) =>
      // A list of `{ name, value }`.
      HEADERS_KEY.test(name) && isObject(v)
        ? { ...redact(v), ..."value" in v ? { value: hideText(v.value) } : {} }
        : redactValue(key, v)
    );
  }
  if (typeof value !== "string") return value;
  if (SECRET_KEY.test(name)) return hideText(value);
  // Logpush destinations carry their keys in the query string.
  if (name === "destinationconf") {
    return value.replace(/\?.*$/s, `?${REDACTED}`)
      .replace(URL_LOGIN, `$1${REDACTED}@`);
  }
  return value.replace(URL_LOGIN, `$1${REDACTED}@`);
}

function redact(item: Item): Item {
  return Object.fromEntries(
    Object.entries(item).map(([k, v]) => [k, redactValue(k, v)]),
  );
}

/** A resource's properties with the values of likely secrets replaced. */
export function redactProperties(type: string, properties: Item): Item {
  const out = redact(properties);
  // A chat webhook's address is all it takes to post to it.
  if (type === "notification-webhook" && typeof out.url === "string") {
    const url = URL.canParse(out.url) ? new URL(out.url) : null;
    out.url = url ? `${url.origin}/${REDACTED}` : REDACTED;
  }
  return out;
}
