/**
 * A read-only Cloudflare API client. It only ever sends GET requests, only to
 * api.cloudflare.com, and never follows a redirect, so the token can't leave.
 *
 * @module
 */

const BASE = "https://api.cloudflare.com/client/v4";
const TRIES = 4;
const MAX_PAGES = 1000;
const MAX_WAIT_MS = 310_000;

export type Item = Record<string, unknown>;

export function isObject(value: unknown): value is Item {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * - `denied`: Cloudflare says the token lacks the permission.
 * - `forbidden`: refused without saying whether the token or the plan is why.
 * - `unavailable`: the plan or account doesn't have the feature, or Cloudflare
 *   has nothing at that path.
 * - `error`: anything else.
 */
export type FailureKind = "denied" | "forbidden" | "unavailable" | "error";

export class ApiError extends Error {
  constructor(readonly kind: FailureKind, message: string) {
    super(message);
    this.name = "ApiError";
  }
}

/** Codes Cloudflare uses for a missing or insufficient token permission. */
const DENIED_CODES = new Set([9106, 9109, 10000]);

const NOT_ENABLED =
  /not (been )?(entitled|enabled|available|activated|provisioned)|not_enabled|entitlement|please enable|upgrade|not have access to (this )?feature|requires? (an?|the) .*(plan|subscription)|plan level does not allow|no quota has been allocated|not been initialized/i;

export function classify(
  status: number,
  errors: { code?: number; message?: string }[],
): FailureKind {
  if (errors.some((e) => NOT_ENABLED.test(e.message ?? ""))) {
    return "unavailable";
  }
  if (status === 401 || errors.some((e) => DENIED_CODES.has(e.code ?? 0))) {
    return "denied";
  }
  // A 403 with no reason, such as a block page, is not the plan's doing.
  if (status === 403) return errors.length > 0 ? "forbidden" : "denied";
  return status === 404 ? "unavailable" : "error";
}

interface Envelope {
  success?: boolean;
  errors?: { code?: number; message?: string }[] | null;
  result?: unknown;
  result_info?: {
    total_count?: number;
    total_pages?: number;
    cursor?: string;
    cursors?: { after?: string };
  } | null;
}

export interface Listing {
  items: Item[];
  /** False when items may be missing. */
  complete: boolean;
}

export interface ListOptions {
  perPage?: number;
  /** Set when the items are inside an object, e.g. R2's `buckets`. */
  itemsKey?: string;
  /** Extra query parameters. */
  query?: Record<string, string>;
  /** Property that identifies an item. Default `id`. */
  id?: string;
  headers?: Record<string, string>;
}

export interface ClientOptions {
  fetch?: typeof fetch;
  signal?: AbortSignal;
  callTimeoutMs: number;
  /** Waits between tries; replaced in tests. */
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
}

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve();
    const done = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal?.addEventListener("abort", done);
  });
}

export class CloudflareClient {
  requests = 0;
  #token: string;
  #options: ClientOptions;
  /** Set while Cloudflare asked us to slow down; every request waits for it. */
  #pause: Promise<void> | null = null;

  constructor(token: string, options: ClientOptions) {
    this.#token = token;
    this.#options = options;
  }

  /** The error text without the token, should Cloudflare ever echo it. */
  #clean(text: string): string {
    return text.replaceAll(this.#token, "[token]").slice(0, 300);
  }

  async #request(
    path: string,
    query: Record<string, string>,
    headers: Record<string, string> = {},
  ): Promise<Envelope> {
    const { signal, callTimeoutMs } = this.#options;
    const send = this.#options.fetch ?? fetch;
    const sleep = this.#options.sleep ?? defaultSleep;
    const search = new URLSearchParams(query).toString();
    const url = `${BASE}${path}${search ? `?${search}` : ""}`;
    let problem = "";
    for (let attempt = 1; attempt <= TRIES; attempt++) {
      if (this.#pause) await this.#pause;
      signal?.throwIfAborted();
      const wait = 1000 * 2 ** (attempt - 1);
      try {
        this.requests++;
        const timeout = AbortSignal.timeout(callTimeoutMs);
        const response = await send(url, {
          method: "GET",
          headers: { ...headers, Authorization: `Bearer ${this.#token}` },
          redirect: "error",
          signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
        });
        const text = await response.text();
        if (response.status === 429) {
          problem = "HTTP 429, too many requests";
          const after = Number(response.headers.get("retry-after"));
          const ms = Math.min(
            after > 0 ? after * 1000 : 30_000 * 2 ** (attempt - 1),
            MAX_WAIT_MS,
          );
          this.#pause ??= sleep(ms, signal).then(() => {
            this.#pause = null;
          });
          continue;
        }
        if (response.status >= 500) {
          problem = `HTTP ${response.status}`;
        } else {
          let body: Envelope;
          try {
            body = JSON.parse(text);
          } catch {
            throw new ApiError(
              classify(response.status, []),
              `HTTP ${response.status}, and the answer was not JSON`,
            );
          }
          if (response.ok && body?.success === true) return body;
          const errors = Array.isArray(body?.errors) ? body.errors : [];
          throw new ApiError(
            classify(response.status, errors),
            this.#clean(
              errors.map((e) => `${e.message ?? "?"} (${e.code ?? "?"})`)
                .join("; ") || `HTTP ${response.status}`,
            ),
          );
        }
      } catch (e) {
        if (e instanceof ApiError) throw e;
        signal?.throwIfAborted();
        problem = this.#clean(e instanceof Error ? e.message : String(e));
      }
      if (attempt < TRIES) await sleep(wait, signal);
    }
    signal?.throwIfAborted();
    throw new ApiError("error", `${problem} (${TRIES} tries)`);
  }

  /** One object. */
  async get(path: string, headers?: Record<string, string>): Promise<unknown> {
    return (await this.#request(path, {}, headers)).result;
  }

  /**
   * Every item of a list, whichever way the endpoint pages: `total_pages`,
   * `total_count` or a cursor. A list that changed while it was read is read
   * once more, since a shifted page can hide an item.
   */
  async list(path: string, options: ListOptions = {}): Promise<Listing> {
    const first = await this.#listOnce(path, options);
    return first.complete ? first : await this.#listOnce(path, options);
  }

  async #listOnce(path: string, options: ListOptions): Promise<Listing> {
    const { perPage, itemsKey } = options;
    const seen = new Map<string, Item>();
    let steady = true;
    let firstTotal: number | undefined;
    let page = 1;
    let cursor = "";
    for (let n = 0; n < MAX_PAGES; n++) {
      const query: Record<string, string> = { ...options.query };
      if (perPage) query.per_page = String(perPage);
      if (cursor) query.cursor = cursor;
      else if (page > 1) query.page = String(page);
      const body = await this.#request(path, query, options.headers);
      let found = body.result;
      if (itemsKey && isObject(found)) {
        if (!(itemsKey in found)) {
          throw new ApiError("error", `expected ${itemsKey} in the answer`);
        }
        found = found[itemsKey];
      }
      if (found !== null && found !== undefined && !Array.isArray(found)) {
        throw new ApiError("error", "expected a list in the answer");
      }
      const items = (found ?? []) as Item[];
      const before = seen.size;
      for (const item of items) {
        const id = isObject(item) ? item[options.id ?? "id"] : undefined;
        seen.set(
          id === undefined || id === null
            ? JSON.stringify(item)
            : `id ${String(id)}`,
          item,
        );
      }
      const fresh = seen.size - before;

      const info = body.result_info ?? {};
      const total = info.total_count;
      if (n === 0) firstTotal = total;
      // Items came or went between pages, so one may have slipped past.
      if (total !== firstTotal || (n > 0 && fresh < items.length)) {
        steady = false;
      }
      const done = (complete: boolean): Listing => ({
        items: [...seen.values()],
        complete: complete && steady,
      });
      const next = info.cursors?.after ?? info.cursor;
      if (next) {
        // A cursor that brings nothing new would go round for ever.
        if (next === cursor || (items.length > 0 && fresh === 0)) {
          return done(false);
        }
        cursor = next;
        continue;
      }
      if (cursor) return done(true);
      const more = info.total_pages !== undefined
        ? info.total_pages > page
        : total !== undefined
        ? total > seen.size
        : perPage !== undefined && items.length >= perPage;
      if (!more) return done(total === undefined || seen.size >= total);
      if (fresh === 0) {
        // Past the end, or an endpoint that ignores `page`.
        return done(
          items.length === 0 && (total === undefined || seen.size >= total),
        );
      }
      page++;
    }
    return { items: [...seen.values()], complete: false };
  }
}
