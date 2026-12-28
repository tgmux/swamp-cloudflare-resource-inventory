/**
 * Unit tests for @dodgy-cloud/cloudflare-resource-inventory. Cloudflare is
 * replaced by a fake `fetch`; no network calls are made.
 *
 * @module
 */
import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.19";
import { behavior, valueOf } from "./cloudflare_resource_inventory.ts";
import { classify, CloudflareClient, type Item } from "./_lib/api.ts";
import { RESOURCE_TYPES } from "./_lib/catalog.ts";
import { REDACTED, redactProperties } from "./_lib/sensitive.ts";
import { changedProperties, type StoredRow, toCsv } from "./_lib/store.ts";

const TOKEN = "example-token-value";
const ACCOUNT = "a".repeat(32);
const ZONE = "b".repeat(32);
const ZONE2 = "c".repeat(32);

type Reply = {
  status?: number;
  body?: unknown;
  text?: string;
  /** Answer only when the request is aborted. */
  hang?: boolean;
  headers?: Record<string, string>;
};
type Handler = (url: URL) => Reply;

const ok = (result: unknown, result_info?: unknown): Reply => ({
  body: { success: true, errors: [], result, result_info },
});
const fail = (status: number, code: number, message: string): Reply => ({
  status,
  body: { success: false, errors: [{ code, message }], result: null },
});

/**
 * Every type with its path and the property that identifies an item (null for
 * a single object), written out so that a slip in the catalog fails a test.
 */
const TYPES: [string, string, string | null][] = [
  ["dns-record", "zone/dns_records", "id"],
  ["dnssec", "zone/dnssec", null],
  ["dns-settings", "zone/dns_settings", null],
  ["regional-hostname", "zone/addressing/regional_hostnames", "hostname"],
  ["zone-setting", "zone/settings", "id"],
  ["ssl-automatic-mode", "zone/settings/ssl_automatic_mode", null],
  ["zone-hold", "zone/hold", null],
  ["page-rule", "zone/pagerules", "id"],
  ["zone-ruleset", "zone/rulesets", "id"],
  ["managed-headers", "zone/managed_headers", null],
  ["url-normalization", "zone/url_normalization", null],
  ["zone-ip-access-rule", "zone/firewall/access_rules/rules", "id"],
  ["zone-lockdown", "zone/firewall/lockdowns", "id"],
  ["user-agent-rule", "zone/firewall/ua_rules", "id"],
  ["bot-management", "zone/bot_management", null],
  ["leaked-credential-check", "zone/leaked-credential-checks", null],
  ["page-shield", "zone/page_shield", null],
  ["security-txt", "zone/security-center/securitytxt", null],
  ["certificate-pack", "zone/ssl/certificate_packs", "id"],
  ["universal-ssl", "zone/ssl/universal/settings", null],
  ["total-tls", "zone/acm/total_tls", null],
  ["certificate-alerting", "zone/ct/alerting", null],
  ["custom-certificate", "zone/custom_certificates", "id"],
  ["client-certificate", "zone/client_certificates", "id"],
  ["origin-pull-certificate", "zone/origin_tls_client_auth", "id"],
  ["origin-pull-settings", "zone/origin_tls_client_auth/settings", null],
  ["custom-hostname", "zone/custom_hostnames", "id"],
  ["email-routing", "zone/email/routing", null],
  ["email-routing-rule", "zone/email/routing/rules", "id"],
  ["worker-route", "zone/workers/routes", "id"],
  ["snippet", "zone/snippets", "snippet_name"],
  ["load-balancer", "zone/load_balancers", "id"],
  ["health-check", "zone/healthchecks", "id"],
  ["waiting-room", "zone/waiting_rooms", "id"],
  ["spectrum-app", "zone/spectrum/apps", "id"],
  ["zone-logpush-job", "zone/logpush/jobs", "id"],
  ["zone-access-app", "zone/access/apps", "id"],
  ["zone-subscription", "zone/subscription", null],
  ["member", "account/members", "id"],
  ["account-token", "account/tokens", "id"],
  ["account-ruleset", "account/rulesets", "id"],
  ["rules-list", "account/rules/lists", "id"],
  ["account-ip-access-rule", "account/firewall/access_rules/rules", "id"],
  ["tunnel", "account/cfd_tunnel", "id"],
  ["warp-connector", "account/warp_connector", "id"],
  ["tunnel-route", "account/teamnet/routes", "id"],
  ["access-organization", "account/access/organizations", null],
  ["access-app", "account/access/apps", "id"],
  ["access-policy", "account/access/policies", "id"],
  ["access-group", "account/access/groups", "id"],
  ["access-identity-provider", "account/access/identity_providers", "id"],
  ["access-service-token", "account/access/service_tokens", "id"],
  ["gateway-rule", "account/gateway/rules", "id"],
  ["gateway-location", "account/gateway/locations", "id"],
  ["worker-script", "account/workers/scripts", "id"],
  ["worker-domain", "account/workers/domains", "id"],
  ["pages-project", "account/pages/projects", "id"],
  ["r2-bucket", "account/r2/buckets", "name"],
  ["kv-namespace", "account/storage/kv/namespaces", "id"],
  ["d1-database", "account/d1/database", "uuid"],
  ["queue", "account/queues", "queue_id"],
  ["load-balancer-pool", "account/load_balancers/pools", "id"],
  ["load-balancer-monitor", "account/load_balancers/monitors", "id"],
  ["registrar-domain", "account/registrar/registrations", "domain_name"],
  ["turnstile-widget", "account/challenges/widgets", "sitekey"],
  ["web-analytics-site", "account/rum/site_info/list", "site_tag"],
  ["email-routing-address", "account/email/routing/addresses", "id"],
  ["notification-policy", "account/alerting/v3/policies", "id"],
  ["notification-webhook", "account/alerting/v3/destinations/webhooks", "id"],
  ["account-logpush-job", "account/logpush/jobs", "id"],
  ["mtls-certificate", "account/mtls_certificates", "id"],
  ["account-subscription", "account/subscriptions", "id"],
];
const KNOWN = new Set(
  TYPES.map(([, path]) =>
    path.replace(/^zone/, "/zones/ID").replace(/^account/, "/accounts/ID")
  ),
);

/** Fake Cloudflare: known paths without a handler answer with nothing, others fail. */
class Fake {
  calls: { url: URL; init: RequestInit }[] = [];
  constructor(public handlers: Record<string, Handler>) {}
  fetch = ((input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    this.calls.push({ url, init: init ?? {} });
    const path = url.pathname.replace("/client/v4", "");
    const handler = this.handlers[path] ??
      (KNOWN.has(path.replace(/[abc]{32}/, "ID"))
        ? () => ok(null)
        : () => fail(400, 7003, `no such path in the fake: ${path}`));
    const r = handler(url);
    if (r.hang) {
      return new Promise((_, reject) =>
        init!.signal!.addEventListener(
          "abort",
          () => reject(init!.signal!.reason),
        )
      );
    }
    return Promise.resolve(
      new Response(r.text ?? JSON.stringify(r.body), {
        status: r.status ?? 200,
        headers: r.headers,
      }),
    );
  }) as typeof fetch;
}

const zone = (id: string, name: string): Item => ({
  id,
  name,
  status: "active",
  plan: { name: "Free Website" },
  account: { id: ACCOUNT, name: "Example" },
  development_mode: 0,
});
const record = (id: string, content: string, extra: Item = {}): Item => ({
  id,
  type: "A",
  name: "www.example.com",
  content,
  proxied: true,
  ...extra,
});

function base(over: Record<string, Handler> = {}): Record<string, Handler> {
  return {
    "/zones": () => ok([zone(ZONE, "example.com")]),
    "/accounts": () =>
      ok([{
        id: ACCOUNT,
        name: "Example",
        settings: { enforce_twofactor: false },
      }]),
    "/user/tokens/verify": () =>
      ok({ id: "t", status: "active", expires_on: "2027-01-01T00:00:00Z" }),
    [`/zones/${ZONE}/dns_records`]: () => ok([record("r1", "192.0.2.1")]),
    ...over,
  };
}

/** Runs scans against one set of stored files. */
class Harness {
  files = new Map<string, string>();
  resources = new Map<string, Record<string, unknown>>();
  writes: string[] = [];
  contentMissing = false;
  fake = new Fake(base());

  async scan(
    over: Record<string, Handler> = {},
    args: Item = {},
    signal?: AbortSignal,
  ) {
    this.fake = new Fake(base(over));
    // deno-lint-ignore no-explicit-any
    const context: any = {
      globalArgs: { apiToken: TOKEN, label: "test" },
      signal,
      modelType: "t",
      modelId: "m",
      _fetch: this.fake.fetch,
      _sleep: () => Promise.resolve(),
      writeResource: (
        _s: string,
        name: string,
        data: Record<string, unknown>,
      ) => {
        this.writes.push(name);
        this.resources.set(
          name,
          behavior.resources.scan.schema.parse(data),
        );
        return Promise.resolve({ name });
      },
      createFileWriter: (_s: string, name: string) => ({
        writeText: (t: string) => {
          this.writes.push(name);
          this.files.set(name, t);
          return Promise.resolve({ name });
        },
      }),
      dataRepository: {
        getContent: (_t: unknown, _m: string, name: string) => {
          const t = this.files.get(name);
          return Promise.resolve(
            t === undefined || this.contentMissing
              ? null
              : new TextEncoder().encode(t),
          );
        },
        findByName: (_t: unknown, _m: string, name: string) =>
          Promise.resolve(this.files.has(name) ? {} : null),
      },
    };
    await behavior.methods.scan.execute(
      // Unchecked, so that tests can use limits too short for real use.
      { ...behavior.methods.scan.arguments.parse({}), ...args },
      context,
    );
    return this.summary;
  }
  // deno-lint-ignore no-explicit-any
  get summary(): any {
    return this.resources.get("summary");
  }
  get rows(): StoredRow[] {
    return JSON.parse(this.files.get("inventory")!).resources;
  }
  row(type: string, id?: string): StoredRow | undefined {
    return this.rows.find((r) =>
      r.resourceType === type && (!id || r.identifier === id)
    );
  }
}

const client = (fake: Fake, sleeps: number[] = []) =>
  new CloudflareClient(TOKEN, {
    fetch: fake.fetch,
    callTimeoutMs: 1000,
    sleep: (ms) => {
      sleeps.push(ms);
      return Promise.resolve();
    },
  });

// ------------------------------------------------------------------- client

Deno.test("client: only GET, only to Cloudflare, no redirects", async () => {
  const h = new Harness();
  await h.scan();
  assert(h.fake.calls.length > RESOURCE_TYPES.length);
  for (const { url, init } of h.fake.calls) {
    assertEquals(url.origin, "https://api.cloudflare.com");
    assertEquals(init.method, "GET");
    assertEquals(init.redirect, "error");
    assertEquals(init.body, undefined);
    assert(!url.href.includes(TOKEN));
  }
});

Deno.test("list: follows total_pages, total_count and cursors", async () => {
  const pages = [[{ id: 1 }, { id: 2 }], [{ id: 3 }, { id: 4 }], [{ id: 5 }]];
  const at = (u: URL) => Number(u.searchParams.get("page") ?? 1);
  const fake = new Fake({
    "/pages": (u) => ok(pages[at(u) - 1], { total_pages: 3 }),
    "/count": (u) => ok(pages[at(u) - 1], { total_count: 5 }),
    "/none": (u) => ok(pages[at(u) - 1] ?? []),
    "/cursor": (u) => {
      const c = Number(u.searchParams.get("cursor") ?? 0);
      return ok({ buckets: pages[c] }, { cursor: c < 2 ? String(c + 1) : "" });
    },
    "/cursors": (u) => {
      const c = Number(u.searchParams.get("cursor") ?? 0);
      return ok(pages[c], c < 2 ? { cursors: { after: String(c + 1) } } : {});
    },
  });
  for (
    const [path, options] of [
      ["/pages", {}],
      ["/count", {}],
      ["/none", { perPage: 2 }],
      ["/cursor", { itemsKey: "buckets" }],
      ["/cursors", {}],
    ] as const
  ) {
    const got = await client(fake).list(path, options);
    assertEquals(got.items.map((i) => i.id), [1, 2, 3, 4, 5], path);
    assertEquals(got.complete, true, path);
  }
});

Deno.test("list: an endpoint that ignores page or repeats a cursor is incomplete, not endless", async () => {
  const fake = new Fake({
    "/page": () => ok([{ id: 1 }], { total_count: 9 }),
    "/pages": () => ok([{ id: 1 }], { total_pages: 9 }),
    "/cursor": () => ok([{ id: 1 }], { cursor: "same" }),
    "/mismatch": () => ok([{ id: 1 }], { total_pages: 1, total_count: 9 }),
    "/short": (u) =>
      ok(u.searchParams.has("page") ? [] : [{ id: 1 }], { total_count: 9 }),
  });
  for (const path of ["/page", "/pages", "/cursor", "/short", "/mismatch"]) {
    const got = await client(fake).list(path);
    assertEquals(got, { items: [{ id: 1 }], complete: false }, path);
  }
  assert(fake.calls.length < 25);
});

Deno.test("list: an answer that is not a list is an error", async () => {
  const fake = new Fake({ "/x": () => ok({ a: 1 }) });
  await assertRejects(() => client(fake).list("/x"), Error, "expected a list");
});

Deno.test("client: retries 429 after Retry-After and 5xx, then gives up", async () => {
  let n = 0;
  const sleeps: number[] = [];
  const fake = new Fake({
    "/x": () =>
      ++n === 1
        ? { status: 429, text: "slow down", headers: { "retry-after": "7" } }
        : n === 2
        ? { status: 502, text: "<html>" }
        : ok({ fine: true }),
    "/bad": () => ({ status: 503, text: "" }),
  });
  assertEquals(await client(fake, sleeps).get("/x"), { fine: true });
  assertEquals(sleeps, [7000, 2000]);
  await assertRejects(
    () => client(fake).get("/bad"),
    Error,
    "HTTP 503 (4 tries)",
  );
});

Deno.test("client: an error never contains the token", async () => {
  const fake = new Fake({ "/x": () => fail(400, 1, `bad ${TOKEN}`) });
  const e = await assertRejects(() => client(fake).get("/x"), Error);
  assertEquals(e.message, "bad [token] (1)");
});

Deno.test("classify", () => {
  const of = (s: number, code: number, message: string) =>
    classify(s, [{ code, message }]);
  assertEquals(of(403, 10000, "Authentication error"), "denied");
  assertEquals(of(400, 9109, "Unauthorized to access"), "denied");
  assertEquals(classify(401, []), "denied");
  assertEquals(
    of(403, 1002, "forbidden"),
    "forbidden",
  );
  assertEquals(classify(403, []), "denied");
  assertEquals(
    of(403, 10042, "Please enable R2 through the Dashboard."),
    "unavailable",
  );
  assertEquals(
    of(403, 1011, "Plan level does not allow custom certificates"),
    "unavailable",
  );
  assertEquals(of(404, 7003, "Could not route"), "unavailable");
  assertEquals(of(400, 1004, "Invalid something"), "error");
});

// ---------------------------------------------------------------- redaction

Deno.test("redactProperties hides the places Cloudflare puts secrets", () => {
  const r = (type: string, p: Item) => redactProperties(type, p);
  assertEquals(
    r("pages-project", {
      deployment_configs: {
        production: {
          env_vars: { KEY: { type: "plain_text", value: "s3cret" } },
        },
      },
      latest_deployment: { env_vars: { KEY: "s3cret" } },
    }),
    {
      deployment_configs: {
        production: {
          env_vars: { KEY: { type: "plain_text", value: REDACTED } },
        },
      },
      latest_deployment: { env_vars: { KEY: REDACTED } },
    },
  );
  assertEquals(
    r("zone-ruleset", {
      rules: [{
        action_parameters: {
          headers: { "x-key": { operation: "set", value: "s3cret" } },
        },
      }],
    }),
    {
      rules: [{
        action_parameters: {
          headers: { "x-key": { operation: "set", value: REDACTED } },
        },
      }],
    },
  );
  assertEquals(
    r("load-balancer-monitor", {
      header: { Host: ["example.com"], Authorization: ["s3cret"] },
    }),
    { header: { Host: ["example.com"], Authorization: REDACTED } },
  );
  assertEquals(
    r("zone-logpush-job", {
      destination_conf: "s3://b/p?access-key-id=AK&secret-access-key=s3cret",
    }),
    { destination_conf: `s3://b/p?${REDACTED}` },
  );
  assertEquals(
    r("notification-webhook", {
      url: "https://hooks.example.com/services/s3cret",
      secret: "s3cret",
    }),
    { url: `https://hooks.example.com/${REDACTED}`, secret: REDACTED },
  );
  assertEquals(
    r("tunnel", {
      service: "http://me:s3cret@192.0.2.10:80",
      tunnel_token: "x",
    }),
    { service: `http://${REDACTED}@192.0.2.10:80`, tunnel_token: REDACTED },
  );
  // Public by nature: kept.
  const kept = {
    content: "v=spf1 include:example.com -all",
    public_key: "abc",
    key_tag: 1,
    client_id: "x.access",
  };
  assertEquals(r("dns-record", kept), kept);
});

// --------------------------------------------------------------------- scan

Deno.test("scan: first scan stores rows, summary and CSV; JSON is written last", async () => {
  const h = new Harness();
  const s = await h.scan();
  assertEquals(s.firstScan, true);
  assertEquals(s.complete, true);
  assertEquals(s.changes, []);
  assertEquals(s.changeCounts.added, h.rows.length);
  assertEquals(s.token, {
    status: "active",
    expiresOn: "2027-01-01T00:00:00Z",
  });
  assertEquals(s.zones[0].plan, "Free Website");
  assertEquals(h.row("dns-record")!.value, "A 192.0.2.1 (proxied)");
  assertEquals(h.row("dns-record")!.zoneName, "example.com");
  assertEquals(h.writes.at(-1), "inventory");
  assertStringIncludes(
    h.files.get("inventory-csv")!,
    "www.example.com,A 192.0.2.1 (proxied)",
  );
  for (const t of h.files.values()) assert(!t.includes(TOKEN));
});

Deno.test("scan: reports added, changed and removed; an equal scan reports nothing", async () => {
  const h = new Harness();
  const at = (rs: Item[]) => ({
    [`/zones/${ZONE}/dns_records`]: () => ok(rs),
  });
  await h.scan(at([record("r1", "192.0.2.1"), record("r2", "192.0.2.2")]));
  const first = h.row("dns-record", "r1")!;

  let s = await h.scan(
    at([record("r2", "192.0.2.2"), record("r1", "192.0.2.1")]),
  );
  assertEquals(s.changeCounts, { added: 0, changed: 0, removed: 0 });
  assertEquals(h.row("dns-record", "r1")!.lastChangedAt, first.lastChangedAt);

  s = await h.scan(at([record("r1", "192.0.2.9"), record("r3", "192.0.2.3")]));
  assertEquals(s.changeCounts, { added: 1, changed: 1, removed: 1 });
  const changed = s.changes.find((c: Item) => c.change === "changed");
  assertEquals(changed.properties, ["content"]);
  assertEquals(changed.value, "A 192.0.2.9 (proxied)");
  assert(h.row("dns-record", "r2")!.removedAt);
  assertEquals(h.row("dns-record", "r1")!.firstSeenAt, first.firstSeenAt);
  assert(!h.files.get("inventory-csv")!.includes("192.0.2.2"));

  s = await h.scan(at([record("r2", "192.0.2.2")]));
  assertEquals(h.row("dns-record", "r2")!.removedAt, null);
  assertEquals(s.changeCounts.added, 1);
});

Deno.test("scan: a denied type names its permission and removes nothing", async () => {
  const h = new Harness();
  await h.scan();
  const dns = RESOURCE_TYPES.filter((t) => t.permission === "DNS Read");
  const s = await h.scan(Object.fromEntries(
    dns.map((t) => [
      `/zones/${ZONE}${t.path}`,
      () => fail(403, 10000, "Authentication error"),
    ]),
  ));
  assertEquals(s.complete, false);
  assertEquals(s.missingPermissions, [
    { permission: "DNS Read", types: dns.map((t) => t.type).sort() },
  ]);
  assertEquals(s.changeCounts.removed, 0);
  assertEquals(h.row("dns-record")!.removedAt, null);
});

Deno.test("scan: unavailable features are listed but don't make it incomplete", async () => {
  const h = new Harness();
  const s = await h.scan({
    [`/accounts/${ACCOUNT}/r2/buckets`]: () =>
      fail(403, 10042, "Please enable R2 through the Cloudflare Dashboard."),
  });
  assertEquals(s.complete, true);
  // One for each place R2 keeps buckets.
  assertEquals(s.problems.length, 3);
  assert(s.problems.every((p: Item) => p.status === "unavailable"));
  assertEquals(s.missingPermissions, []);
});

Deno.test("scan: forbidden is the plan, not the token, when the same permission works elsewhere in the zone", async () => {
  const h = new Harness();
  const s = await h.scan({
    [`/zones/${ZONE}/addressing/regional_hostnames`]: () =>
      fail(403, 1002, "forbidden"),
    [`/zones/${ZONE}/security-center/securitytxt`]: () => ok([]),
  });
  assertEquals(s.problems.length, 1);
  assertEquals(s.problems[0].status, "unavailable");
  assertStringIncludes(s.problems[0].message, "has DNS Read");
  assertEquals(s.missingPermissions, []);
});

Deno.test("scan: a list cut short adds rows but removes none", async () => {
  const h = new Harness();
  const path = `/zones/${ZONE}/dns_records`;
  await h.scan({
    [path]: () => ok([record("r1", "192.0.2.1"), record("r2", "192.0.2.2")]),
  });
  const s = await h.scan({
    [path]: () => ok([record("r3", "192.0.2.3")], { total_count: 3 }),
  });
  assertEquals(s.problems[0].status, "partial");
  assertEquals(s.changeCounts, { added: 1, changed: 0, removed: 0 });
});

Deno.test("scan: reads rules of rulesets, but not of Cloudflare's own; a failed read keeps the stored rules", async () => {
  const h = new Harness();
  const list = `/zones/${ZONE}/rulesets`;
  const rulesets = () =>
    ok([
      { id: "x1", name: "mine", kind: "zone", phase: "http_request_origin" },
      {
        id: "x2",
        name: "theirs",
        kind: "managed",
      },
    ]);
  await h.scan({
    [list]: rulesets,
    [`${list}/x1`]: () => ok({ id: "x1", rules: [{ action: "route" }] }),
  });
  assertEquals(h.row("zone-ruleset", "x1")!.properties.rules, [
    { action: "route" },
  ]);
  assert(!h.fake.calls.some((c) => c.url.pathname.endsWith("/x2")));
  const s = await h.scan({
    [list]: rulesets,
    [`${list}/x1`]: () => fail(400, 1, "no"),
  });
  assertEquals(s.problems[0].status, "partial");
  assertEquals(s.changeCounts, { added: 0, changed: 0, removed: 0 });
  assertEquals(h.row("zone-ruleset", "x1")!.properties.rules, [
    { action: "route" },
  ]);
});

Deno.test("scan: a zone that is gone takes its rows with it, but an empty zone list removes nothing", async () => {
  const h = new Harness();
  const both = () =>
    ok([zone(ZONE, "example.com"), zone(ZONE2, "example.org")]);
  const second = {
    [`/zones/${ZONE2}/dns_records`]: () => ok([record("q1", "192.0.2.7")]),
  };
  await h.scan({ "/zones": both, ...second });
  let s = await h.scan({ "/zones": () => ok([]) });
  assertEquals(s.changeCounts.removed, 0);
  s = await h.scan();
  assertEquals(
    s.changes.filter((c: Item) => c.change === "removed")
      .map((c: Item) => c.resourceType).sort(),
    ["dns-record", "zone"],
  );
});

Deno.test("scan: onlyTypes and onlyZones leave everything else alone", async () => {
  const h = new Harness();
  const over = {
    "/zones": () => ok([zone(ZONE, "example.com"), zone(ZONE2, "example.org")]),
    [`/zones/${ZONE2}/dns_records`]: () => ok([record("q1", "192.0.2.7")]),
    [`/zones/${ZONE}/pagerules`]: () => ok([{ id: "p1" }]),
  };
  await h.scan(over);
  const s = await h.scan({ "/zones": over["/zones"] }, {
    onlyTypes: ["dns-record"],
    onlyZones: ["example.com"],
  });
  assertEquals(s.changeCounts, { added: 0, changed: 0, removed: 0 });
  assertEquals(s.complete, false);
  await assertRejects(
    () => h.scan({}, { onlyTypes: ["dns"] }),
    Error,
    "unknown resource type dns",
  );
  await assertRejects(
    () => h.scan({}, { onlyZones: ["nope.test"] }),
    Error,
    "no zone named nope.test",
  );
});

Deno.test("scan: values that change by themselves are not changes", async () => {
  const h = new Harness();
  const at = (status: string) => ({
    [`/accounts/${ACCOUNT}/cfd_tunnel`]: () =>
      ok([{ id: "t1", name: "t", status, connections: [status] }]),
  });
  await h.scan(at("healthy"));
  const s = await h.scan(at("down"));
  assertEquals(s.changeCounts.changed, 0);
  assertEquals(h.row("tunnel")!.value, "down");
});

Deno.test("scan: Cloudflare's own rulesets are stored but never count as changes", async () => {
  const h = new Harness();
  const at = (...ids: string[]) => ({
    [`/zones/${ZONE}/rulesets`]: () =>
      ok(ids.map((id) => ({ id, name: id, kind: "managed", version: id }))),
  });
  await h.scan(at("m1", "m2"));
  const s = await h.scan(at("m1", "m3"));
  assertEquals(s.changeCounts, { added: 0, changed: 0, removed: 0 });
  assertEquals(h.row("zone-ruleset", "m3")!.removedAt, null);
  assert(h.row("zone-ruleset", "m2")!.removedAt);
});

Deno.test("scan: a certificate's request time is not a change, its expiry is", async () => {
  const h = new Harness();
  const at = (uploaded_on: string, expires_on: string) => ({
    [`/zones/${ZONE}/ssl/certificate_packs`]: () =>
      ok([{ id: "c1", certificates: [{ id: "k", uploaded_on, expires_on }] }]),
  });
  await h.scan(at("1", "2027"));
  assertEquals((await h.scan(at("2", "2027"))).changeCounts.changed, 0);
  assertEquals((await h.scan(at("3", "2028"))).changeCounts.changed, 1);
});

Deno.test("scan: without access to accounts, the zones' account is used and its settings kept", async () => {
  const h = new Harness();
  await h.scan();
  const s = await h.scan({
    "/accounts": () => fail(403, 9109, "Unauthorized"),
  });
  assertEquals(s.accounts, [{ id: ACCOUNT, name: "Example" }]);
  assertEquals(s.changeCounts, { added: 0, changed: 0, removed: 0 });
  assertEquals(s.complete, false);
});

Deno.test("scan: a token that sees nothing, or can't list zones, fails", async () => {
  const h = new Harness();
  const none = () => ok([]);
  await assertRejects(
    () => h.scan({ "/zones": none, "/accounts": none }),
    Error,
    "sees no accounts and no zones",
  );
  await assertRejects(
    () => h.scan({ "/zones": () => fail(403, 9109, "Invalid access token") }),
    Error,
    "can't list the zones: Invalid access token",
  );
  assertEquals(h.files.size, 0);
});

Deno.test("scan: a stored file that is damaged or missing its content fails before any request", async () => {
  const h = new Harness();
  await h.scan();
  h.contentMissing = true;
  await assertRejects(() => h.scan(), Error, "its content is missing");
  assertEquals(h.fake.calls.length, 0);
  h.contentMissing = false;
  h.files.set("inventory", "{}");
  await assertRejects(() => h.scan(), Error, "not in a known format");
});

// -------------------------------------------------------------------- store

Deno.test("changedProperties ignores key order and the order of tags, but not of failover pools", () => {
  assertEquals(
    changedProperties("x", { a: { b: 1, c: 2 }, tags: ["p", "q"] }, {
      tags: ["q", "p"],
      a: { c: 2, b: 1 },
    }),
    [],
  );
  assertEquals(changedProperties("x", { a: 1 }, { b: 1 }), ["a", "b"]);
  assertEquals(
    changedProperties("load-balancer", {
      default_pools: ["primary", "backup"],
    }, { default_pools: ["backup", "primary"] }),
    ["default_pools"],
  );
});

Deno.test("toCsv quotes, and stops a spreadsheet running a name", () => {
  const row = {
    name: '=HYPERLINK("x")',
    value: "a,b",
    removedAt: null,
  } as unknown as StoredRow;
  assertStringIncludes(toCsv([row]), `"'=HYPERLINK(""x"")","a,b"`);
});

Deno.test("valueOf", () => {
  assertEquals(
    valueOf("dns-record", { type: "MX", priority: 0, content: "m.test" }),
    "MX 0 m.test",
  );
  assertEquals(
    valueOf("zone-setting", { value: { enabled: true } }),
    '{"enabled":true}',
  );
  assertEquals(valueOf("zone", { status: "active" }), "active");
});

Deno.test("catalog: types are unique", () => {
  assertEquals(
    new Set(RESOURCE_TYPES.map((t) => t.type)).size,
    RESOURCE_TYPES.length,
  );
});

Deno.test("catalog: every type is read from its path and identified by its id", async () => {
  const listed = RESOURCE_TYPES.filter((t) => !t.type.startsWith("r2-bucket-"))
    .map((t) => t.type);
  assertEquals(listed, TYPES.map(([type]) => type));
  const h = new Harness();
  const over: Record<string, Handler> = {};
  for (const [type, path, id] of TYPES) {
    const at = path.replace(/^zone/, `/zones/${ZONE}`)
      .replace(/^account/, `/accounts/${ACCOUNT}`);
    // An id that is unsafe in a path, to see that it is encoded.
    const item = { [id ?? "enabled"]: `${type}/1`, kind: "zone" };
    const list = type === "r2-bucket" ? { buckets: [item] } : [item];
    over[at] = () => ok(id === null ? item : list);
    const detail = `${at}/${type}%2F1`;
    over[detail] = () => ok({ rules: [{ action: "block" }] });
    over[`${detail}/items`] = () => ok([{ id: "i1", ip: "192.0.2.1" }]);
    over[`${detail}/domains/managed`] = () => ok({ enabled: true });
    over[`${detail}/domains/custom`] = () =>
      ok({ domains: [{ domain: "files.example.com" }] });
  }
  const s = await h.scan(over);
  assertEquals(s.problems, []);
  assertEquals(s.complete, true);
  for (const [type, , id] of TYPES) {
    assertEquals(
      h.row(type)?.identifier,
      id === null ? type : `${type}/1`,
      type,
    );
  }
  assertEquals(h.row("zone-ruleset")!.properties.rules, [{ action: "block" }]);
  assertEquals(h.row("account-ruleset")!.properties.rules, [{
    action: "block",
  }]);
  assertEquals(h.row("rules-list")!.properties.items, [{
    id: "i1",
    ip: "192.0.2.1",
  }]);
  assertEquals(h.row("r2-bucket")!.properties.publicDevDomain, {
    enabled: true,
  });
  assertEquals(h.row("r2-bucket")!.properties.customDomains, [{
    domain: "files.example.com",
  }]);
  assertEquals(h.row("r2-bucket-eu")!.identifier, "r2-bucket/1");
  const sent = h.fake.calls.filter((c) => c.url.pathname.includes("/r2/"))
    .map((c) => new Headers(c.init.headers).get("cf-r2-jurisdiction"));
  assertEquals([...new Set(sent)].sort(), [
    "default",
    "eu",
    "us",
  ]);
  assertEquals(sent.length, 9);
});

// ------------------------------------------------- from the first review

Deno.test("redactProperties hides Gateway and computed headers, and keeps header names", () => {
  assertEquals(
    redactProperties("gateway-rule", {
      rule_settings: {
        add_headers: { Authorization: ["Bearer s3cret"] },
        set_headers: { "X-Any": ["s3cret"] },
      },
    }),
    {
      rule_settings: {
        add_headers: { Authorization: REDACTED },
        set_headers: { "X-Any": REDACTED },
      },
    },
  );
  assertEquals(
    redactProperties("zone-ruleset", {
      headers: { "X-Any": { operation: "set", expression: '"s3cret"' } },
      response: { headers: [{ name: "X-Any", value: "s3cret" }] },
      custom_key: { header: { include: ["X-Any"] } },
    }),
    {
      headers: { "X-Any": { operation: "set", expression: REDACTED } },
      response: { headers: [{ name: "X-Any", value: REDACTED }] },
      custom_key: { header: { include: ["X-Any"] } },
    },
  );
});

Deno.test("scan: a login in a name is redacted there too", async () => {
  const h = new Harness();
  await h.scan({
    [`/accounts/${ACCOUNT}/load_balancers/monitors`]: () =>
      ok([{ id: "m", description: "http://me:s3cret@example.com" }]),
  });
  for (const t of h.files.values()) assert(!t.includes("s3cret"));
});

Deno.test("scan: denied stays denied when another type opened with an alternative permission", async () => {
  const h = new Harness();
  const s = await h.scan({
    // Zone DNS Settings Read opens this without DNS Read.
    [`/zones/${ZONE}/dns_settings`]: () => ok({ zone_mode: "standard" }),
    [`/zones/${ZONE}/dns_records`]: () => fail(403, 1002, "forbidden"),
    [`/zones/${ZONE}/dnssec`]: () => fail(403, 1002, "forbidden"),
    // The token has Zone Settings Read, but Cloudflare says it's the token.
    [`/zones/${ZONE}/spectrum/apps`]: () =>
      fail(403, 10000, "Authentication error"),
  });
  assertEquals(s.complete, false);
  assertEquals(
    s.problems.map((p: Item) => `${p.type} ${p.status}`),
    ["dns-record denied", "dnssec denied", "spectrum-app denied"],
  );
  assertEquals(
    s.missingPermissions.map((m: Item) => m.permission),
    ["DNS Read", "Zone Settings Read"],
  );
});

Deno.test("scan: seeing no zones, or no accounts, is a problem and not a clean scan", async () => {
  const h = new Harness();
  let s = await h.scan({ "/zones": () => ok([]) });
  assertEquals(s.complete, false);
  assertEquals(s.missingPermissions, [
    { permission: "Zone Read", types: ["zone"] },
  ]);
  s = await h.scan({ "/accounts": () => ok([]) });
  assertEquals(s.complete, false);
  assertEquals(s.missingPermissions, [
    { permission: "Account Settings Read", types: ["account"] },
  ]);
});

Deno.test("scan: an account that is gone takes its rows with it", async () => {
  const h = new Harness();
  const other = "c".repeat(32);
  const account = (id: string) => ({ id, name: "Example" });
  const script = {
    [`/accounts/${other}/workers/scripts`]: () => ok([{ id: "w" }]),
  };
  await h.scan({
    "/accounts": () => ok([account(ACCOUNT), account(other)]),
    ...script,
  });
  const s = await h.scan({ "/accounts": () => ok([account(ACCOUNT)]) });
  assertEquals(
    s.changes.map((c: Item) => `${c.change} ${c.resourceType}`).sort(),
    ["removed account", "removed worker-script"],
  );
});

Deno.test("list: items are told apart by id; a list that moves is read again, then incomplete", async () => {
  let n = 0;
  const fake = new Fake({
    // Ignores the page, and differs on every read.
    "/ignores": () => ok([{ id: 1, at: ++n }], { total_count: 3 }),
    // One item deleted after page 1, on the first read only.
    "/moves": (u) => {
      const page = Number(u.searchParams.get("page") ?? 1);
      n++;
      if (page === 1 && n === 1) {
        return ok([{ id: 1 }, { id: 2 }], { total_count: 4 });
      }
      if (n === 2) return ok([{ id: 4 }], { total_count: 3 });
      return ok(page === 1 ? [{ id: 2 }, { id: 3 }] : [{ id: 4 }], {
        total_count: 3,
      });
    },
  });
  const ignores = await client(fake).list("/ignores");
  assertEquals([ignores.items.length, ignores.complete], [1, false]);
  n = 0;
  const moves = await client(fake).list("/moves");
  assertEquals(moves, {
    items: [{ id: 2 }, { id: 3 }, { id: 4 }],
    complete: true,
  });
  await assertRejects(
    () =>
      client(new Fake({ "/b": () => ok({}) })).list("/b", {
        itemsKey: "buckets",
      }),
    Error,
    "expected buckets",
  );
});

Deno.test("scan: a filtered scan removes and updates nothing outside the filter", async () => {
  const h = new Harness();
  const both = () =>
    ok([zone(ZONE, "example.com"), zone(ZONE2, "example.org")]);
  await h.scan({
    "/zones": both,
    [`/zones/${ZONE2}/dns_records`]: () => ok([record("q1", "192.0.2.7")]),
  });
  const before = h.row("account")!.lastSeenAt;
  await new Promise((r) => setTimeout(r, 5));
  let s = await h.scan({}, {
    onlyZones: ["example.com"],
    onlyTypes: ["dnssec"],
  });
  assertEquals(s.changeCounts, { added: 0, changed: 0, removed: 0 });
  assertEquals(h.row("account")!.lastSeenAt, before);
  assert(
    !h.fake.calls.some((c) =>
      /accounts\/[a-z]+\/(?!tokens)/.test(c.url.pathname)
    ),
  );
  s = await h.scan({}, { onlyTypes: ["zone"] });
  assertEquals(s.counts, { zone: 1 });
});

Deno.test("scan: the first value of something never read before is not a change", async () => {
  const h = new Harness();
  const list = `/zones/${ZONE}/rulesets`;
  const at = (one: Handler) => ({
    [list]: () => ok([{ id: "x1", kind: "zone" }]),
    [`${list}/x1`]: one,
  });
  const rules = (action: string) => () => ok({ rules: [{ action }] });
  await h.scan({
    ...at(() => fail(400, 1, "no")),
    "/accounts": () => fail(403, 9109, "Unauthorized"),
  });
  assertEquals((await h.scan(at(rules("log")))).changeCounts.changed, 0);
  assertEquals((await h.scan(at(rules("block")))).changeCounts.changed, 1);
  const s = await h.scan({
    ...at(rules("block")),
    "/accounts": () =>
      ok([{
        id: ACCOUNT,
        name: "Example",
        settings: { enforce_twofactor: true },
      }]),
  });
  assertEquals(s.changes.map((c: Item) => c.resourceType), ["account"]);
});

Deno.test("scan: a malformed item is noted, and the rest is kept", async () => {
  const h = new Harness();
  const s = await h.scan({
    [`/zones/${ZONE}/dns_records`]: () =>
      ok([null, { type: "A" }, record("r1", "192.0.2.1")]),
  });
  assertEquals(s.problems[0].status, "partial");
  assertStringIncludes(s.problems[0].message, "an item is not an object");
  assertStringIncludes(s.problems[0].message, "an item has no id");
  assert(h.row("dns-record", "r1"));
});

Deno.test("client: a 429 makes every request wait, and waits are capped", async () => {
  const sleeps: number[] = [];
  let release = () => {};
  let first = true;
  const fake = new Fake({
    "/a": () => {
      if (!first) return ok({});
      first = false;
      return { status: 429, text: "", headers: { "retry-after": "99999" } };
    },
    "/b": () => ok({}),
  });
  const c = new CloudflareClient(TOKEN, {
    fetch: fake.fetch,
    callTimeoutMs: 1000,
    sleep: (ms) => {
      sleeps.push(ms);
      return new Promise((r) => release = r);
    },
  });
  const a = c.get("/a");
  while (sleeps.length === 0) await new Promise((r) => setTimeout(r, 1));
  const b = c.get("/b");
  await new Promise((r) => setTimeout(r, 5));
  assertEquals(fake.calls.map((x) => x.url.pathname), ["/client/v4/a"]);
  release();
  await Promise.all([a, b]);
  assertEquals(sleeps, [310_000]);
  assertEquals(fake.calls.length, 3);
});

Deno.test("scan: cancelling, or running out of time, stores nothing", async () => {
  const h = new Harness();
  const stop = new AbortController();
  await assertRejects(
    () =>
      h.scan(
        {
          [`/zones/${ZONE}/dnssec`]: () => {
            stop.abort(new Error("cancelled"));
            return ok(null);
          },
        },
        {},
        stop.signal,
      ),
    Error,
    "cancelled",
  );
  assertEquals(h.files.size + h.resources.size, 0);
  assert(h.fake.calls.length < RESOURCE_TYPES.length);

  // A request that never answers.
  const hang = {
    [`/zones/${ZONE}/dnssec`]: () => ({ hang: true }),
  };
  await assertRejects(
    () => h.scan(hang, { timeoutMinutes: 0.005 }),
    Error,
    "longer than 0.005 minutes",
  );
  const s = await h.scan(hang, { callTimeoutSeconds: 0.05 });
  assertEquals(s.problems[0].status, "error");
  assertEquals(s.problems[0].type, "dnssec");
});

Deno.test("scan: a cut-short zone list removes no zones", async () => {
  const h = new Harness();
  await h.scan({
    "/zones": () => ok([zone(ZONE, "example.com"), zone(ZONE2, "example.org")]),
  });
  const s = await h.scan({
    "/zones": () => ok([zone(ZONE, "example.com")], { total_count: 2 }),
  });
  assertEquals(s.changeCounts.removed, 0);
  assertEquals(s.complete, false);
});

Deno.test("the token is marked sensitive", () => {
  assertEquals(behavior.globalArguments.shape.apiToken.meta()?.sensitive, true);
});
