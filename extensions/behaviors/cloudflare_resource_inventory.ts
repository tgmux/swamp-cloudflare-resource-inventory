/**
 * Inventories a Cloudflare account: every account and zone an API token can
 * see, with DNS records, settings, rules, certificates, tunnels, Access,
 * Workers, Pages, R2 and more, into JSON and CSV files that keep their history.
 *
 * Read-only: there is no method that changes anything, and the API client only
 * sends GET requests. What the token may not read is reported as denied, with
 * the permission to add, never as "none".
 *
 * @module
 */
import { z } from "npm:zod@4";
import {
  ApiError,
  CloudflareClient,
  type FailureKind,
  isObject,
  type Item,
} from "./_lib/api.ts";
import {
  PROVES_PERMISSION,
  RESOURCE_TYPES,
  type ResourceType,
} from "./_lib/catalog.ts";
import { redactProperties } from "./_lib/sensitive.ts";
import {
  type InventoryFile,
  merge,
  parseInventory,
  type Row,
  type ScannedRow,
  toCsv,
} from "./_lib/store.ts";

const GlobalArgsSchema = z.object({
  apiToken: z.string().trim().min(1).meta({ sensitive: true }).describe(
    "Cloudflare API token with read permissions; use vault.get. Not the Global API Key.",
  ),
  label: z.string().optional().describe("Label stored on every row."),
});

const ScanArgsSchema = z.object({
  concurrency: z.number().int().min(1).max(10).default(4).describe(
    "Requests at once. Cloudflare allows 1,200 per five minutes per user.",
  ),
  callTimeoutSeconds: z.number().int().min(1).max(300).default(30).describe(
    "Limit for one request.",
  ),
  timeoutMinutes: z.number().min(1).max(120).default(20).describe(
    "Limit for the whole scan.",
  ),
  onlyTypes: z.array(z.string()).optional().describe(
    "Read only these resource types, e.g. dns-record, zone or account. Other rows are left as they are.",
  ),
  onlyZones: z.array(z.string()).optional().describe(
    "Read only these zones, by domain name, and nothing that belongs to an account. Other rows are left as they are.",
  ),
});

const ChangeSchema = z.object({
  change: z.enum(["added", "changed", "removed"]),
  resourceType: z.string(),
  zone: z.string().nullable(),
  name: z.string().nullable(),
  value: z.string().nullable(),
  properties: z.array(z.string()).optional(),
});

const SummarySchema = z.object({
  scanId: z.string(),
  label: z.string().nullable(),
  startedAt: z.string(),
  finishedAt: z.string(),
  complete: z.boolean().describe(
    "Everything was read: nothing denied, failed or cut short, and no onlyTypes or onlyZones",
  ),
  firstScan: z.boolean(),
  token: z.object({
    status: z.string(),
    expiresOn: z.string().nullable(),
  }).nullable().describe("Null when Cloudflare would not say"),
  accounts: z.array(z.object({ id: z.string(), name: z.string().nullable() })),
  zones: z.array(z.object({
    id: z.string(),
    name: z.string(),
    status: z.string().nullable(),
    plan: z.string().nullable(),
  })),
  counts: z.record(z.string(), z.number()).describe(
    "Resources read, per type",
  ),
  missingPermissions: z.array(z.object({
    permission: z.string(),
    types: z.array(z.string()),
  })).describe("Read permissions to add to the token, and what each opens"),
  problems: z.array(z.object({
    scope: z.string(),
    type: z.string(),
    status: z.enum(["denied", "unavailable", "error", "partial"]),
    message: z.string(),
  })).describe("Every type that could not be read completely, per scope"),
  changeCounts: z.object({
    added: z.number(),
    changed: z.number(),
    removed: z.number(),
  }),
  changes: z.array(ChangeSchema).describe(
    "What changed since the last scan (the first 500; none on a first scan)",
  ),
  requests: z.number(),
});

type Summary = z.infer<typeof SummarySchema>;
type Problem = Summary["problems"][number];
type ScanArgs = z.infer<typeof ScanArgsSchema>;

const MAX_CHANGES = 500;

interface Handle {
  name: string;
}

interface Context {
  globalArgs: z.infer<typeof GlobalArgsSchema>;
  signal?: AbortSignal;
  logger?: {
    info: (msg: string, props?: Record<string, unknown>) => void;
    warning: (msg: string, props?: Record<string, unknown>) => void;
  };
  modelType?: unknown;
  modelId?: string;
  writeResource: (
    specName: string,
    name: string,
    data: Record<string, unknown>,
  ) => Promise<Handle>;
  createFileWriter: (
    specName: string,
    name: string,
  ) => { writeText: (text: string) => Promise<Handle> };
  dataRepository?: {
    getContent: (
      type: unknown,
      modelId: string,
      name: string,
    ) => Promise<Uint8Array | null>;
    findByName: (
      type: unknown,
      modelId: string,
      name: string,
    ) => Promise<unknown>;
  };
  /** Replaced in tests. */
  _fetch?: typeof fetch;
  _sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
}

/** The stored inventory's text, or null before the first scan. */
async function readStored(context: Context): Promise<string | null> {
  const { dataRepository, modelType, modelId } = context;
  if (!dataRepository || !modelId) {
    throw new Error("this needs a swamp version with file outputs");
  }
  const bytes = await dataRepository.getContent(
    modelType,
    modelId,
    "inventory",
  );
  if (bytes) return new TextDecoder().decode(bytes);
  if (await dataRepository.findByName(modelType, modelId, "inventory")) {
    throw new Error(
      "swamp lists the stored inventory file but its content is missing; sync or restore the datastore, or delete the behavior's inventory data to start the history over",
    );
  }
  return null;
}

const text = (value: unknown): string | null =>
  typeof value === "string" && value !== ""
    ? value
    : typeof value === "number"
    ? String(value)
    : null;

/** The part of a resource worth reading at a glance. */
export function valueOf(type: string, p: Item): string | null {
  if (type === "dns-record") {
    const priority = typeof p.priority === "number" ? `${p.priority} ` : "";
    return `${p.type} ${priority}${p.content}${p.proxied ? " (proxied)" : ""}`;
  }
  if (type === "zone-setting" || type === "ssl-automatic-mode") {
    return typeof p.value === "string" ? p.value : JSON.stringify(p.value);
  }
  return text(p.status) ?? text(p.phase) ?? text(p.mode);
}

interface Scope {
  kind: "account" | "zone";
  accountId: string;
  accountName: string | null;
  zoneId: string | null;
  zoneName: string | null;
}

function rowFor(
  scope: Scope,
  type: string,
  identifier: string,
  nameKey: string | null,
  item: Item,
  label: string | null,
): Row {
  const properties = redactProperties(type, item);
  return {
    resourceKey: `${scope.zoneId ?? scope.accountId}/${type}/${identifier}`,
    label,
    accountId: scope.accountId,
    accountName: scope.accountName,
    zoneId: scope.zoneId,
    zoneName: scope.zoneName,
    resourceType: type,
    identifier,
    // From the redacted properties: a name is free text too.
    name: nameKey ? text(properties[nameKey]) : null,
    value: valueOf(type, properties),
    properties,
  };
}

/** Run `work` over `items`, a few at a time; the first error stops the rest. */
async function pool<T>(
  items: T[],
  size: number,
  work: (item: T) => Promise<void>,
): Promise<void> {
  const queue = [...items];
  let failed = false;
  await Promise.all(
    Array.from({ length: Math.min(size, queue.length) }, async () => {
      while (queue.length > 0 && !failed) {
        try {
          await work(queue.shift()!);
        } catch (e) {
          failed = true;
          throw e;
        }
      }
    }),
  );
}

interface Outcome {
  rows: ScannedRow[];
  status: "ok" | "partial" | FailureKind;
  message: string;
}

/** Read one resource type in one account or zone. */
async function readType(
  client: CloudflareClient,
  scope: Scope,
  type: ResourceType,
  label: string | null,
  signal: AbortSignal,
): Promise<Outcome> {
  const base = scope.kind === "zone"
    ? `/zones/${scope.zoneId}`
    : `/accounts/${scope.accountId}`;
  const path = `${base}${type.path}`;
  try {
    if (type.single) {
      const item = await client.get(path, type.headers);
      // Some answer with an empty text or list when nothing is set.
      if (
        item === null || item === undefined || item === "" ||
        (Array.isArray(item) && item.length === 0)
      ) {
        return { rows: [], status: "ok", message: "" };
      }
      if (!isObject(item)) {
        throw new ApiError(
          "error",
          `expected an object in the answer, not ${
            Array.isArray(item) ? "a list" : `a ${typeof item}`
          }`,
        );
      }
      return {
        rows: [rowFor(scope, type.type, type.type, null, item, label)],
        status: "ok",
        message: "",
      };
    }

    const { items, complete } = await client.list(path, {
      ...type.list,
      id: type.id,
      headers: type.headers,
    });
    const rows = new Map<string, ScannedRow>();
    const notes: string[] = [];
    if (!complete) notes.push("some items may be missing");
    for (const item of items) {
      if (!isObject(item)) {
        notes.push("an item is not an object");
        continue;
      }
      const id = text(item[type.id ?? "id"]);
      if (id === null) {
        notes.push(`an item has no ${type.id ?? "id"}`);
        continue;
      }
      const full: Item = { ...item };
      const unread: string[] = [];
      const details = !type.detailsFor || type.detailsFor(item)
        ? type.details ?? []
        : [];
      for (const d of details) {
        const at = `${path}/${encodeURIComponent(id)}${d.suffix}`;
        try {
          if (d.list) {
            const got = await client.list(at, {
              ...d.list,
              headers: type.headers,
            });
            full[d.key] = got.items;
            if (!got.complete) notes.push(`${d.key} of ${id} is cut short`);
          } else {
            const got = await client.get(at, type.headers);
            full[d.key] = d.pick ? (isObject(got) ? got[d.pick] : null) : got;
          }
        } catch (e) {
          if (!(e instanceof ApiError)) throw e;
          unread.push(d.key);
          notes.push(`${d.key} of ${id}: ${e.message}`);
        }
      }
      rows.set(id, {
        ...rowFor(
          scope,
          type.type,
          id,
          type.name ?? "name",
          full,
          label,
        ),
        ...(unread.length > 0 ? { unread } : {}),
      });
    }
    return {
      rows: [...rows.values()],
      status: notes.length > 0 ? "partial" : "ok",
      message: notes.slice(0, 5).join("; ") +
        (notes.length > 5 ? `; and ${notes.length - 5} more` : ""),
    };
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    signal.throwIfAborted();
    return { rows: [], status: e.kind, message: e.message };
  }
}

/** The token's own status; null when it can't be told. */
async function verifyToken(
  client: CloudflareClient,
  accountIds: string[],
): Promise<Summary["token"]> {
  // A token belongs to a user or to an account; each has its own address.
  const paths = [
    "/user/tokens/verify",
    ...accountIds.map((id) => `/accounts/${id}/tokens/verify`),
  ];
  for (const path of paths) {
    try {
      const got = await client.get(path);
      if (isObject(got) && typeof got.status === "string") {
        return { status: got.status, expiresOn: text(got.expires_on) };
      }
    } catch (e) {
      if (!(e instanceof ApiError)) throw e;
    }
  }
  return null;
}

async function scan(args: ScanArgs, context: Context) {
  const timeout = AbortSignal.timeout(args.timeoutMinutes * 60_000);
  try {
    return await scanWithin(timeout, args, context);
  } catch (e) {
    if (timeout.aborted && !context.signal?.aborted) {
      throw new Error(
        `the scan took longer than ${args.timeoutMinutes} minutes, so nothing was stored; raise timeoutMinutes, or scan fewer zones or types at a time`,
        { cause: e },
      );
    }
    throw e;
  }
}

async function scanWithin(
  timeout: AbortSignal,
  args: ScanArgs,
  context: Context,
) {
  const startedAt = new Date().toISOString();
  const label = context.globalArgs.label ?? null;
  const known = new Set([
    "account",
    "zone",
    ...RESOURCE_TYPES.map((t) => t.type),
  ]);
  const unknown = (args.onlyTypes ?? []).filter((t) => !known.has(t));
  if (unknown.length > 0) {
    throw new Error(
      `unknown resource type ${unknown.join(", ")}; known: ${
        [...known].join(", ")
      }`,
    );
  }
  const filtered = Boolean(args.onlyTypes || args.onlyZones);
  const wants = (type: string) =>
    !args.onlyTypes || args.onlyTypes.includes(type);
  // Read first: a history that can't be read should fail before any request.
  const stored = await readStored(context);
  const previous = stored === null ? [] : parseInventory(stored);

  const signal = context.signal
    ? AbortSignal.any([context.signal, timeout])
    : timeout;
  const client = new CloudflareClient(context.globalArgs.apiToken, {
    fetch: context._fetch,
    sleep: context._sleep,
    signal,
    callTimeoutMs: args.callTimeoutSeconds * 1000,
  });

  const problems: Problem[] = [];
  const denied = new Map<string, Set<string>>();
  const deny = (permission: string, type: string) =>
    denied.set(permission, (denied.get(permission) ?? new Set()).add(type));
  const zoneList = await client.list("/zones", { perPage: 50 }).catch((e) => {
    throw new Error(`can't list the zones: ${e.message}`, { cause: e });
  });
  let accountList: { items: Item[]; complete: boolean } = {
    items: [],
    complete: false,
  };
  try {
    accountList = await client.list("/accounts", { perPage: 50 });
    if (!accountList.complete) {
      problems.push({
        scope: "token",
        type: "account",
        status: "partial",
        message: "some accounts may be missing",
      });
    }
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    const status = e.kind === "forbidden" ? "denied" : e.kind;
    if (status === "denied") deny("Account Settings Read", "account");
    problems.push({
      scope: "token",
      type: "account",
      status,
      message: e.message,
    });
  }
  if (zoneList.items.length === 0) {
    deny("Zone Read", "zone");
    problems.push({
      scope: "token",
      type: "zone",
      status: "denied",
      message:
        "the token sees no zones: it lacks Zone Read, includes no zones, or there are none",
    });
  }
  if (!zoneList.complete) {
    problems.push({
      scope: "token",
      type: "zone",
      status: "partial",
      message: "some zones may be missing",
    });
  }

  // Zones name their account, even when the token can't list accounts.
  const accounts = new Map<string, Item>();
  for (const zone of zoneList.items) {
    if (isObject(zone.account) && text(zone.account.id)) {
      accounts.set(String(zone.account.id), zone.account);
    }
  }
  for (const a of accountList.items) accounts.set(String(a.id), a);
  if (accounts.size === 0) {
    throw new Error(
      "the token sees no accounts and no zones; check its permissions and which resources it includes",
    );
  }
  const token = await verifyToken(client, [...accounts.keys()]);

  const rows: ScannedRow[] = [];
  const scopes: Scope[] = [];
  const listed = new Set(accountList.items.map((a) => String(a.id)));
  for (const [id, a] of accounts) {
    if (!listed.has(id) && accountList.complete) {
      deny("Account Settings Read", "account");
      problems.push({
        scope: text(a.name) ?? id,
        type: "account",
        status: "denied",
        message: "known only from its zones; its settings were not read",
      });
    }
    if (args.onlyZones) continue;
    const scope: Scope = {
      kind: "account",
      accountId: id,
      accountName: text(a.name),
      zoneId: null,
      zoneName: null,
    };
    scopes.push(scope);
    if (!wants("account")) continue;
    rows.push({
      ...rowFor(scope, "account", id, "name", a, label),
      ...(listed.has(id) ? {} : { unread: "all" as const }),
    });
  }
  const onlyZones = args.onlyZones?.map((z) => z.toLowerCase());
  const zones: Summary["zones"] = [];
  for (const z of zoneList.items) {
    const account = isObject(z.account) ? z.account : {};
    const scope: Scope = {
      kind: "zone",
      accountId: String(account.id ?? ""),
      accountName: text(account.name),
      zoneId: String(z.id),
      zoneName: String(z.name),
    };
    zones.push({
      id: scope.zoneId!,
      name: scope.zoneName!,
      status: text(z.status),
      plan: isObject(z.plan) ? text(z.plan.name) : null,
    });
    if (onlyZones && !onlyZones.includes(scope.zoneName!.toLowerCase())) {
      continue;
    }
    scopes.push(scope);
    if (wants("zone")) {
      rows.push(rowFor(scope, "zone", scope.zoneId!, "name", z, label));
    }
  }
  const missing = (onlyZones ?? []).filter((n) =>
    !zones.some((z) => z.name.toLowerCase() === n)
  );
  if (missing.length > 0) {
    throw new Error(`the token sees no zone named ${missing.join(", ")}`);
  }
  context.logger?.info("Reading {zones} zones in {accounts} accounts", {
    zones: scopes.filter((s) => s.kind === "zone").length,
    accounts: accounts.size,
  });

  const jobs = scopes.flatMap((scope) =>
    RESOURCE_TYPES.filter((t) => t.scope === scope.kind && wants(t.type)).map((
      type,
    ) => ({ scope, type }))
  );
  const read = new Set<string>();
  // Permissions the token is known to have in a scope.
  const granted = new Set<string>();
  const failed: { scope: Scope; type: ResourceType; got: Outcome }[] = [];
  await pool(jobs, args.concurrency, async ({ scope, type }) => {
    const got = await readType(client, scope, type, label, signal);
    rows.push(...got.rows);
    const scopeId = scope.zoneId ?? scope.accountId;
    if (
      (got.status === "ok" || got.status === "partial") &&
      PROVES_PERMISSION.has(type.type)
    ) {
      granted.add(`${scopeId}/${type.permission}`);
    }
    if (got.status === "ok") read.add(`${scopeId}/${type.type}`);
    else failed.push({ scope, type, got });
  });
  for (const { scope, type, got } of failed) {
    let { status, message } = got;
    if (status === "forbidden") {
      if (
        granted.has(`${scope.zoneId ?? scope.accountId}/${type.permission}`)
      ) {
        status = "unavailable";
        message +=
          `; the token has ${type.permission}, so the plan probably leaves this out`;
      } else {
        status = "denied";
        message += "; this may also be the plan";
      }
    }
    problems.push({
      scope: scope.zoneName ?? scope.accountName ?? scope.accountId,
      type: type.type,
      status: status as Problem["status"],
      message,
    });
    if (status === "denied") deny(type.permission, type.type);
  }
  signal.throwIfAborted();

  const zoneIds = new Set(zones.map((z) => z.id));
  // An empty list more likely means a changed token than no zones left.
  const zonesKnown = !filtered && zoneList.complete && zones.length > 0;
  const accountsKnown = !filtered && accountList.complete &&
    accountList.items.length > 0;
  const finishedAt = new Date().toISOString();
  const scanId = crypto.randomUUID();
  const { resources, changes } = merge(previous, {
    scanId,
    finishedAt,
    rows,
    covered: (row) => {
      if (!accounts.has(row.accountId)) return accountsKnown && zonesKnown;
      if (row.zoneId !== null && !zoneIds.has(row.zoneId)) return zonesKnown;
      return read.has(`${row.zoneId ?? row.accountId}/${row.resourceType}`);
    },
  });

  const file: InventoryFile = {
    formatVersion: 1,
    scanId,
    finishedAt,
    resources,
  };
  const csv = toCsv(resources);
  const json = JSON.stringify(file, null, 2) + "\n";

  const counts: Record<string, number> = {};
  for (const r of rows) {
    counts[r.resourceType] = (counts[r.resourceType] ?? 0) + 1;
  }
  const firstScan = stored === null;
  const count = (c: string) => changes.filter((x) => x.change === c).length;
  const summary: Summary = {
    scanId,
    label,
    startedAt,
    finishedAt,
    complete: !filtered &&
      problems.every((p) => p.status === "unavailable"),
    firstScan,
    token,
    accounts: [...accounts].map(([id, a]) => ({ id, name: text(a.name) })),
    zones,
    counts: Object.fromEntries(
      Object.entries(counts).sort(([a], [b]) => a < b ? -1 : 1),
    ),
    missingPermissions: [...denied].map(([permission, types]) => ({
      permission,
      types: [...types].sort(),
    })).sort((a, b) => a.permission < b.permission ? -1 : 1),
    problems: problems.sort((a, b) =>
      `${a.status} ${a.type} ${a.scope}` < `${b.status} ${b.type} ${b.scope}`
        ? -1
        : 1
    ),
    changeCounts: {
      added: count("added"),
      changed: count("changed"),
      removed: count("removed"),
    },
    changes: firstScan ? [] : changes.slice(0, MAX_CHANGES),
    requests: client.requests,
  };

  // The JSON last: it is what the next scan builds on.
  const handles = [
    await context.createFileWriter("inventory-csv", "inventory-csv")
      .writeText(csv),
    await context.writeResource("scan", "summary", summary),
    await context.createFileWriter("inventory", "inventory").writeText(json),
  ];
  context.logger?.info(
    "Read {rows} resources: {added} added, {changed} changed, {removed} removed",
    { rows: rows.length, ...summary.changeCounts },
  );
  if (summary.missingPermissions.length > 0) {
    context.logger?.warning("The token lacks: {permissions}", {
      permissions: summary.missingPermissions.map((m) => m.permission)
        .join("; "),
    });
  }
  return { dataHandles: handles };
}

/** Behavior type that inventories what a Cloudflare API token can see. */
export const behavior = {
  type: "@dodgy-cloud/cloudflare-resource-inventory",
  version: "2026.12.28.1",
  globalArguments: GlobalArgsSchema,
  resources: {
    scan: {
      description:
        "Result of the latest scan: accounts, zones, counts, what changed, and what could not be read and why",
      schema: SummarySchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
  },
  files: {
    inventory: {
      description:
        "Every resource seen, as JSON, with when it was first seen, last seen, last changed and removed",
      contentType: "application/json",
      lifetime: "infinite",
      garbageCollection: 20,
    },
    "inventory-csv": {
      description: "The current resources, as CSV",
      contentType: "text/csv",
      lifetime: "infinite",
      garbageCollection: 20,
    },
  },
  methods: {
    scan: {
      description:
        "Read every account and zone the token can see and store the result as files. Changes nothing in Cloudflare.",
      arguments: ScanArgsSchema,
      execute: scan,
    },
  },
};
