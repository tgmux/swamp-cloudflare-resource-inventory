/**
 * The inventory as two swamp files:
 *
 * - `inventory` (JSON): every resource ever seen, with when it was first seen,
 *   last seen, last changed and removed. The next scan reads it back.
 * - `inventory-csv` (CSV): the resources that are not removed.
 *
 * @module
 */
import { isObject, type Item } from "./api.ts";
import { cloudflareOwned, UNORDERED, VOLATILE } from "./catalog.ts";

export interface Row {
  resourceKey: string;
  label: string | null;
  accountId: string;
  accountName: string | null;
  zoneId: string | null;
  zoneName: string | null;
  resourceType: string;
  identifier: string;
  name: string | null;
  /** The part worth reading at a glance, e.g. a DNS record's content. */
  value: string | null;
  properties: Item;
}

/** A row from this scan. */
export interface ScannedRow extends Row {
  /**
   * Properties that could not be read this time, or "all" but the name; the
   * stored ones are kept.
   */
  unread?: string[] | "all";
}

export interface StoredRow extends Row {
  /** Properties never read so far: their first value won't be a change. */
  neverRead?: string[] | "all";
  firstSeenAt: string;
  lastSeenAt: string;
  lastChangedAt: string;
  removedAt: string | null;
}

export interface InventoryFile {
  formatVersion: 1;
  scanId: string;
  finishedAt: string;
  resources: StoredRow[];
}

export interface Change {
  change: "added" | "changed" | "removed";
  resourceType: string;
  zone: string | null;
  name: string | null;
  value: string | null;
  /** For `changed`: which properties. */
  properties?: string[];
}

export interface Scan {
  scanId: string;
  finishedAt: string;
  rows: ScannedRow[];
  /** Whether this type was read completely in this account or zone. */
  covered: (row: Row) => boolean;
}

/**
 * A value as text, without the ignored properties and without regard to key
 * order, or the order of the lists in UNORDERED.
 */
function canonical(value: unknown, ignored: Set<string>, key = ""): string {
  if (Array.isArray(value)) {
    const parts = value.map((v) => canonical(v, ignored));
    if (UNORDERED.has(key)) parts.sort();
    return `[${parts.join(",")}]`;
  }
  if (isObject(value)) {
    return `{${
      Object.keys(value).sort().filter((k) =>
        value[k] !== undefined && !ignored.has(k)
      )
        .map((k) => `${JSON.stringify(k)}:${canonical(value[k], ignored, k)}`)
        .join(",")
    }}`;
  }
  return JSON.stringify(value) ?? "null";
}

/** The names of the properties that differ. */
export function changedProperties(
  type: string,
  before: Item,
  after: Item,
): string[] {
  const ignored = new Set(VOLATILE[type] ?? []);
  return [...new Set([...Object.keys(before), ...Object.keys(after)])]
    .filter((k) =>
      !ignored.has(k) &&
      canonical(before[k], ignored, k) !== canonical(after[k], ignored, k)
    ).sort();
}

/**
 * Parse the stored file. Anything unexpected is an error: treating it as empty
 * would overwrite the history it holds.
 */
export function parseInventory(text: string): StoredRow[] {
  let file: InventoryFile;
  try {
    file = JSON.parse(text);
  } catch {
    throw new Error("the stored inventory file is not valid JSON");
  }
  if (file?.formatVersion !== 1 || !Array.isArray(file.resources)) {
    throw new Error("the stored inventory file is not in a known format");
  }
  return file.resources;
}

/** Combine a scan with the stored rows. */
export function merge(
  previous: StoredRow[],
  scan: Scan,
): { resources: StoredRow[]; changes: Change[] } {
  const rows = new Map(previous.map((r) => [r.resourceKey, r]));
  const changes: Change[] = [];
  const note = (
    change: Change["change"],
    row: Row,
    properties?: string[],
  ) => {
    if (cloudflareOwned(row.resourceType, row.properties)) return;
    changes.push({
      change,
      resourceType: row.resourceType,
      zone: row.zoneName,
      name: row.name,
      value: row.value,
      ...(properties ? { properties } : {}),
    });
  };

  const seen = new Set<string>();
  for (const { unread, ...row } of scan.rows) {
    seen.add(row.resourceKey);
    const before = rows.get(row.resourceKey);
    let neverRead: StoredRow["neverRead"];
    if (unread === "all") {
      if (before) row.properties = before.properties;
      neverRead = before ? before.neverRead : "all";
    } else {
      const never: string[] = [];
      for (const key of unread ?? []) {
        if (before && key in before.properties) {
          row.properties = { ...row.properties, [key]: before.properties[key] };
        } else never.push(key);
      }
      if (never.length > 0) neverRead = never;
    }
    const differs = before && before.neverRead !== "all"
      ? changedProperties(row.resourceType, before.properties, row.properties)
        .filter((k) => !before.neverRead?.includes(k))
      : [];
    const back = before !== undefined && before.removedAt !== null;
    if (!before || back) note("added", row);
    else if (differs.length > 0) note("changed", row, differs);
    rows.set(row.resourceKey, {
      ...row,
      firstSeenAt: before?.firstSeenAt ?? scan.finishedAt,
      lastSeenAt: scan.finishedAt,
      lastChangedAt: !before || back || differs.length > 0
        ? scan.finishedAt
        : before.lastChangedAt,
      removedAt: null,
      ...(neverRead ? { neverRead } : {}),
    });
  }
  for (const [key, row] of rows) {
    if (row.removedAt === null && !seen.has(key) && scan.covered(row)) {
      rows.set(key, { ...row, removedAt: scan.finishedAt });
      note("removed", row);
    }
  }
  const resources = [...rows.values()].sort((a, b) =>
    a.resourceKey < b.resourceKey ? -1 : a.resourceKey > b.resourceKey ? 1 : 0
  );
  return { resources, changes };
}

const CSV_COLUMNS = [
  "label",
  "accountName",
  "zoneName",
  "resourceType",
  "name",
  "value",
  "identifier",
  "firstSeenAt",
  "lastSeenAt",
  "lastChangedAt",
  "properties",
] as const;

function csvCell(value: unknown): string {
  if (value === null || value === undefined) return "";
  let text = typeof value === "string" ? value : JSON.stringify(value);
  // Names and comments are free text: keep a spreadsheet from running one.
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

/** The rows that are not removed, as CSV with a header line. */
export function toCsv(rows: StoredRow[]): string {
  const lines = rows.filter((r) => r.removedAt === null).map((r) =>
    CSV_COLUMNS.map((c) => csvCell(r[c])).join(",")
  );
  return [CSV_COLUMNS.join(","), ...lines].join("\n") + "\n";
}
