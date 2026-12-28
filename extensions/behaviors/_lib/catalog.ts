/**
 * What the inventory reads: one entry per resource type, with its API path and
 * the token permission it needs, as Cloudflare's API schema names it.
 *
 * @module
 */
import type { Item, ListOptions } from "./api.ts";

export interface Detail {
  /** Path below the item, e.g. `/configurations`. */
  suffix: string;
  /** Property the answer is stored under. */
  key: string;
  /** Take only this property of the answer. */
  pick?: string;
  /** The answer is a list. */
  list?: ListOptions;
}

export interface ResourceType {
  type: string;
  scope: "account" | "zone";
  /** Path below the account or zone. */
  path: string;
  permission: string;
  /** One object instead of a list; stored as one row. */
  single?: boolean;
  list?: ListOptions;
  /** Property that identifies an item. Default `id`. */
  id?: string;
  /** Property used as its name. Default `name`. */
  name?: string;
  /** Further reads per item. */
  details?: Detail[];
  /** Whether an item needs its details. Default all. */
  detailsFor?: (item: Item) => boolean;
  /**
   * Properties that change by themselves, at any depth, ignored when looking
   * for changes.
   */
  volatile?: string[];
  headers?: Record<string, string>;
}

/**
 * Where R2 keeps a bucket. Each is a separate list, with its own names. The
 * FedRAMP ones are left out: ordinary accounts only get errors from them.
 */
const R2_JURISDICTIONS = ["default", "eu", "us"];

const WAF = "Zone WAF Read, and Read on the other rule products";

/** Cloudflare has no read-only permission for Logpush jobs. */
const LOGS = "Logs Write (Cloudflare has no read-only one for Logpush)";

const BILLING_PERIOD = ["current_period_start", "current_period_end"];

export const RESOURCE_TYPES: ResourceType[] = [
  // ------------------------------------------------------------------ zones
  {
    type: "dns-record",
    scope: "zone",
    path: "/dns_records",
    permission: "DNS Read",
    list: { perPage: 1000 },
  },
  {
    type: "dnssec",
    scope: "zone",
    path: "/dnssec",
    permission: "DNS Read",
    single: true,
  },
  {
    type: "dns-settings",
    scope: "zone",
    path: "/dns_settings",
    permission: "DNS Read",
    single: true,
  },
  {
    type: "regional-hostname",
    scope: "zone",
    path: "/addressing/regional_hostnames",
    permission: "DNS Read",
    id: "hostname",
    name: "hostname",
  },
  {
    type: "zone-setting",
    scope: "zone",
    path: "/settings",
    permission: "Zone Settings Read",
    name: "id",
    volatile: ["time_remaining"],
  },
  {
    type: "ssl-automatic-mode",
    scope: "zone",
    path: "/settings/ssl_automatic_mode",
    permission: "Zone Settings Read",
    single: true,
    volatile: ["next_scheduled_scan"],
  },
  {
    type: "zone-hold",
    scope: "zone",
    path: "/hold",
    permission: "Zone Read",
    single: true,
  },
  {
    type: "page-rule",
    scope: "zone",
    path: "/pagerules",
    permission: "Page Rules Read",
  },
  {
    type: "zone-ruleset",
    scope: "zone",
    path: "/rulesets",
    permission: WAF,
    list: { perPage: 50 },
    // Managed rulesets are Cloudflare's own, with thousands of rules.
    details: [{ suffix: "", key: "rules", pick: "rules" }],
    detailsFor: (item) => item.kind !== "managed",
  },
  {
    type: "managed-headers",
    scope: "zone",
    path: "/managed_headers",
    permission: "Managed headers Read",
    single: true,
  },
  {
    type: "url-normalization",
    scope: "zone",
    path: "/url_normalization",
    permission: "Sanitize Read",
    single: true,
  },
  {
    type: "zone-ip-access-rule",
    scope: "zone",
    path: "/firewall/access_rules/rules",
    permission: "Firewall Services Read",
    list: { perPage: 100 },
    name: "notes",
  },
  {
    type: "zone-lockdown",
    scope: "zone",
    path: "/firewall/lockdowns",
    permission: "Firewall Services Read",
    list: { perPage: 100 },
    name: "description",
  },
  {
    type: "user-agent-rule",
    scope: "zone",
    path: "/firewall/ua_rules",
    permission: "Firewall Services Read",
    list: { perPage: 100 },
    name: "description",
  },
  {
    type: "bot-management",
    scope: "zone",
    path: "/bot_management",
    permission: "Bot Management Read",
    single: true,
  },
  {
    type: "leaked-credential-check",
    scope: "zone",
    path: "/leaked-credential-checks",
    permission: "Zone WAF Read",
    single: true,
  },
  {
    type: "page-shield",
    scope: "zone",
    path: "/page_shield",
    permission: "Page Shield Read",
    single: true,
  },
  {
    type: "security-txt",
    scope: "zone",
    path: "/security-center/securitytxt",
    permission: "Zone Settings Read",
    single: true,
  },
  {
    type: "certificate-pack",
    scope: "zone",
    path: "/ssl/certificate_packs",
    permission: "SSL and Certificates Read",
    list: { perPage: 50, query: { status: "all" } },
    name: "type",
    // The time of the request, not of an upload.
    volatile: ["uploaded_on"],
  },
  {
    type: "universal-ssl",
    scope: "zone",
    path: "/ssl/universal/settings",
    permission: "SSL and Certificates Read",
    single: true,
  },
  {
    type: "total-tls",
    scope: "zone",
    path: "/acm/total_tls",
    permission: "SSL and Certificates Read",
    single: true,
  },
  {
    type: "certificate-alerting",
    scope: "zone",
    path: "/ct/alerting",
    permission: "SSL and Certificates Read",
    single: true,
  },
  {
    type: "custom-certificate",
    scope: "zone",
    path: "/custom_certificates",
    permission: "SSL and Certificates Read",
    list: { perPage: 50 },
  },
  {
    type: "client-certificate",
    scope: "zone",
    path: "/client_certificates",
    permission: "SSL and Certificates Read",
    list: { perPage: 50 },
    name: "common_name",
  },
  {
    type: "origin-pull-certificate",
    scope: "zone",
    path: "/origin_tls_client_auth",
    permission: "SSL and Certificates Read",
    list: { perPage: 100 },
  },
  {
    type: "origin-pull-settings",
    scope: "zone",
    path: "/origin_tls_client_auth/settings",
    permission: "SSL and Certificates Read",
    single: true,
  },
  {
    type: "custom-hostname",
    scope: "zone",
    path: "/custom_hostnames",
    permission: "SSL and Certificates Read",
    list: { perPage: 50 },
    name: "hostname",
  },
  {
    type: "email-routing",
    scope: "zone",
    path: "/email/routing",
    permission: "Zone Settings Read",
    single: true,
  },
  {
    type: "email-routing-rule",
    scope: "zone",
    path: "/email/routing/rules",
    permission: "Email Routing Rules Read",
    list: { perPage: 50 },
  },
  {
    type: "worker-route",
    scope: "zone",
    path: "/workers/routes",
    permission: "Workers Routes Read",
    name: "pattern",
  },
  {
    type: "snippet",
    scope: "zone",
    path: "/snippets",
    permission: "Snippets Read",
    list: { perPage: 25 },
    id: "snippet_name",
    name: "snippet_name",
  },
  {
    type: "load-balancer",
    scope: "zone",
    path: "/load_balancers",
    permission: "Load Balancers Read",
    list: { perPage: 100 },
  },
  {
    type: "health-check",
    scope: "zone",
    path: "/healthchecks",
    permission: "Health Checks Read",
    list: { perPage: 25 },
    volatile: ["status", "failure_reason"],
  },
  {
    type: "waiting-room",
    scope: "zone",
    path: "/waiting_rooms",
    permission: "Waiting Rooms Read",
    list: { perPage: 25 },
  },
  {
    type: "spectrum-app",
    scope: "zone",
    path: "/spectrum/apps",
    permission: "Zone Settings Read",
    list: { perPage: 100 },
  },
  {
    type: "zone-logpush-job",
    scope: "zone",
    path: "/logpush/jobs",
    permission: LOGS,
    volatile: ["last_complete", "last_error", "error_message"],
  },
  {
    type: "zone-access-app",
    scope: "zone",
    path: "/access/apps",
    permission: "Access: Apps and Policies Read",
  },
  {
    type: "zone-subscription",
    scope: "zone",
    path: "/subscription",
    permission: "Billing Read",
    single: true,
    volatile: BILLING_PERIOD,
  },

  // --------------------------------------------------------------- accounts
  {
    type: "member",
    scope: "account",
    path: "/members",
    permission: "Account Settings Read",
    list: { perPage: 50 },
    name: "email",
  },
  {
    type: "account-token",
    scope: "account",
    path: "/tokens",
    permission: "Account API Tokens Read",
    // Otherwise a token that expires looks deleted.
    list: { perPage: 50, query: { include_expired: "true" } },
    volatile: ["last_used_on"],
  },
  {
    type: "account-ruleset",
    scope: "account",
    path: "/rulesets",
    permission: "Account Rulesets Read",
    list: { perPage: 50 },
    details: [{ suffix: "", key: "rules", pick: "rules" }],
    detailsFor: (item) => item.kind !== "managed",
  },
  {
    type: "rules-list",
    scope: "account",
    path: "/rules/lists",
    permission: "Account Filter Lists Read",
    details: [{ suffix: "/items", key: "items", list: { perPage: 500 } }],
  },
  {
    type: "account-ip-access-rule",
    scope: "account",
    path: "/firewall/access_rules/rules",
    permission: "Account Firewall Access Rules Read",
    list: { perPage: 100 },
    name: "notes",
  },
  {
    type: "tunnel",
    scope: "account",
    path: "/cfd_tunnel",
    permission: "Cloudflare Tunnel Read",
    list: { perPage: 100, query: { is_deleted: "false" } },
    details: [{ suffix: "/configurations", key: "configuration" }],
    // Tunnels configured on the server have no configuration here.
    detailsFor: (item) =>
      item.config_src === "cloudflare" || item.remote_config === true,
    volatile: [
      "status",
      "connections",
      "conns_active_at",
      "conns_inactive_at",
    ],
  },
  {
    type: "warp-connector",
    scope: "account",
    path: "/warp_connector",
    permission: "Cloudflare One Connectors Read",
    list: { perPage: 100, query: { is_deleted: "false" } },
    volatile: [
      "status",
      "connections",
      "conns_active_at",
      "conns_inactive_at",
    ],
  },
  {
    type: "tunnel-route",
    scope: "account",
    path: "/teamnet/routes",
    permission: "Cloudflare Tunnel Read",
    list: { perPage: 100, query: { is_deleted: "false" } },
    name: "network",
  },
  {
    type: "access-organization",
    scope: "account",
    path: "/access/organizations",
    permission: "Access: Organizations, Identity Providers, and Groups Read",
    single: true,
  },
  {
    type: "access-app",
    scope: "account",
    path: "/access/apps",
    permission: "Access: Apps and Policies Read",
    list: { perPage: 100 },
  },
  {
    type: "access-policy",
    scope: "account",
    path: "/access/policies",
    permission: "Access: Apps and Policies Read",
    list: { perPage: 100 },
  },
  {
    type: "access-group",
    scope: "account",
    path: "/access/groups",
    permission: "Access: Organizations, Identity Providers, and Groups Read",
    list: { perPage: 100 },
  },
  {
    type: "access-identity-provider",
    scope: "account",
    path: "/access/identity_providers",
    permission: "Access: Organizations, Identity Providers, and Groups Read",
    list: { perPage: 100 },
  },
  {
    type: "access-service-token",
    scope: "account",
    path: "/access/service_tokens",
    permission: "Access: Service Tokens Read",
    list: { perPage: 100 },
    volatile: ["last_seen_at"],
  },
  {
    type: "gateway-rule",
    scope: "account",
    path: "/gateway/rules",
    permission: "Zero Trust Read",
  },
  {
    type: "gateway-location",
    scope: "account",
    path: "/gateway/locations",
    permission: "Zero Trust Read",
  },
  {
    type: "worker-script",
    scope: "account",
    path: "/workers/scripts",
    permission: "Workers Scripts Read",
    name: "id",
  },
  {
    type: "worker-domain",
    scope: "account",
    path: "/workers/domains",
    permission: "Workers Scripts Read",
    name: "hostname",
  },
  {
    type: "pages-project",
    scope: "account",
    path: "/pages/projects",
    permission: "Pages Read",
    list: { perPage: 10 },
    volatile: ["latest_deployment", "canonical_deployment"],
  },
  ...R2_JURISDICTIONS.map((jurisdiction): ResourceType => ({
    type: jurisdiction === "default"
      ? "r2-bucket"
      : `r2-bucket-${jurisdiction}`,
    scope: "account",
    path: "/r2/buckets",
    permission: "Workers R2 Storage Read",
    list: { perPage: 1000, itemsKey: "buckets" },
    headers: { "cf-r2-jurisdiction": jurisdiction },
    id: "name",
    // Whether the bucket can be read by anyone.
    details: [
      { suffix: "/domains/managed", key: "publicDevDomain" },
      { suffix: "/domains/custom", key: "customDomains", pick: "domains" },
    ],
  })),
  {
    type: "kv-namespace",
    scope: "account",
    path: "/storage/kv/namespaces",
    permission: "Workers KV Storage Read",
    list: { perPage: 100 },
    name: "title",
  },
  {
    type: "d1-database",
    scope: "account",
    path: "/d1/database",
    permission: "D1 Read",
    list: { perPage: 100 },
    id: "uuid",
    volatile: ["file_size", "num_tables"],
  },
  {
    type: "queue",
    scope: "account",
    path: "/queues",
    permission: "Queues Read",
    list: { perPage: 100 },
    id: "queue_id",
    name: "queue_name",
  },
  {
    type: "load-balancer-pool",
    scope: "account",
    path: "/load_balancers/pools",
    permission: "Load Balancing: Monitors and Pools Read",
    list: { perPage: 100 },
  },
  {
    type: "load-balancer-monitor",
    scope: "account",
    path: "/load_balancers/monitors",
    permission: "Load Balancing: Monitors and Pools Read",
    list: { perPage: 100 },
    name: "description",
  },
  {
    type: "registrar-domain",
    scope: "account",
    path: "/registrar/registrations",
    permission: "Registrar Domains Read",
    list: { perPage: 50 },
    id: "domain_name",
    name: "domain_name",
  },
  {
    type: "turnstile-widget",
    scope: "account",
    path: "/challenges/widgets",
    permission: "Turnstile Sites Read",
    list: { perPage: 25 },
    id: "sitekey",
  },
  {
    type: "web-analytics-site",
    scope: "account",
    path: "/rum/site_info/list",
    permission: "Account Settings Read",
    list: { perPage: 50 },
    id: "site_tag",
    name: "host",
  },
  {
    type: "email-routing-address",
    scope: "account",
    path: "/email/routing/addresses",
    permission: "Email Routing Addresses Read",
    list: { perPage: 50 },
    name: "email",
  },
  {
    type: "notification-policy",
    scope: "account",
    path: "/alerting/v3/policies",
    permission: "Notifications Read",
  },
  {
    type: "notification-webhook",
    scope: "account",
    path: "/alerting/v3/destinations/webhooks",
    permission: "Notifications Read",
    volatile: ["last_success", "last_failure"],
  },
  {
    type: "account-logpush-job",
    scope: "account",
    path: "/logpush/jobs",
    permission: LOGS,
    volatile: ["last_complete", "last_error", "error_message"],
  },
  {
    type: "mtls-certificate",
    scope: "account",
    path: "/mtls_certificates",
    permission: "Account: SSL and Certificates Read",
    list: { perPage: 100 },
  },
  {
    type: "account-subscription",
    scope: "account",
    path: "/subscriptions",
    permission: "Billing Read",
    list: { perPage: 50 },
    volatile: BILLING_PERIOD,
  },
];

/**
 * Types that open with their named permission and no other, by Cloudflare's API
 * schema. Reading one proves the token has it; reading any other type may only
 * mean the token has an alternative.
 */
export const PROVES_PERMISSION = new Set([
  "dns-record",
  "dnssec",
  "url-normalization",
  "zone-ip-access-rule",
  "zone-lockdown",
  "user-agent-rule",
  "bot-management",
  "security-txt",
  "certificate-pack",
  "universal-ssl",
  "total-tls",
  "certificate-alerting",
  "email-routing",
  "email-routing-rule",
  "account-ip-access-rule",
  "gateway-rule",
  "load-balancer-pool",
  "web-analytics-site",
  "mtls-certificate",
]);

/** Lists whose order means nothing. Others, like failover pools, are ordered. */
export const UNORDERED = new Set([
  "hosts",
  "name_servers",
  "original_name_servers",
  "permissions",
  "tags",
]);

/** Properties ignored when looking for changes, per type. */
export const VOLATILE: Record<string, string[]> = {
  // Counts down while development mode is on.
  zone: ["development_mode"],
  ...Object.fromEntries(
    RESOURCE_TYPES.filter((t) => t.volatile).map((t) => [t.type, t.volatile!]),
  ),
};

/**
 * Resources Cloudflare owns and changes by itself: its managed rulesets, listed
 * with every zone. They are stored, but their comings and goings aren't changes.
 */
export function cloudflareOwned(type: string, properties: Item): boolean {
  return type.endsWith("-ruleset") && properties.kind === "managed";
}
