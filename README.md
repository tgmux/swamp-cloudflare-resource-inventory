# @dodgy-cloud/cloudflare-resource-inventory

A [swamp](https://swamp.club) behavior that inventories what a Cloudflare API
token can see, across every account and zone, into files that keep their
history. It is the Cloudflare counterpart of
[`@dodgy-cloud/aws-resource-inventory`](https://github.com/tgmux/swamp-aws-resource-inventory).

- **Accounts and zones are discovered**, not listed, so a domain someone added
  and forgot about is still read.
- **About 70 resource types:** DNS records, DNSSEC, zone settings, rulesets with
  their rules, page rules, certificates, email routing, tunnels, Access,
  Gateway, Workers, Pages, R2 (with public access), KV, D1, queues, load
  balancers, members, notifications and more.
- **Read-only.** There is no method that changes anything. The client only sends
  `GET` requests, only to `api.cloudflare.com`, and follows no redirects.
- **"Not allowed" is never "none".** A type the token may not read is reported
  as denied, with the permission to add.
- **History.** Every resource has when it was first seen, last seen, last
  changed and removed, and each scan lists what changed since the one before.

## Usage

Create an **API token** (not the Global API Key) with read permissions.
`Zone Read`, `DNS Read` and `Zone Settings Read` on all zones are a good start;
the first scan lists what else to add. Keep it in a vault:

```sh
swamp extension pull @dodgy-cloud/cloudflare-resource-inventory
swamp vault put default CLOUDFLARE_API_TOKEN   # prompts for the token
swamp behavior create @dodgy-cloud/cloudflare-resource-inventory cloudflare \
  --global-arg 'apiToken=${{ vault.get("default", "CLOUDFLARE_API_TOKEN") }}'
swamp behavior run cloudflare scan
```

### Global arguments

| Argument   | Description                                    |
| ---------- | ---------------------------------------------- |
| `apiToken` | The API token (sensitive; use `vault.get`).    |
| `label`    | Free-form label stored on every row. Optional. |

### `scan` arguments

| Argument             | Default | Description                                                          |
| -------------------- | ------- | -------------------------------------------------------------------- |
| `concurrency`        | 4       | Requests at once. Cloudflare allows 1,200 per five minutes.          |
| `callTimeoutSeconds` | 30      | Limit for one request.                                               |
| `timeoutMinutes`     | 20      | Limit for the whole scan.                                            |
| `onlyTypes`          | all     | Read only these types, e.g. `dns-record`. Other rows are left alone. |
| `onlyZones`          | all     | Read only these zones, by name. Skips what belongs to an account.    |

A scan makes about 40 requests per zone and 40 per account, plus one or two for
each custom ruleset, list, tunnel and bucket. Server errors are retried, and
when Cloudflare asks to slow down, the whole scan waits. With more than about
100 zones, raise `timeoutMinutes`: a scan that runs out of time stores nothing.

## Output

- **`summary`** (data): accounts, zones, counts, the token's status and expiry,
  `missingPermissions`, `problems`, and `changes` since the last scan.
- **`inventory`** (JSON file): every resource ever seen, with its properties.
  The next scan reads it back.
- **`inventory-csv`** (CSV file): the current resources.

```sh
swamp data query 'behavior("cloudflare") && name == "summary"' --select content
```

`problems` gives each type that wasn't read completely, per zone or account:

| Status        | Meaning                                                                                                     |
| ------------- | ----------------------------------------------------------------------------------------------------------- |
| `denied`      | The token lacks the permission, which is in `missingPermissions`, or Cloudflare refused without saying why. |
| `unavailable` | The plan or account doesn't have the feature. Doesn't make a scan incomplete.                               |
| `partial`     | Some of it was read. Nothing is marked removed.                                                             |
| `error`       | The read failed.                                                                                            |

Resources are only marked removed when their type was read completely. If the
token loses access to one zone or account but not to others, its resources are
marked removed, because Cloudflare doesn't say the difference. A token that sees
no zones at all is reported as a problem, and removes nothing.

Cloudflare's own managed rulesets are stored but never count as changes, and
neither do values that move by themselves, such as a tunnel's connections.

## What the files hold

They show the origin addresses behind proxied records and the email addresses of
account members, so treat them as internal.

Secrets are replaced with `[redacted]`: Pages variables, header values in rules
and health checks, Logpush credentials, webhook addresses, and anything named
like a token, key or password. A secret typed into free text can't be
recognised, for example a firewall rule that compares a header with a shared
key.

## Limits

- Logpush jobs can't be read with a read-only token: Cloudflare only offers
  `Logs Write`.
- R2 buckets in the EU and US jurisdictions have their own types, `r2-bucket-eu`
  and `r2-bucket-us`. The FedRAMP ones are not read.
- API tokens that belong to a user aren't listed, only an account's own.
- Worker code, Worker variables and stored data (KV, R2, D1) are not read.

## Development

```sh
deno fmt --check extensions && deno lint extensions && deno test extensions
```

## License

MIT
