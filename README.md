# zonewatch

A domain report card in your terminal. One command answers the four questions that
quietly break websites:

- **When does the domain registration expire?** (RDAP, via the IANA bootstrap registry)
- **When does the TLS certificate expire?** (direct TLS handshake, SNI)
- **Is SPF set up?** (exactly one `v=spf1` TXT record?)
- **Is DMARC set up?** (policy reported)

```sh
npx github:kimoribot/zonewatch-cli example.com
```

```
zonewatch report card — checked 2026-12-17 17:30 UTC

✔ example.com
  ✔ Domain registration   2027-08-14 (605 days left)
  ✔ TLS certificate       2027-03-02 (75 days left)
  ✔ SPF                   present
  ✔ DMARC                 p=reject

Continuous monitoring + bulk checks (free report, no account): https://zonewatch.symlink.online/audit?domains=example.com
```

## Usage

```sh
npx github:kimoribot/zonewatch-cli example.com                    # one domain
npx github:kimoribot/zonewatch-cli a.com b.com c.com             # up to 10 at once
npx github:kimoribot/zonewatch-cli --json example.com            # machine-readable output
npx github:kimoribot/zonewatch-cli --mx example.com              # also check MX records
npx github:kimoribot/zonewatch-cli --warn-days 60 example.com    # warn earlier (default 30)
npx github:kimoribot/zonewatch-cli --fail-days 14 example.com    # fail earlier (default 7)
```

Install it globally if you like: `npm install -g github:kimoribot/zonewatch-cli`.

**Exit codes:** `0` all fine, `1` something expired or expires within `--fail-days`
(useful in scripts and CI), `2` bad input.

## Policy

Same rules as [zonewatch.symlink.online](https://zonewatch.symlink.online) and the
[zonewatch GitHub Action](https://github.com/marketplace/actions/zonewatch-domain-checks):

- expiry and TLS: **fail** at ≤ `--fail-days` days left (or already expired), **warn** at ≤ `--warn-days`
- SPF and DMARC: missing or duplicated records are a **warning**, never a failure
- anything that could not be checked is reported as **unknown**, never a failure

Nothing is uploaded: the CLI only performs public RDAP lookups, DNS queries, and a
TLS handshake to the domains you name.

## Continuous monitoring

The CLI is a spot check. For scheduled checks, alerting (email, Slack, webhook, push),
and a free report on up to 10 domains at once, use the
[free bulk audit](https://zonewatch.symlink.online/audit) — no account needed — or
[monitoring plans](https://zonewatch.symlink.online/pricing) from $9/mo.

## Development

Zero runtime dependencies, Node ≥ 18.17. Tests run offline with stubbed RDAP/DNS/TLS:

```sh
npm test
```

## License

MIT
