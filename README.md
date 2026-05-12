# DMARC Compliance Checker

**Audit any domain's email security posture in seconds.**  
Checks DMARC, SPF, DKIM, and MTA-STS records and produces a risk-rated report.

Built by a CCNA-certified network specialist. [GitHub → github.com/tinotendama](https://github.com/tinotendama)

---

## What it checks

| Protocol | What it detects |
|---|---|
| **DMARC** | Policy enforcement level (none / quarantine / reject), reporting addresses, pct tag |
| **SPF** | Record validity, DNS lookup count (flags if approaching 10-lookup limit), all qualifier |
| **DKIM** | Selector presence, key type, estimated key length (flags weak RSA keys) |
| **MTA-STS** | Record presence, policy file reachability, enforcement mode |

---

## Quick start

```bash
# Install dependencies
pip install dnspython requests colorama

# Check a single domain
python dmarc_checker.py --domain yourdomain.com

# Check multiple domains from a file
python dmarc_checker.py --file domains.txt

# Specify a different DKIM selector
python dmarc_checker.py --domain yourdomain.com --dkim-selector selector1

# Export a JSON report
python dmarc_checker.py --file domains.txt --output report.json

# JSON-only output (for piping to other tools)
python dmarc_checker.py --domain yourdomain.com --json-only | jq .
```

---

## Example output

```
Auditing 2 domain(s)...

  Checking example.com ... [LOW]
  Checking vulnerable-domain.com ... [CRITICAL]

══════════════════════════════════════════════════════════════
  DMARC COMPLIANCE AUDIT REPORT
  Generated: 2026-05-09 10:00 UTC
══════════════════════════════════════════════════════════════

  Domain: vulnerable-domain.com
  Overall Risk: [CRITICAL]
  Has MX Records: Yes

  DMARC     [CRITICAL]           Status: MISSING
             → No DMARC record found — domain is open to spoofing.

  SPF       [HIGH]               Status: FOUND
             All qualifier: ~all | DNS lookups: 4
             → Ends with '~all' (soft fail) — consider upgrading to '-all'.

  DKIM      [INFO]               Selector: google | Status: NOT_FOUND
             → Try common selectors: selector1, selector2, mail, default.

  MTA-STS   [INFO]               Status: MISSING
             → No MTA-STS record — opportunistic TLS downgrade attacks possible.
```

---

## Common DKIM selectors to try

If `google` doesn't work, try:

```bash
python dmarc_checker.py --domain example.com --dkim-selector selector1
python dmarc_checker.py --domain example.com --dkim-selector selector2
python dmarc_checker.py --domain example.com --dkim-selector mail
python dmarc_checker.py --domain example.com --dkim-selector default
python dmarc_checker.py --domain example.com --dkim-selector k1
```

---

## Use cases

- **IT consultants** — audit client domains before a security engagement
- **MSPs** — batch-check all managed customer domains from a single CSV
- **Sysadmins** — verify DMARC policy changes before and after deployment
- **Compliance teams** — generate JSON evidence for PCI DSS v4.0.1 email security requirements

---

## JSON output schema

```json
{
  "domain": "example.com",
  "has_mx_records": true,
  "overall_risk": "LOW",
  "timestamp": "2026-05-09T10:00:00Z",
  "checks": {
    "dmarc": {
      "status": "FOUND",
      "policy": "reject",
      "pct": 100,
      "rua": "mailto:dmarc@example.com",
      "risk": "LOW",
      "notes": ["Policy is 'reject' — strong protection."]
    },
    "spf": { "..." },
    "dkim": { "..." },
    "mta_sts": { "..." }
  }
}
```

---
## Want automated network monitoring too?

If you manage network devices, **[Auvik](https://try.auvik.com/gq1w19wktil1)** 
automatically discovers, maps and monitors your entire network — 
no manual configuration needed. Free trial available.
(Affiliate link — I recommend it to network engineers.)

## Want automated monitoring instead of running this manually?

This script is great for point-in-time audits. For ongoing monitoring with dashboards,
automated aggregate report parsing, and guided enforcement:

**[EasyDMARC](https://YOUR-PARTNERSTACK-AFFILIATE-LINK-HERE)** automates all of this — trusted by 30,000+organizations across 130 countries. (Affiliate link — I use and recommend it.)

---

## Contributing

Pull requests welcome. Common improvements:
- Add BIMI record checking
- Add DNSSEC validation
- Add CSV/HTML output formats
- Add parallel DNS resolution for large domain lists

---

## License

MIT License — free to use, fork, and adapt.
