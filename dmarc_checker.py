"""
DMARC Compliance Checker — Lead Magnet Script
Author: Tinotenda | github.com/tinotendama
GitHub: github.com/tinotendama/dmarc-checker

Checks DMARC, SPF, DKIM, and MTA-STS compliance for one or more domains.
Outputs a JSON report and a human-readable summary.

Requirements:
    pip install dnspython requests colorama

Usage:
    # Single domain
    python dmarc_checker.py --domain example.com

    # Multiple domains from a file (one per line)
    python dmarc_checker.py --file domains.txt

    # Export JSON report
    python dmarc_checker.py --file domains.txt --output report.json

    # Check DKIM selector (optional)
    python dmarc_checker.py --domain example.com --dkim-selector google
"""

import dns.resolver
import json
import argparse
import sys
import datetime
import re
import requests

try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    COLOR = True
except ImportError:
    COLOR = False


# ── Color helpers ──────────────────────────────────────────────────────────────

def green(text):
    return (Fore.GREEN + text + Style.RESET_ALL) if COLOR else text

def red(text):
    return (Fore.RED + text + Style.RESET_ALL) if COLOR else text

def yellow(text):
    return (Fore.YELLOW + text + Style.RESET_ALL) if COLOR else text

def cyan(text):
    return (Fore.CYAN + text + Style.RESET_ALL) if COLOR else text

def bold(text):
    return (Style.BRIGHT + text + Style.RESET_ALL) if COLOR else text


# ── DNS helpers ────────────────────────────────────────────────────────────────

def resolve_txt(name):
    """Return list of TXT record strings for a DNS name, or empty list."""
    try:
        answers = dns.resolver.resolve(name, 'TXT', lifetime=5)
        return [b.decode() if isinstance(b, bytes) else b
                for rdata in answers
                for b in rdata.strings]
    except (dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.Timeout,
            dns.exception.DNSException):
        return []


def resolve_mx(domain):
    """Return True if domain has MX records (i.e., receives email)."""
    try:
        dns.resolver.resolve(domain, 'MX', lifetime=5)
        return True
    except Exception:
        return False


# ── Individual checkers ────────────────────────────────────────────────────────

def check_dmarc(domain):
    """
    Check DMARC record.
    Returns dict with status, record, policy, pct, rua, ruf.
    """
    result = {
        "status": "MISSING",
        "record": None,
        "policy": None,
        "subdomain_policy": None,
        "pct": None,
        "rua": None,
        "ruf": None,
        "risk": "CRITICAL",
        "notes": []
    }

    records = resolve_txt(f"_dmarc.{domain}")
    dmarc_records = [r for r in records if r.startswith("v=DMARC1")]

    if not dmarc_records:
        result["notes"].append("No DMARC record found — domain is open to spoofing.")
        return result

    if len(dmarc_records) > 1:
        result["status"] = "INVALID"
        result["risk"] = "HIGH"
        result["notes"].append("Multiple DMARC records found. Only one is allowed.")
        return result

    record = dmarc_records[0]
    result["record"] = record
    result["status"] = "FOUND"

    # Parse tags
    tags = {t.split("=")[0].strip(): t.split("=", 1)[1].strip()
            for t in record.split(";") if "=" in t}

    policy = tags.get("p", "none").lower()
    result["policy"] = policy
    result["subdomain_policy"] = tags.get("sp", policy)
    result["pct"] = int(tags.get("pct", 100))
    result["rua"] = tags.get("rua")
    result["ruf"] = tags.get("ruf")

    # Risk assessment
    if policy == "reject":
        result["risk"] = "LOW"
        result["notes"].append("Policy is 'reject' — strong protection.")
    elif policy == "quarantine":
        result["risk"] = "MEDIUM"
        result["notes"].append("Policy is 'quarantine' — moderate protection. Consider upgrading to 'reject'.")
    elif policy == "none":
        result["risk"] = "HIGH"
        result["notes"].append("Policy is 'none' — monitoring only, no enforcement. Upgrade to quarantine/reject.")

    if result["pct"] < 100:
        result["notes"].append(f"pct={result['pct']} — policy only applied to {result['pct']}% of mail.")

    if not result["rua"]:
        result["notes"].append("No rua= tag — you won't receive aggregate DMARC reports.")

    return result


def check_spf(domain):
    """
    Check SPF record.
    Returns dict with status, record, mechanism_count, includes_all, risk.
    """
    result = {
        "status": "MISSING",
        "record": None,
        "mechanisms": [],
        "all_qualifier": None,
        "dns_lookup_count": 0,
        "risk": "HIGH",
        "notes": []
    }

    records = resolve_txt(domain)
    spf_records = [r for r in records if r.startswith("v=spf1")]

    if not spf_records:
        result["notes"].append("No SPF record found.")
        return result

    if len(spf_records) > 1:
        result["status"] = "INVALID"
        result["risk"] = "HIGH"
        result["notes"].append("Multiple SPF records found — this breaks SPF evaluation.")
        return result

    record = spf_records[0]
    result["status"] = "FOUND"
    result["record"] = record
    result["mechanisms"] = record.split()

    # Count DNS-lookup mechanisms (include, a, mx, ptr, exists)
    lookup_mechanisms = ["include:", "a", "mx", "ptr", "exists:"]
    count = sum(1 for m in result["mechanisms"]
                if any(m.lower().startswith(lm) for lm in lookup_mechanisms))
    result["dns_lookup_count"] = count

    if count > 10:
        result["risk"] = "HIGH"
        result["notes"].append(f"SPF exceeds 10 DNS lookup limit ({count} found) — likely to fail permerror.")
    elif count > 7:
        result["notes"].append(f"SPF has {count} DNS lookups — approaching the 10-lookup limit.")

    # Check the 'all' qualifier
    all_tag = next((m for m in result["mechanisms"] if re.match(r'^[+\-~?]?all$', m)), None)
    result["all_qualifier"] = all_tag

    if all_tag == "-all":
        result["risk"] = "LOW" if count <= 10 else result["risk"]
        result["notes"].append("Ends with '-all' (hard fail) — good.")
    elif all_tag == "~all":
        result["risk"] = "MEDIUM"
        result["notes"].append("Ends with '~all' (soft fail) — consider upgrading to '-all'.")
    elif all_tag in ("+all", "?all", None):
        result["risk"] = "HIGH"
        result["notes"].append("Missing or permissive 'all' mechanism — anyone can send as this domain.")

    return result


def check_dkim(domain, selector="google"):
    """
    Check DKIM for a given selector.
    Returns dict with status, record, key_type, risk.
    Common selectors: google, selector1, selector2, mail, default, k1
    """
    result = {
        "selector": selector,
        "status": "NOT_FOUND",
        "record": None,
        "key_type": None,
        "key_bits": None,
        "risk": "INFO",
        "notes": []
    }

    records = resolve_txt(f"{selector}._domainkey.{domain}")

    if not records:
        result["notes"].append(f"DKIM selector '{selector}' not found. Try common selectors: selector1, selector2, mail, default.")
        return result

    record = " ".join(records)
    result["status"] = "FOUND"
    result["record"] = record[:120] + "..." if len(record) > 120 else record

    # Parse key type
    tags = {t.split("=")[0].strip(): t.split("=", 1)[1].strip()
            for t in record.split(";") if "=" in t}

    result["key_type"] = tags.get("k", "rsa")

    if result["key_type"] == "rsa":
        p = tags.get("p", "")
        # Rough RSA key length estimate from base64 length
        key_bytes = len(p) * 3 // 4
        key_bits = key_bytes * 8
        result["key_bits"] = key_bits

        if key_bits < 1024:
            result["risk"] = "HIGH"
            result["notes"].append(f"RSA key appears to be ~{key_bits}-bit — too weak. Use 2048-bit minimum.")
        elif key_bits < 2048:
            result["risk"] = "MEDIUM"
            result["notes"].append(f"RSA key appears to be ~{key_bits}-bit — upgrade to 2048-bit recommended.")
        else:
            result["risk"] = "LOW"
            result["notes"].append(f"RSA key appears strong (~{key_bits}-bit).")

    return result


def check_mta_sts(domain):
    """
    Check MTA-STS policy record.
    Returns basic status dict.
    """
    result = {
        "status": "MISSING",
        "record": None,
        "risk": "INFO",
        "notes": []
    }

    records = resolve_txt(f"_mta-sts.{domain}")
    sts_records = [r for r in records if r.startswith("v=STSv1")]

    if not sts_records:
        result["notes"].append("No MTA-STS record — opportunistic TLS downgrade attacks possible.")
        return result

    result["status"] = "FOUND"
    result["record"] = sts_records[0]
    result["notes"].append("MTA-STS record present — forces TLS for inbound mail.")

    # Try fetching the policy file
    try:
        resp = requests.get(f"https://mta-sts.{domain}/.well-known/mta-sts.txt", timeout=5)
        if resp.status_code == 200 and "version: STSv1" in resp.text:
            mode_line = next((l for l in resp.text.splitlines() if l.startswith("mode:")), "")
            mode = mode_line.replace("mode:", "").strip()
            result["policy_mode"] = mode
            if mode == "enforce":
                result["risk"] = "LOW"
                result["notes"].append("MTA-STS policy mode is 'enforce' — excellent.")
            else:
                result["notes"].append(f"MTA-STS policy mode is '{mode}'. Consider upgrading to 'enforce'.")
        else:
            result["notes"].append(f"MTA-STS policy file returned HTTP {resp.status_code}.")
    except Exception:
        result["notes"].append("Could not fetch MTA-STS policy file (may be hosted issue).")

    return result


# ── Risk scoring ───────────────────────────────────────────────────────────────

RISK_SCORE = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3, "INVALID": 3, "INFO": 0}

def overall_risk(checks):
    """Derive overall domain risk from individual check results."""
    max_score = max(RISK_SCORE.get(c.get("risk", "INFO"), 0) for c in checks)
    return {0: "LOW", 1: "MEDIUM", 2: "HIGH", 3: "CRITICAL"}.get(max_score, "UNKNOWN")


# ── Domain audit orchestrator ──────────────────────────────────────────────────

def audit_domain(domain, dkim_selector="google"):
    domain = domain.strip().lower().lstrip("https://").lstrip("http://").split("/")[0]
    has_mx = resolve_mx(domain)

    dmarc = check_dmarc(domain)
    spf = check_spf(domain)
    dkim = check_dkim(domain, selector=dkim_selector)
    mta_sts = check_mta_sts(domain)

    risk = overall_risk([dmarc, spf, dkim])

    return {
        "domain": domain,
        "has_mx_records": has_mx,
        "overall_risk": risk,
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "checks": {
            "dmarc": dmarc,
            "spf": spf,
            "dkim": dkim,
            "mta_sts": mta_sts
        }
    }


# ── Pretty printer ─────────────────────────────────────────────────────────────

RISK_COLORS = {
    "LOW": green,
    "MEDIUM": yellow,
    "HIGH": red,
    "CRITICAL": red,
    "INFO": cyan
}

def risk_label(risk):
    fn = RISK_COLORS.get(risk, str)
    return fn(f"[{risk}]")


def print_report(results):
    print()
    print(bold("=" * 62))
    print(bold("  DMARC COMPLIANCE AUDIT REPORT"))
    print(bold("  Generated: " + datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")))
    print(bold("=" * 62))

    for r in results:
        domain = r["domain"]
        overall = r["overall_risk"]
        print()
        print(bold(f"  Domain: {domain}"))
        print(f"  Overall Risk: {risk_label(overall)}")
        print(f"  Has MX Records: {'Yes' if r['has_mx_records'] else 'No (domain may not send email)'}")
        print()

        checks = r["checks"]

        # DMARC
        d = checks["dmarc"]
        print(f"  {'DMARC':<10} {risk_label(d['risk']):<20} Status: {d['status']}")
        if d["policy"]:
            print(f"  {'':10} Policy: {d['policy']} | pct: {d['pct']} | rua: {d['rua'] or 'None'}")
        for note in d["notes"]:
            print(f"  {'':10} → {note}")

        # SPF
        s = checks["spf"]
        print(f"  {'SPF':<10} {risk_label(s['risk']):<20} Status: {s['status']}")
        if s["all_qualifier"]:
            print(f"  {'':10} All qualifier: {s['all_qualifier']} | DNS lookups: {s['dns_lookup_count']}")
        for note in s["notes"]:
            print(f"  {'':10} → {note}")

        # DKIM
        k = checks["dkim"]
        print(f"  {'DKIM':<10} {risk_label(k['risk']):<20} Selector: {k['selector']} | Status: {k['status']}")
        for note in k["notes"]:
            print(f"  {'':10} → {note}")

        # MTA-STS
        m = checks["mta_sts"]
        print(f"  {'MTA-STS':<10} {risk_label(m['risk']):<20} Status: {m['status']}")
        for note in m["notes"]:
            print(f"  {'':10} → {note}")

        print()
        print("  " + "-" * 58)

    # Summary table
    print()
    print(bold("  SUMMARY"))
    print(f"  {'Domain':<30} {'DMARC':<12} {'SPF':<12} {'Overall':<10}")
    print("  " + "-" * 66)
    for r in results:
        c = r["checks"]
        print(f"  {r['domain']:<30} "
              f"{r['checks']['dmarc']['risk']:<12} "
              f"{r['checks']['spf']['risk']:<12} "
              f"{r['overall_risk']:<10}")
    print()

    # Affiliate CTA (natural, non-pushy)
    print(bold("  WANT CONTINUOUS MONITORING + DMARC REPORTING?"))
    print("  EasyDMARC automates what this script does manually —")
    print("  with dashboards, alerts, and guided enforcement.")
    print("  Try it free: https://easydmarc.com  (affiliate link)")
    print()
    print(bold("=" * 62))


# ── CLI entry point ────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="DMARC Compliance Checker — audit domains for email security posture."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--domain", "-d", help="Single domain to check (e.g. example.com)")
    group.add_argument("--file", "-f", help="Text file with one domain per line")
    parser.add_argument("--dkim-selector", "-s", default="google",
                        help="DKIM selector to check (default: google). Try: selector1, selector2, mail, default, k1")
    parser.add_argument("--output", "-o", help="Save JSON report to this file path")
    parser.add_argument("--json-only", action="store_true", help="Output only raw JSON (for piping)")
    args = parser.parse_args()

    # Build domain list
    if args.domain:
        domains = [args.domain]
    else:
        try:
            with open(args.file) as f:
                domains = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        except FileNotFoundError:
            print(f"Error: file '{args.file}' not found.")
            sys.exit(1)

    if not domains:
        print("Error: no domains to check.")
        sys.exit(1)

    print(f"\nAuditing {len(domains)} domain(s)...\n")
    results = []
    for d in domains:
        print(f"  Checking {d} ...", end=" ", flush=True)
        r = audit_domain(d, dkim_selector=args.dkim_selector)
        results.append(r)
        print(risk_label(r["overall_risk"]))

    if args.json_only:
        print(json.dumps(results, indent=2))
        return

    print_report(results)

    if args.output:
        with open(args.output, "w") as f:
            json.dump(results, f, indent=2)
        print(f"  JSON report saved to: {args.output}\n")


if __name__ == "__main__":
    main()
