#!/usr/bin/env python3
"""
email_finder.py - guess and verify a person's work email address.

Standard library only (Python 3.8+). Works on macOS, Linux and Windows.
If the optional `dnspython` package is installed it is used for MX lookups;
otherwise DNS-over-HTTPS (Cloudflare, then Google) is used.

Subcommands (all print JSON to stdout; progress goes to stderr with -v):
  mx        Look up a domain's mail servers and guess the provider.
  patterns  List candidate addresses for a name (no network).
  infer     Work out a company's pattern from one known address + that person's name.
  find      Generate candidates and verify them (SMTP probe or a verifier API).
            If that can't confirm an address, free public evidence is checked too.
  evidence  Check addresses for free public evidence (Gravatar, GitHub, PGP).

Verification never sends an email. The SMTP probe opens a connection to the
company's mail server, asks "would you accept mail for <address>?" (RCPT TO)
and disconnects before any message content is sent.
"""

import argparse
import hashlib
import json
import os
import random
import re
import smtplib
import socket
import string
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

# --------------------------------------------------------------------------
# Patterns
# --------------------------------------------------------------------------

# Ordered so the patterns most often seen at companies come first. The order
# is a sensible default, not a measured statistic; a pattern learned from a
# real colleague's address (see `infer`) always beats it.
PATTERNS = [
    ("first.last", "{first}.{last}"),
    ("first", "{first}"),
    ("flast", "{f}{last}"),
    ("firstlast", "{first}{last}"),
    ("f.last", "{f}.{last}"),
    ("first_last", "{first}_{last}"),
    ("firstl", "{first}{l}"),
    ("first.l", "{first}.{l}"),
    ("last", "{last}"),
    ("last.first", "{last}.{first}"),
    ("lastfirst", "{last}{first}"),
    ("lastf", "{last}{f}"),
    ("last.f", "{last}.{f}"),
    ("first-last", "{first}-{last}"),
    ("last_first", "{last}_{first}"),
    ("fl", "{f}{l}"),
    ("f.l", "{f}.{l}"),
]
PATTERN_NAMES = [p[0] for p in PATTERNS]

GERMAN_TRANSLIT = str.maketrans({"ä": "ae", "ö": "oe", "ü": "ue", "Ä": "Ae", "Ö": "Oe", "Ü": "Ue", "ß": "ss"})


def _fold(s):
    """Strip accents: 'José Müller' -> 'Jose Muller'."""
    s = s.replace("ß", "ss")
    return "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c))


def _clean(s, keep_hyphen=False):
    allowed = "a-z0-9-" if keep_hyphen else "a-z0-9"
    return re.sub("[^" + allowed + "]", "", s.lower())


def name_variants(name, role):
    """Spellings of one name part, most likely first.

    role is 'first' or 'last'. For multi-part names ('Mary Ann', 'van der
    Berg', 'García López') we try the joined form, then the single part most
    often used (first part of a first name, last part of a surname), then the other.
    """
    raw = (name or "").strip()
    if not raw:
        return []
    bases = [_fold(raw)]
    german = _fold(raw.translate(GERMAN_TRANSLIT))
    if german.lower() != bases[0].lower():
        bases.append(german)

    out = []
    for b in bases:
        parts = [p for p in re.split(r"[\s\-']+", b) if _clean(p)]
        cands = [_clean(b)]
        if "-" in b:
            cands.append(_clean(b.replace(" ", ""), keep_hyphen=True))
        if len(parts) > 1:
            main, other = (parts[0], parts[-1]) if role == "first" else (parts[-1], parts[0])
            cands += [_clean(main), _clean(other)]
        for c in cands:
            if c and c not in out:
                out.append(c)
    return out


def _valid_local(local):
    return bool(local) and not re.search(r"(^[.\-_])|([.\-_]$)|([.\-_]{2,})", local)


def generate_candidates(first, last, domain, only_patterns=None, limit=None):
    """Return [{'email', 'pattern'}] ordered most-likely first."""
    fv, lv = name_variants(first, "first"), name_variants(last, "last")
    if not fv:
        raise ValueError("first name is required")
    pats = [p for p in PATTERNS if not only_patterns or p[0] in only_patterns]
    if not lv:  # single-name person: only patterns that don't need a surname
        pats = [p for p in pats if "{last}" not in p[1] and "{l}" not in p[1]]
        lv = [""]

    combos = [(fv[0], lv[0])] + [(f, l) for f in fv for l in lv if (f, l) != (fv[0], lv[0])]
    seen, out = set(), []
    for f, l in combos:
        for pname, tpl in pats:
            local = tpl.format(first=f, last=l, f=f[:1], l=l[:1])
            if not _valid_local(local):
                continue
            email = f"{local}@{domain}"
            if email not in seen:
                seen.add(email)
                out.append({"email": email, "pattern": pname})
    return out[:limit] if limit else out


def infer_pattern(email, first, last):
    """Which pattern(s) produce this known address from this person's name?"""
    local = email.split("@", 1)[0].lower()
    matches = []
    for c in generate_candidates(first, last, "x"):
        if c["email"].split("@", 1)[0] == local and c["pattern"] not in matches:
            matches.append(c["pattern"])
    return matches


# --------------------------------------------------------------------------
# DNS
# --------------------------------------------------------------------------

DOH_ENDPOINTS = [
    "https://cloudflare-dns.com/dns-query?name={name}&type=MX",
    "https://dns.google/resolve?name={name}&type=MX",
]

PROVIDERS = [
    ("gmail-smtp-in", "Gmail (personal addresses, not a company domain)"),
    ("google.com", "Google Workspace"),
    ("googlemail.com", "Google Workspace"),
    ("protection.outlook.com", "Microsoft 365"),
    ("outlook.com", "Microsoft 365"),
    ("pphosted.com", "Proofpoint (security gateway)"),
    ("ppe-hosted.com", "Proofpoint (security gateway)"),
    ("mimecast", "Mimecast (security gateway)"),
    ("barracudanetworks.com", "Barracuda (security gateway)"),
    ("messagelabs.com", "Broadcom/Symantec (security gateway)"),
    ("iphmx.com", "Cisco Secure Email (security gateway)"),
    ("zoho", "Zoho Mail"),
    ("secureserver.net", "GoDaddy"),
    ("ionos", "IONOS"),
    ("kundenserver.de", "IONOS"),
    ("one.com", "one.com"),
    ("yandex", "Yandex"),
]


def normalize_domain(value):
    """Accept 'https://www.acme.com/about', 'acme.com', 'jane@acme.com' -> 'acme.com'."""
    v = value.strip().lower()
    if "@" in v and "/" not in v:
        v = v.split("@", 1)[1]
    if "://" not in v:
        v = "http://" + v
    host = urllib.parse.urlparse(v).hostname or ""
    if host.startswith("www."):
        host = host[4:]
    if not re.fullmatch(r"[a-z0-9.\-]+\.[a-z0-9\-]{2,}", host):
        raise ValueError(f"not a valid domain: {value!r}")
    return host


def mx_lookup(domain):
    """Return sorted [(preference, host)]. [] means the domain takes no mail."""
    try:
        import dns.resolver  # optional

        try:
            ans = dns.resolver.resolve(domain, "MX", lifetime=10)
            recs = sorted((r.preference, str(r.exchange).rstrip(".")) for r in ans)
            return _finish_mx(domain, recs)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            return _finish_mx(domain, [])
    except ImportError:
        pass
    except Exception:
        pass  # fall through to DoH

    last_err = None
    for url in DOH_ENDPOINTS:
        try:
            req = urllib.request.Request(
                url.format(name=urllib.parse.quote(domain)),
                headers={"accept": "application/dns-json", "user-agent": "email-finder-skill"},
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                data = json.load(r)
            recs = []
            for a in data.get("Answer", []) or []:
                if a.get("type") == 15:
                    pref, host = a["data"].split(None, 1)
                    recs.append((int(pref), host.rstrip(".")))
            return _finish_mx(domain, sorted(recs))
        except Exception as e:  # try the next resolver
            last_err = e
    raise RuntimeError(f"DNS lookup failed for {domain}: {last_err}")


def _finish_mx(domain, recs):
    # Null MX (RFC 7505): "0 ." means the domain explicitly accepts no mail.
    if recs == [(0, "")] or recs == [(0, ".")]:
        return []
    if recs:
        return recs
    # No MX at all: RFC 5321 says fall back to the domain's own address record.
    try:
        socket.getaddrinfo(domain, 25)
        return [(0, domain)]
    except socket.gaierror:
        return []


def guess_provider(mx_hosts):
    for host in mx_hosts:
        for needle, name in PROVIDERS:
            if needle in host.lower():
                return name
    return "unknown / self-hosted"


# --------------------------------------------------------------------------
# SMTP probe
# --------------------------------------------------------------------------

BLOCK_WORDS = ("spamhaus", "blocklist", "blacklist", "listed", "reputation", "rbl", "banned",
               "blocked", "not allowed to send", "client host rejected", "too many", "rate limit")


class SmtpUnreachable(Exception):
    pass


class SmtpProber:
    """One SMTP session per domain; RCPT TO for each address; never sends DATA."""

    def __init__(self, mx_hosts, helo, mail_from, timeout, delay, log):
        self.mx_hosts, self.helo, self.mail_from = mx_hosts, helo, mail_from
        self.timeout, self.delay, self.log = timeout, delay, log
        self.smtp, self.host, self.errors = None, None, []

    def _connect(self):
        for host in self.mx_hosts[:3]:
            try:
                self.log(f"connecting to {host}:25 ...")
                s = smtplib.SMTP(timeout=self.timeout)
                s.connect(host, 25)
                code, _ = s.ehlo(self.helo)
                if code != 250:
                    s.helo(self.helo)
                code, msg = s.mail(self.mail_from)
                if code != 250:
                    self.errors.append(f"{host}: MAIL FROM refused {code} {msg.decode(errors='replace')}")
                    s.close()
                    continue
                self.smtp, self.host = s, host
                return
            except (OSError, smtplib.SMTPException) as e:
                self.errors.append(f"{host}: {type(e).__name__}: {e}")
        raise SmtpUnreachable("; ".join(self.errors) or "no mail servers")

    def check(self, address):
        for attempt in (1, 2):
            if self.smtp is None:
                self._connect()
            try:
                code, msg = self.smtp.rcpt(address)
                time.sleep(self.delay)
                return classify_rcpt(code, msg.decode(errors="replace"))
            except smtplib.SMTPServerDisconnected:
                self.smtp = None  # server hung up (some limit RCPTs per session) - reconnect once
                if attempt == 2:
                    return {"status": "unknown", "code": None, "message": "server disconnected"}

    def close(self):
        if self.smtp is not None:
            try:
                self.smtp.quit()
            except Exception:
                pass
            self.smtp = None


def classify_rcpt(code, message):
    low = message.lower()
    if code in (250, 251):
        status = "accepted"
    elif 400 <= code < 500:
        status = "tempfail"  # greylisting or rate limiting - retry in a few minutes
    elif any(w in low for w in BLOCK_WORDS):
        status = "blocked"  # the server is refusing *us*, not the address
    elif 500 <= code < 600:
        status = "rejected"
    else:
        status = "unknown"
    return {"status": status, "code": code, "message": message.strip()[:200]}


# --------------------------------------------------------------------------
# Verifier APIs (optional, for networks where port 25 is blocked)
# --------------------------------------------------------------------------

API_ENV = {"hunter": "HUNTER_API_KEY", "zerobounce": "ZEROBOUNCE_API_KEY"}


def api_check(provider, key, address):
    q = urllib.parse.quote(address)
    k = urllib.parse.quote(key)
    if provider == "hunter":
        url = f"https://api.hunter.io/v2/email-verifier?email={q}&api_key={k}"
        mapping = {"valid": "accepted", "invalid": "rejected", "accept_all": "catch_all"}
    elif provider == "zerobounce":
        url = f"https://api.zerobounce.net/v2/validate?api_key={k}&email={q}&ip_address="
        mapping = {"valid": "accepted", "invalid": "rejected", "catch-all": "catch_all"}
    else:
        raise ValueError(provider)
    req = urllib.request.Request(url, headers={"user-agent": "email-finder-skill"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            data = json.load(r)
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")[:200]
        return {"status": "unknown", "code": e.code, "message": f"API error: {body}"}
    raw = (data.get("data") or {}).get("status") if provider == "hunter" else data.get("status")
    return {"status": mapping.get(raw, "unknown"), "code": None, "message": f"{provider}: {raw}"}


# --------------------------------------------------------------------------
# Free public evidence (HTTPS only, no API keys, works where port 25 is blocked)
# --------------------------------------------------------------------------
# These only give a POSITIVE signal: a hit proves the address was used in
# public at some point; no hit proves nothing. A hit can be stale (the person
# may have left), so report the date where the source has one.

def _http_get(url, headers=None, timeout=15):
    hdrs = {"user-agent": "email-finder-skill"}
    hdrs.update(headers or {})
    req = urllib.request.Request(url, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def gravatar_check(email):
    """Gravatar answers 404 for addresses without a profile picture when d=404.
    Only a SHA-256 hash of the address is sent, not the address itself."""
    h = hashlib.sha256(email.strip().lower().encode()).hexdigest()
    status, _ = _http_get(f"https://gravatar.com/avatar/{h}?d=404&s=1")
    if status == 200:
        return {"found": True, "detail": "has a Gravatar profile picture",
                "url": f"https://gravatar.com/{h}"}
    if status == 404:
        return {"found": False}
    return {"found": None, "detail": f"HTTP {status}"}


def github_check(email):
    """Is this address linked to a GitHub account?

    Anyone can type any address into a commit, so commits alone prove nothing.
    GitHub links a commit to an account only when the address is a verified
    email of that account, so we count only linked commits. Unauthenticated
    search allows about 10 requests a minute; set GITHUB_TOKEN to raise that."""
    q = urllib.parse.quote(f"author-email:{email}")
    headers = {"accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["authorization"] = f"Bearer {token}"
    status, body = _http_get(
        f"https://api.github.com/search/commits?q={q}&sort=author-date&order=desc&per_page=20", headers)
    if status in (403, 429):
        return {"found": None, "detail": "GitHub rate limit hit (set GITHUB_TOKEN to raise it)"}
    if status != 200:
        return {"found": None, "detail": f"HTTP {status}"}
    data = json.loads(body)
    items = data.get("items") or []
    linked = [i for i in items if (i.get("author") or {}).get("login")]
    if not linked:
        if items:
            return {"found": False, "detail": "commits use this address but it is not linked to any "
                                              "GitHub account, so they prove nothing"}
        return {"found": False}
    today = time.strftime("%Y-%m-%d")
    dates = sorted(d for d in (((i.get("commit") or {}).get("author") or {}).get("date", "")[:10]
                               for i in linked) if d and d <= today)
    login = linked[0]["author"]["login"]
    seen = f", latest commit dated {dates[-1]}" if dates else ""
    return {"found": True, "login": login, "last_seen": dates[-1] if dates else None,
            "url": f"https://github.com/{login}",
            "detail": f"verified email of GitHub user {login}{seen}"}


def pgp_check(email):
    """keys.openpgp.org only publishes keys whose owner confirmed the address."""
    status, _ = _http_get("https://keys.openpgp.org/vks/v1/by-email/" + urllib.parse.quote(email))
    if status == 200:
        return {"found": True, "detail": "owner-confirmed PGP key on keys.openpgp.org"}
    if status == 404:
        return {"found": False}
    return {"found": None, "detail": f"HTTP {status}"}


EVIDENCE_SOURCES = [("gravatar", gravatar_check), ("github", github_check), ("pgp", pgp_check)]


def gather_evidence(email):
    sources = {}
    for name, fn in EVIDENCE_SOURCES:
        try:
            sources[name] = fn(email)
        except Exception as e:  # network error: unknown, not "not found"
            sources[name] = {"found": None, "detail": f"{type(e).__name__}: {e}"}
    return {"email": email, "found_in": [n for n, r in sources.items() if r.get("found")],
            "sources": sources}


def add_evidence(report, candidates, max_check, log):
    """For results the mail server couldn't confirm, look for public evidence."""
    if report.get("confidence") in ("verified", "not_found", "no_mail_domain"):
        return report
    hits, checked = [], 0
    for c in candidates[:max_check]:
        ev = gather_evidence(c["email"])
        checked += 1
        log(f"evidence {c['email']}: {ev['found_in'] or 'none'}")
        if ev["found_in"]:
            hits.append({**c, **ev})
    report["evidence_checked"] = checked
    report["evidence"] = hits
    if hits:
        best = hits[0]
        report["best"] = best["email"]
        report["confidence"] = "public_evidence"
        details = "; ".join(best["sources"][n]["detail"] for n in best["found_in"])
        report["notes"].append(f"Not confirmed by the mail server, but {best['email']} was found in "
                               f"public use: {details}. It may be outdated if the person changed jobs.")
        if len(hits) > 1:
            report["notes"].append("More than one candidate has public evidence: "
                                   + ", ".join(h["email"] for h in hits))
    return report


# --------------------------------------------------------------------------
# find
# --------------------------------------------------------------------------

def find(args, log):
    report = _find_core(args, log)
    if getattr(args, "evidence", True) and "domain" in report:
        cands = generate_candidates(args.first, args.last, report["domain"],
                                    report.get("pattern_hint"), args.max)
        add_evidence(report, cands, args.evidence_max, log)
    return report


def _find_core(args, log):
    domain = normalize_domain(args.domain)
    only = [p.strip() for p in args.pattern.split(",")] if args.pattern else None
    bad = [p for p in (only or []) if p not in PATTERN_NAMES]
    if bad:
        raise ValueError(f"unknown pattern(s) {bad}; choose from {PATTERN_NAMES}")

    candidates = generate_candidates(args.first, args.last, domain, only, args.max)
    report = {"name": f"{args.first} {args.last}".strip(), "domain": domain, "pattern_hint": only,
              "mx": [], "provider": None, "method": None, "catch_all": None,
              "checked": [], "best": None, "confidence": None, "notes": []}

    mx = mx_lookup(domain)
    report["mx"] = [h for _, h in mx]
    if not mx:
        report["confidence"] = "no_mail_domain"
        report["notes"].append("Domain has no mail servers. The company probably uses a different domain for email.")
        return report
    report["provider"] = guess_provider(report["mx"])

    method = args.method
    api_key = None
    if method in API_ENV:
        api_key = os.environ.get(API_ENV[method])
        if not api_key:
            raise ValueError(f"--method {method} needs the {API_ENV[method]} environment variable")

    control = "zz" + "".join(random.choices(string.ascii_lowercase + string.digits, k=14)) + "@" + domain
    prober = None

    if method in ("auto", "smtp"):
        prober = SmtpProber(report["mx"], args.helo, args.mail_from, args.timeout, args.delay, log)
        try:
            ctrl = prober.check(control)
            report["method"] = f"smtp via {prober.host}"
        except SmtpUnreachable as e:
            prober = None
            report["notes"].append(f"Could not open an SMTP session: {e}")
            fallback = next((p for p, env in API_ENV.items() if os.environ.get(env)), None)
            if method == "auto" and fallback:
                method, api_key = fallback, os.environ[API_ENV[fallback]]
                report["notes"].append(f"Falling back to the {fallback} API.")
            else:
                report["confidence"] = "smtp_unreachable"
                report["notes"].append(
                    "Outbound port 25 is probably blocked on this network (most home ISPs and cloud "
                    "providers block it). Run from a server that allows port 25, or set HUNTER_API_KEY "
                    "or ZEROBOUNCE_API_KEY and use --method hunter / zerobounce.")
                report["candidates_unverified"] = [c["email"] for c in candidates]
                return report

    check = prober.check if prober else (lambda a: api_check(method, api_key, a))
    if prober is None:
        report["method"] = f"{method} api"
        ctrl = None  # the APIs do their own catch-all detection

    try:
        if ctrl is not None:
            log(f"control {control}: {ctrl['status']} {ctrl['code']}")
            report["control_probe"] = ctrl
            if ctrl["status"] == "accepted":
                report["catch_all"] = True
            elif ctrl["status"] == "rejected":
                report["catch_all"] = False
            else:
                report["confidence"] = "inconclusive"
                report["notes"].append(f"Server did not give a clear answer for a made-up address "
                                       f"({ctrl['status']}: {ctrl['message']}).")
                if ctrl["status"] == "tempfail":
                    report["notes"].append("Looks like greylisting or rate limiting. Retry in 5-15 minutes.")
                if ctrl["status"] == "blocked":
                    report["notes"].append("The server is refusing this machine's IP. Use another network or an API.")
                report["candidates_unverified"] = [c["email"] for c in candidates]
                return report

        if report["catch_all"]:
            report["best"] = candidates[0]["email"]
            report["confidence"] = "catch_all_pattern" if only else "catch_all_guess"
            report["notes"].append("Domain accepts every address, so the server cannot confirm which one is real.")
            report["candidates_unverified"] = [c["email"] for c in candidates]
            return report

        for c in candidates:
            try:
                res = check(c["email"])
            except SmtpUnreachable as e:
                report["confidence"] = "inconclusive"
                report["notes"].append(f"Lost the SMTP connection and could not reconnect: {e}")
                return report
            log(f"{c['email']}: {res['status']} {res['code'] or ''}")
            report["checked"].append({**c, **res})
            if res["status"] == "catch_all":  # API told us the domain is catch-all
                report["catch_all"] = True
                report["best"] = candidates[0]["email"]
                report["confidence"] = "catch_all_pattern" if only else "catch_all_guess"
                report["candidates_unverified"] = [x["email"] for x in candidates]
                return report
            if res["status"] == "accepted":
                report["catch_all"] = False if report["catch_all"] is None else report["catch_all"]
                report["best"] = c["email"]
                report["confidence"] = "verified"
                if not args.all:
                    return report
            if res["status"] in ("blocked",):
                report["confidence"] = "inconclusive"
                report["notes"].append(f"Server started refusing us mid-run: {res['message']}")
                return report
    finally:
        if prober:
            prober.close()

    if report["best"] is None:
        statuses = {x["status"] for x in report["checked"]}
        if statuses == {"rejected"}:
            report["confidence"] = "not_found"
            report["notes"].append("Every candidate was rejected. Check the spelling of the name, a nickname, "
                                   "or whether the company uses another mail domain.")
        else:
            report["confidence"] = "inconclusive"
            report["notes"].append(f"Mixed or unclear answers: {sorted(statuses)}. Retry later.")
    return report


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-v", "--verbose", action="store_true", help="progress to stderr")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("mx", help="mail servers + provider for a domain")
    p.add_argument("--domain", required=True, help="domain, URL or an address at the domain")

    p = sub.add_parser("patterns", help="list candidate addresses, no network")
    p.add_argument("--first", required=True)
    p.add_argument("--last", default="")
    p.add_argument("--domain", required=True)
    p.add_argument("--pattern", help="comma-separated pattern names to restrict to")

    p = sub.add_parser("infer", help="learn the pattern from one known address")
    p.add_argument("--email", required=True, help="a real address of someone at the company")
    p.add_argument("--first", required=True, help="that person's first name")
    p.add_argument("--last", default="", help="that person's last name")

    p = sub.add_parser("find", help="generate and verify candidates")
    p.add_argument("--first", required=True)
    p.add_argument("--last", default="")
    p.add_argument("--domain", required=True, help="domain, URL or an address at the domain")
    p.add_argument("--pattern", help="known pattern(s) from `infer`, comma-separated")
    p.add_argument("--method", choices=["auto", "smtp", "hunter", "zerobounce"], default="auto")
    p.add_argument("--max", type=int, default=20, help="max candidates to probe (default 20)")
    p.add_argument("--all", action="store_true", help="keep checking after the first accepted address")
    p.add_argument("--delay", type=float, default=1.0, help="seconds between probes (default 1)")
    p.add_argument("--timeout", type=float, default=15.0, help="SMTP timeout seconds (default 15)")
    p.add_argument("--helo", default=socket.getfqdn() or "localhost", help="name sent in EHLO")
    p.add_argument("--mail-from", default="", help="envelope sender; empty = null sender <>")
    p.add_argument("--no-evidence", dest="evidence", action="store_false",
                   help="skip the free public-evidence check")
    p.add_argument("--evidence-max", type=int, default=5,
                   help="candidates to check for public evidence (default 5)")

    p = sub.add_parser("evidence", help="free public evidence for specific addresses")
    p.add_argument("--email", action="append", required=True, help="repeatable")

    args = ap.parse_args(argv)
    log = (lambda m: print(m, file=sys.stderr)) if args.verbose else (lambda m: None)

    try:
        if args.cmd == "mx":
            d = normalize_domain(args.domain)
            mx = mx_lookup(d)
            out = {"domain": d, "mx": [{"preference": p_, "host": h} for p_, h in mx],
                   "provider": guess_provider([h for _, h in mx]) if mx else None}
        elif args.cmd == "patterns":
            d = normalize_domain(args.domain)
            only = [x.strip() for x in args.pattern.split(",")] if args.pattern else None
            out = {"domain": d, "candidates": generate_candidates(args.first, args.last, d, only)}
        elif args.cmd == "infer":
            m = infer_pattern(args.email, args.first, args.last)
            out = {"email": args.email, "domain": normalize_domain(args.email), "patterns": m,
                   "note": None if m else "No standard pattern matched. Check the name spelling, or the "
                                         "address may be a nickname/role address."}
        elif args.cmd == "evidence":
            out = {"results": [gather_evidence(e.strip()) for e in args.email]}
        else:
            out = find(args, log)
    except (ValueError, RuntimeError) as e:
        print(json.dumps({"error": str(e)}), file=sys.stdout)
        return 2
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
