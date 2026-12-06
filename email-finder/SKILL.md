---
name: email-finder
description: Find and verify the work email address of a specific person at a company (CEO, founder, director, hiring manager, any employee) from their name and the company's name or website. It works out the company's email pattern (first.last@, jsmith@ and so on), generates candidates, and checks them against the company's mail server without sending any email, then reports a confidence level. Use this whenever someone wants a person's business email, wants to reach a decision-maker, asks "what's the email of the CEO of X", wants to enrich a lead list with personal work emails instead of info@ addresses, or wants to check whether an address exists or would bounce, even if they don't say "find" or "verify".
---

# Email finder

Finds a named person's work address in four steps: find the mail domain, learn the company's pattern, generate candidates, verify them. The script `scripts/email_finder.py` does the mechanical part. It is Python 3 standard library only and runs on macOS, Linux and Windows. Your job is the research around it and an honest report.

Run the script with `python3` (on Windows, `python` or `py`). Every subcommand prints JSON. Add `-v` before the subcommand to see progress.

## 1. Get the inputs

You need the person's **first and last name** and the **company's website or domain**. If you only have a company name, search the web for its official website. If you only have a role ("the CEO of Acme"), find the name first from the company's team or about page, its imprint, LinkedIn results or press coverage. Say where the name came from, because a wrong name makes everything after it wrong.

## 2. Find the mail domain

```bash
python3 scripts/email_finder.py mx --domain https://www.acme.com
```

- If `mx` is empty, the website domain doesn't receive email. Look at the addresses on the site (contact page, imprint, footer) to see which domain they really use, for example acme.com for the website but acme-group.com for email.
- `provider` gives context: Google Workspace and Microsoft 365 usually give clear answers. Security gateways such as Proofpoint or Mimecast often accept every address (catch-all), so verification can't confirm anything.

## 3. Learn the pattern (most important step)

One real address of **any** employee at the company tells you the pattern for everyone. That is far more reliable than probing all combinations, and it is the only real evidence on a catch-all domain. Look for one:

- The website: team, about, contact and press pages, and PDFs such as brochures and annual reports.
- The imprint or legal page. German, Austrian and Swiss sites must have an "Impressum", which often names a managing director and a personal address.
- A web search for `"@acme.com"`, plus press releases, conference speaker pages, job ads ("send your CV to jane.doe@…") and GitHub commits.

Generic inboxes (info@, sales@, hello@, jobs@) don't reveal the pattern, so skip them. Once you have a personal address and the name of the person it belongs to:

```bash
python3 scripts/email_finder.py infer --email jane.doe@acme.com --first Jane --last Doe
# -> {"patterns": ["first.last"]}
```

If you can't find one, carry on without a pattern. The script tries the common patterns in order.

## 4. Generate and verify

```bash
python3 scripts/email_finder.py find --first John --last Smith --domain acme.com --pattern first.last
```

Leave out `--pattern` if you don't know it. Useful options: `--max N` caps the number of candidates (default 20), `--all` keeps going after the first hit, `--method smtp|hunter|zerobounce|auto` (default `auto`).

**How verification works:** the script connects to the company's mail server on port 25. It first asks about a made-up random address to see whether the server accepts everything (catch-all). It then asks about each candidate (`RCPT TO`) and disconnects before any message is sent. Nobody receives anything. See `references/how-verification-works.md` for the details and the edge cases.

**If port 25 is blocked** (`confidence: smtp_unreachable`): most home internet connections and cloud servers (AWS, GCP, Azure) block outgoing port 25. The person can:
- run the skill from a server that allows port 25, or
- set an API key for a paid verifier and rerun. `HUNTER_API_KEY` or `ZEROBOUNCE_API_KEY` as an environment variable is picked up automatically by `--method auto`. Each check costs one credit, and the script stops at the first hit to save credits.

Never ask for the key to be pasted into the chat. Tell the person to set the environment variable themselves.

**Free public evidence (automatic).** When the mail server can't confirm an address (catch-all, port 25 blocked, greylisting), `find` checks the top candidates (5 by default, `--evidence-max`) against three free sources. These need no API key and work at home and in Claude's cloud:
- **Gravatar:** does the address have a profile picture? Only a hash of the address is sent.
- **GitHub:** is the address a verified email of a GitHub account? Commits that merely *use* an address prove nothing, because anyone can type any address into a commit. So only addresses GitHub has linked to an account count.
- **keys.openpgp.org:** has the owner published a PGP key and confirmed the address?

A hit proves the address was in real use, but it may be old if the person has changed jobs. No hit proves nothing: most executives have none of these, so expect hits mainly for tech people. To check specific addresses directly: `python3 scripts/email_finder.py evidence --email a@x.com --email b@x.com`. Turn the step off with `--no-evidence`. Unauthenticated GitHub search allows about 10 lookups a minute, and a `GITHUB_TOKEN` environment variable raises that.

Also run a web search for the exact top candidate in quotes (`"john.smith@acme.com"`). Finding it on a real page (a conference programme, a paper, a press release) is the strongest free evidence there is. The script can't do this; you can.

In a Claude cloud environment on Limited network access, add these domains to the allowlist: `gravatar.com`, `api.github.com`, `keys.openpgp.org`, `cloudflare-dns.com`, `dns.google`, and `api.hunter.io` / `api.zerobounce.net` if you use them. Direct SMTP never works from Claude's cloud. Port 25 was tested and refused even on Full network access, so cloud runs need the API route for real verification.

Don't probe the same domain over and over. Mail servers remember IPs that run many failed lookups and start refusing them, and then the method stops working for everyone on that network. One `find` per person is enough. If the result was `tempfail` (greylisting), wait 5–15 minutes before retrying.

## 5. Report

Turn the `confidence` field into plain language. Never present a guess as verified:

| confidence | What it means | What to tell the user |
|---|---|---|
| `verified` | The server accepted this address and rejected a made-up one | "Verified": safe to use |
| `catch_all_pattern` | Server accepts everything, but the pattern came from a real colleague's address | "Very likely": pattern confirmed from a real colleague's address, but the server can't confirm the mailbox exists |
| `public_evidence` | The server couldn't confirm it, but the address was found in public use (Gravatar, linked GitHub account, PGP key) | "Found in public use": name the source and any date, and say it may be outdated if they changed jobs |
| `catch_all_guess` | Server accepts everything, no known pattern | "Best guess only": the most common pattern, unconfirmed. Suggest finding a colleague's address (step 3) to firm it up |
| `not_found` | Every candidate was rejected | Not found: check nicknames (Bob/Robert), a maiden or married name, or another mail domain |
| `inconclusive` / `smtp_unreachable` | Greylisting, IP blocked, or port 25 blocked, and no public evidence | Couldn't verify: say why and give the next step. If the pattern came from a real colleague's address (step 3), you can still call it "Very likely (unverified)" |
| `no_mail_domain` | Domain has no mail servers | Find the real email domain (step 2) |

Use this layout:

```
**John Smith, CEO, Acme Ltd**
Email: john.smith@acme.com (Verified)
How: pattern first.last, learned from jane.doe@acme.com on acme.com/press; mail server (Microsoft 365) accepted it and rejected a made-up address.
Alternatives if it bounces: jsmith@acme.com, john@acme.com
```

For a list of people, give one row per person in a table or CSV with the columns name, company, email, confidence and source.

## Using it responsibly

- This is for **work addresses of people in their professional role**. Don't use it to find private or personal addresses of private individuals. If the request looks like tracking down a person rather than contacting a business, decline.
- Finding an address is legal almost everywhere, but **emailing it** may not be. In the EU (GDPR) and especially in Germany (UWG §7), cold marketing email often needs prior consent, even to business addresses. Elsewhere (US CAN-SPAM, UK PECR, Nigeria NDPA) the rules are lighter but an opt-out is still required. When the user is planning outreach, mention this in one line. Don't lecture.
- Never "verify" by sending real emails to every candidate. Bounces damage the sender's domain reputation, and on catch-all domains nothing bounces anyway.

## Files

- `scripts/email_finder.py`: the tool (`mx`, `patterns`, `infer`, `find`, `evidence`).
- `scripts/test_email_finder.py`: offline tests with a fake mail server and faked evidence sources: `cd scripts && python3 test_email_finder.py`
- `references/how-verification-works.md`: the SMTP check, catch-all, greylisting, the evidence sources and the full pattern list. Read it when a result is confusing or the user asks how it works.
