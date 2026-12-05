# How email verification works

## The SMTP check

When one mail server delivers to another, they exchange a few text commands before any message is sent:

```
S: 220 mx.acme.com ESMTP
C: EHLO probe.example.net
S: 250 mx.acme.com
C: MAIL FROM:<>
S: 250 OK
C: RCPT TO:<zz8f3k2m9q1x7w4p@acme.com>   <- made-up address (control)
S: 550 5.1.1 User unknown                <- good: the server rejects unknown users
C: RCPT TO:<john.smith@acme.com>
S: 250 2.1.5 OK                          <- the mailbox exists
C: QUIT                                  <- disconnect before DATA, so nothing is sent
```

The answer for the made-up address is what makes the result meaningful:

| Control (made-up) | Candidate | Conclusion |
|---|---|---|
| rejected (5xx) | accepted (250) | **Verified** |
| rejected (5xx) | all rejected | **Not found** |
| accepted (250) | anything | **Catch-all**: the server accepts everything, so it can't confirm anything |
| 4xx | – | **Greylisting / rate limit**: retry in 5–15 minutes |
| 5xx mentioning Spamhaus / blocked / reputation | – | The server is refusing *our IP*, not the address |

## Why it sometimes can't work

- **Port 25 blocked.** Most home internet providers and the big clouds (AWS, Google Cloud, Azure) block outgoing port 25 to fight spam. The script detects this (`smtp_unreachable`). Fix it by running from a VPS that allows port 25 (some providers unblock it on request), or by using a verifier API.
- **Catch-all domains.** Common behind security gateways (Proofpoint, Mimecast, Barracuda) and on some self-hosted servers. Only a pattern learned from a real colleague's address gives real confidence here.
- **IP reputation.** Many failed lookups from one IP gets it refused or blocklisted. Keep volume low, use the default 1-second delay, and ideally give the probing server a proper hostname with matching reverse DNS (pass it with `--helo`).
- **Microsoft 365.** Usually rejects unknown recipients at `RCPT` ("550 5.4.1 Recipient address rejected: Access denied"). The script compares against the control probe, so this still reads correctly. Some tenants behave differently, though.

## Verifier APIs

Hunter (`HUNTER_API_KEY`) and ZeroBounce (`ZEROBOUNCE_API_KEY`) run the same check from servers that are allowed to use port 25 and have a good reputation, and they do their own catch-all detection. Their answers map to `accepted`, `rejected`, `catch_all` or `unknown`. Each candidate costs a credit, so pass `--pattern` when you know it.

## Patterns the script tries (in order)

`first.last`, `first`, `flast`, `firstlast`, `f.last`, `first_last`, `firstl`, `first.l`, `last`, `last.first`, `lastfirst`, `lastf`, `last.f`, `first-last`, `last_first`, `fl`, `f.l`

Each pattern is tried with name variants: accents stripped (José → jose), German transliteration (Müller → mueller as well as muller), multi-part names joined and split (van der Berg → vanderberg, berg). The order is a sensible default, not a measured statistic. A pattern learned with `infer` overrides it.
