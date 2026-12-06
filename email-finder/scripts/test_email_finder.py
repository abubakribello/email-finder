"""Offline tests: pattern generation, inference, and the SMTP probe logic
against a tiny fake mail server on localhost. Run: python3 test_email_finder.py"""

import argparse
import hashlib
import json
import socket
import threading
import unittest
from unittest import mock

import email_finder as ef


class FakeSMTP(threading.Thread):
    """Answers RCPT TO from a dict: address -> (code, text). Unknown -> default."""

    def __init__(self, answers, default=(550, "5.1.1 User unknown")):
        super().__init__(daemon=True)
        self.answers, self.default = answers, default
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.rcpts = []

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            f = conn.makefile("rwb")
            f.write(b"220 fake ESMTP\r\n"); f.flush()
            for line in f:
                cmd = line.decode().strip()
                up = cmd.upper()
                if up.startswith(("EHLO", "HELO")):
                    f.write(b"250 fake\r\n")
                elif up.startswith("MAIL FROM"):
                    f.write(b"250 2.1.0 OK\r\n")
                elif up.startswith("RCPT TO"):
                    addr = cmd[cmd.index("<") + 1:cmd.index(">")]
                    self.rcpts.append(addr)
                    code, text = self.answers.get(addr, self.default)
                    f.write(f"{code} {text}\r\n".encode())
                elif up.startswith("QUIT"):
                    f.write(b"221 bye\r\n"); f.flush()
                    break
                else:
                    f.write(b"502 no\r\n")
                f.flush()
            conn.close()


def run_find(server, **kw):
    args = argparse.Namespace(first="John", last="Smith", domain="acme.test", pattern=None,
                              method="smtp", max=20, all=False, delay=0, timeout=5,
                              helo="test.local", mail_from="",
                              evidence=False, evidence_max=5)
    for k, v in kw.items():
        setattr(args, k, v)
    real_connect = ef.smtplib.SMTP.connect
    with mock.patch.object(ef, "mx_lookup", return_value=[(0, "127.0.0.1")]), \
         mock.patch.object(ef.smtplib.SMTP, "connect",
                           lambda self, host, port=0, source_address=None: real_connect(self, host, server.port)):
        return ef.find(args, lambda m: None)


class Patterns(unittest.TestCase):
    def test_common_patterns(self):
        emails = [c["email"] for c in ef.generate_candidates("John", "Smith", "acme.com")]
        for e in ["john.smith@acme.com", "john@acme.com", "jsmith@acme.com", "j.smith@acme.com",
                  "johnsmith@acme.com", "smith@acme.com", "smithj@acme.com"]:
            self.assertIn(e, emails)
        self.assertEqual(emails[0], "john.smith@acme.com")
        self.assertEqual(len(emails), len(set(emails)))

    def test_german_and_accents(self):
        emails = [c["email"] for c in ef.generate_candidates("Jürgen", "Groß", "x.de")]
        self.assertIn("jurgen.gross@x.de", emails)
        self.assertIn("juergen.gross@x.de", emails)
        emails = [c["email"] for c in ef.generate_candidates("José", "García López", "x.es")]
        self.assertIn("jose.garcialopez@x.es", emails)
        self.assertIn("jose.garcia@x.es", emails)

    def test_restrict_and_single_name(self):
        c = ef.generate_candidates("John", "Smith", "a.com", only_patterns=["flast"])
        self.assertEqual(c[0]["email"], "jsmith@a.com")
        self.assertTrue(all(x["pattern"] == "flast" for x in c))
        c = ef.generate_candidates("Cher", "", "a.com")
        self.assertEqual([x["email"] for x in c], ["cher@a.com"])

    def test_infer(self):
        self.assertEqual(ef.infer_pattern("j.smith@a.com", "John", "Smith"), ["f.last"])
        self.assertEqual(ef.infer_pattern("JSmith@a.com", "John", "Smith"), ["flast"])
        self.assertEqual(ef.infer_pattern("info@a.com", "John", "Smith"), [])

    def test_normalize_domain(self):
        self.assertEqual(ef.normalize_domain("https://www.Acme.com/about?x=1"), "acme.com")
        self.assertEqual(ef.normalize_domain("jane@acme.co.uk"), "acme.co.uk")
        with self.assertRaises(ValueError):
            ef.normalize_domain("not a domain")


class Probe(unittest.TestCase):
    def test_verified(self):
        srv = FakeSMTP({"jsmith@acme.test": (250, "2.1.5 OK")}); srv.start()
        r = run_find(srv)
        self.assertEqual(r["confidence"], "verified")
        self.assertEqual(r["best"], "jsmith@acme.test")
        self.assertFalse(r["catch_all"])
        self.assertNotIn("j.smith@acme.test", srv.rcpts)  # stopped after the hit

    def test_catch_all(self):
        srv = FakeSMTP({}, default=(250, "OK")); srv.start()
        r = run_find(srv)
        self.assertTrue(r["catch_all"])
        self.assertEqual(r["confidence"], "catch_all_guess")
        self.assertEqual(len(srv.rcpts), 1)  # only the control probe

    def test_catch_all_with_known_pattern(self):
        srv = FakeSMTP({}, default=(250, "OK")); srv.start()
        r = run_find(srv, pattern="f.last")
        self.assertEqual(r["confidence"], "catch_all_pattern")
        self.assertEqual(r["best"], "j.smith@acme.test")

    def test_not_found(self):
        srv = FakeSMTP({}); srv.start()
        r = run_find(srv, max=5)
        self.assertEqual(r["confidence"], "not_found")
        self.assertEqual(len(r["checked"]), 5)

    def test_greylisted(self):
        srv = FakeSMTP({}, default=(451, "4.7.1 Greylisted, try later")); srv.start()
        r = run_find(srv)
        self.assertEqual(r["confidence"], "inconclusive")

    def test_blocked_ip(self):
        srv = FakeSMTP({}, default=(554, "5.7.1 Client host blocked using Spamhaus")); srv.start()
        r = run_find(srv)
        self.assertEqual(r["confidence"], "inconclusive")


def closed_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    return port


def fake_http(gravatar_hits=(), github_hits=(), pgp_hits=(), error=False):
    """Stand-in for _http_get: answers like the real services would."""
    g = {hashlib.sha256(e.encode()).hexdigest(): e for e in gravatar_hits}

    def get(url, headers=None, timeout=15):
        if error:
            raise OSError("network down")
        if "gravatar.com/avatar/" in url:
            h = url.split("/avatar/")[1].split("?")[0]
            return (200, b"img") if h in g else (404, b"")
        if "api.github.com/search/commits" in url:
            email = ef.urllib.parse.unquote(url.split("q=")[1].split("&")[0]).split(":", 1)[1]
            if email in github_hits:
                body = {"total_count": 2, "items": [
                    {"author": None, "commit": {"author": {"date": "2099-12-31T00:00:00Z"}}},  # spoofed
                    {"author": {"login": "jsmith-dev"}, "commit": {"author": {"date": "2025-04-01T10:00:00Z"}}}]}
            elif email == "spoofed@acme.test":
                body = {"total_count": 1, "items": [{"author": None, "commit": {"author": {"date": "2024-01-01"}}}]}
            else:
                body = {"total_count": 0, "items": []}
            return 200, json.dumps(body).encode()
        if "keys.openpgp.org" in url:
            email = ef.urllib.parse.unquote(url.rsplit("/", 1)[1])
            return (200, b"key") if email in pgp_hits else (404, b"")
        raise AssertionError(url)
    return get


class Evidence(unittest.TestCase):
    def test_catch_all_upgraded_by_gravatar(self):
        srv = FakeSMTP({}, default=(250, "OK")); srv.start()
        with mock.patch.object(ef, "_http_get", fake_http(gravatar_hits=["jsmith@acme.test"])):
            r = run_find(srv, evidence=True)
        self.assertEqual(r["confidence"], "public_evidence")
        self.assertEqual(r["best"], "jsmith@acme.test")
        self.assertEqual(r["evidence_checked"], 5)

    def test_unreachable_upgraded_by_github(self):
        args = argparse.Namespace(first="John", last="Smith", domain="acme.test", pattern=None,
                                  method="smtp", max=20, all=False, delay=0, timeout=2,
                                  helo="t", mail_from="", evidence=True, evidence_max=5)
        port = closed_port()
        real_connect = ef.smtplib.SMTP.connect
        with mock.patch.object(ef, "mx_lookup", return_value=[(0, "127.0.0.1")]), \
             mock.patch.object(ef.smtplib.SMTP, "connect",
                               lambda self, host, p=0, source_address=None: real_connect(self, host, port)), \
             mock.patch.object(ef, "_http_get", fake_http(github_hits=["j.smith@acme.test"])):
            r = ef.find(args, lambda m: None)
        self.assertEqual(r["confidence"], "public_evidence")
        self.assertEqual(r["best"], "j.smith@acme.test")
        self.assertIn("2025-04-01", r["notes"][-1])
        self.assertIn("jsmith-dev", r["notes"][-1])
        self.assertNotIn("2099", r["notes"][-1])

    def test_no_hits_keeps_confidence(self):
        srv = FakeSMTP({}, default=(250, "OK")); srv.start()
        with mock.patch.object(ef, "_http_get", fake_http()):
            r = run_find(srv, evidence=True)
        self.assertEqual(r["confidence"], "catch_all_guess")
        self.assertEqual(r["evidence"], [])

    def test_network_error_is_unknown_not_missing(self):
        with mock.patch.object(ef, "_http_get", fake_http(error=True)):
            ev = ef.gather_evidence("a@b.test")
        self.assertEqual(ev["found_in"], [])
        self.assertTrue(all(v["found"] is None for v in ev["sources"].values()))

    def test_verified_skips_evidence(self):
        srv = FakeSMTP({"jsmith@acme.test": (250, "OK")}); srv.start()
        with mock.patch.object(ef, "_http_get", side_effect=AssertionError("should not be called")):
            r = run_find(srv, evidence=True)
        self.assertEqual(r["confidence"], "verified")
        self.assertNotIn("evidence", r)

    def test_github_unlinked_commits_ignored(self):
        with mock.patch.object(ef, "_http_get", fake_http()):
            ev = ef.gather_evidence("spoofed@acme.test")
        self.assertEqual(ev["found_in"], [])
        self.assertIn("not linked", ev["sources"]["github"]["detail"])

    def test_pgp_hit(self):
        with mock.patch.object(ef, "_http_get", fake_http(pgp_hits=["a@b.test"])):
            ev = ef.gather_evidence("a@b.test")
        self.assertEqual(ev["found_in"], ["pgp"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
