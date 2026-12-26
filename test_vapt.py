"""Self-check: failed scans must not look clean, false alarms must be
labelled, and the model picker works.
Run: python test_vapt.py   (needs no nuclei and no model)"""
import html
import http.server
import json
import os
import pathlib
import tempfile
import threading

import re
import vapt
from urllib.parse import parse_qsl, urlsplit
ORIG_RUN_NUCLEI = vapt.run_nuclei
from owasp import BY_CWE, TOP10, categories


def stats(percent, errors, requests):
    return "noise\n" + json.dumps(
        {"percent": str(percent), "errors": str(errors), "requests": str(requests)}) + "\n"


def refuses(choice):
    try:
        vapt.pick_model(choice)
    except SystemExit:
        return True
    return False


if __name__ == "__main__":
    # numbers measured from real nuclei 3.11.1 runs
    assert vapt.coverage_error(stats(98, 2240, 19029)) is None      # healthy full scan
    assert vapt.coverage_error(stats(100, 18, 556)) is None         # healthy small scan
    assert "0% of checks" in vapt.coverage_error(stats(0, 100, 96))  # never resolved the host
    assert vapt.coverage_error(stats(38, 119, 211))                 # gave up partway
    assert vapt.coverage_error(stats(100, 831, 556))                # site died partway
    assert "no statistics" in vapt.coverage_error("")

    # 'localhost' becomes an address nuclei can use; other hosts are left alone
    srv = http.server.HTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.RequestHandlerClass.log_message = lambda *a: None
    port = srv.server_port
    assert vapt.nuclei_url(f"http://localhost:{port}/a") == f"http://127.0.0.1:{port}/a"
    assert vapt.nuclei_url("http://localhost.example.com") == "http://localhost.example.com"
    assert vapt.nuclei_url("https://example.com/?u=http://localhost") == "https://example.com/?u=http://localhost"

    # re-check: file findings, a site-wide finding, and a run that fails
    def found(template, location):
        return {"severity": "high", "name": template, "template": template,
                "location": location, "owasp": [], "recheck": vapt.NOT_CHECKED}

    def labels(url, findings, second_run):
        vapt.run_nuclei = lambda urls, *extra: second_run(*urls)
        vapt.recheck(url, findings)
        return [f["recheck"] for f in findings]

    site = "http://t"
    first = [("env", "/.env"), ("weak", "/a.bak"), ("flaky", "/x"), ("header", ""), ("xss", "/s?q=111")]
    assert labels(site, [found(t, site + p) for t, p in first], lambda real, fake: ([
        found("env", real + "/.env"), found("header", real), found("header", fake),
        found("weak", real + "/a.bak"), found("weak", fake + "/b.bak"),  # another file, still fooled
        found("xss", real + "/s?q=222")], None)) == [
        vapt.REPRODUCED, vapt.SUSPECT, vapt.NOT_REPEATED, vapt.REPRODUCED, vapt.REPRODUCED]
    assert labels(site, [found("env", site + "/.env")], lambda *u: ([], "failed")) == [vapt.NOT_CHECKED]
    assert labels(site + "/app/?a=1", [found("header", site + "/app/?a=1")], lambda real, fake: (
        [found("header", real), found("header", fake)], None)) == [vapt.REPRODUCED]

    # doubtful findings stay in the report's table but are kept from the AI
    real, doubt = found("real", site + "/a"), found("doubt", site + "/b")
    real["recheck"], doubt["recheck"] = vapt.REPRODUCED, vapt.SUSPECT
    one_scan = {"complete": True, "error": None, "findings": [real, doubt]}
    assert vapt.credible(one_scan) == [real]
    found_map = {"requests": 3, "note": "stopped by the user", "pages": [(200, "/a")], "params": {"/s": ["q"]},
                 "forms": [{"page": "/a", "method": "POST", "action": "/b", "inputs": ["x|y<b>"]}],
                 "scripts": ["/api/u"], "not_opened": ["/logout"],
                 "endpoints": [{"method": "POST", "path": "/api/login"}], "katana": True, "headless": True}
    report = vapt.build_report(site, {site: one_scan}, "text", "m", found_map)
    assert "| `/a` | POST | `/b` | x&#124;y&lt;b&gt; |" in report and "| link | GET | `/s` | q |" in report
    assert "**Not complete:** stopped by the user." in report
    assert "### Endpoints found by katana" in report and "| POST | `/api/login` |" in report
    assert "/api/u" not in report  # the scripts list is dropped once katana ran
    assert "rendered the pages in a browser" in report  # headless note
    assert site + "/b" in report and "1 finding(s) the re-check cast doubt on" in report

    # OWASP: official CWE lists, then the exceptions
    assert len(BY_CWE) == 249 and len(TOP10) == 10
    for cwes, tags, want in [
            (["cwe-200"], ["exposure"], ["A01"]),
            (["cwe-693"], ["misconfig", "headers"], ["A02"]),  # OWASP's text puts headers here
            (["cwe-522"], ["exposure"], ["A01"]),              # a leaked file isn't a design flaw
            (["cwe-693"], [], ["A06"]),
            (["cwe-89"], ["cve", "sqli"], ["A03", "A05"]),
            (["cwe-1188"], ["misconfig"], ["A02"]),            # CWE that OWASP doesn't list
            (None, ["default-login"], ["A07"]),
            (None, ["tech", "discovery"], [])]:
        assert categories(cwes, tags) == want, (cwes, tags)

    real["owasp"] = doubt["owasp"] = ["A01"]
    table = "\n".join(vapt.owasp_table({site: one_scan}))
    assert "| A01 Broken Access Control | partly | 1 (worst: high), 1 doubtful |" in table
    assert "| A05 Injection | partly | 0 |" in table
    stopped = "\n".join(vapt.owasp_table({site: {**one_scan, "complete": False}}))
    assert stopped.count("**not finished**") == 10 and "partly" not in stopped

    # active mode: fuzz targets stay on the target's host and carry the params recon found
    ft = vapt.fuzz_targets("http://127.0.0.1:8080", {"/s": ["q", "r"], "/a/b": ["id"]})
    assert ft == ["http://127.0.0.1:8080/s?q=1&r=1", "http://127.0.0.1:8080/a/b?id=1"]
    assert all(u.startswith("http://127.0.0.1:8080/") for u in ft)

    # active mode: dast on, fuzzing pinned to the host, destructive templates still excluded
    import subprocess as _sp
    seen = []
    def fake_nuclei(cmd, **k):
        seen.append(cmd)
        k["stdout"].write((json.dumps({"template-id": "reflected-xss",
            "info": {"name": "Reflected XSS", "severity": "medium"},
            "matched-at": "http://h/a?q=1"}) + "\n").encode())
        return _sp.CompletedProcess(cmd, 0, None, stats(100, 1, 10).encode())
    vapt.subprocess.run = fake_nuclei
    hits, err = ORIG_RUN_NUCLEI(["http://127.0.0.1:9/a?q=1"], active=True)
    cmd = seen[0]
    assert "-dast" in cmd and err is None and hits[0]["severity"] == "medium"
    assert "dos,intrusive" in cmd                            # never run templates that can disrupt
    fs = cmd[cmd.index("-fuzz-scope") + 1]
    assert fs.startswith("^") and r"127\.0\.0\.1:9" in fs   # fuzzing can't wander off the host
    assert vapt.fuzz_targets("http://127.0.0.1:9", {"/a": ["q"]}) == ["http://127.0.0.1:9/a?q=1"]
    act = found("reflected-xss", site + "/a?q=1"); act["recheck"] = vapt.ACTIVE_HIT
    assert vapt.credible({"findings": [act]}) == [act]       # active hits reach report and AI

    # run_katana: parses JS, pins fuzz-free crawl to the host, and never submits forms
    kat_cmd = []
    def fake_kat(cmd, **k):
        kat_cmd.append(cmd); return _sp.CompletedProcess(cmd, 0, None, b"")
    vapt.subprocess.run = fake_kat
    vapt.run_katana("http://127.0.0.1:8080/x")
    kc = kat_cmd[0]
    assert "-jc" in kc and "-aff" not in kc                        # read JS; never fill/submit forms
    assert kc[kc.index("-cs") + 1] == "^" + re.escape("http://127.0.0.1:8080")  # pinned to the host
    assert kc[kc.index("-cos") + 1] == vapt.RISKY.pattern          # katana skips logout/delete too
    assert "-headless" not in kc                                   # no browser unless asked
    vapt.run_katana("http://127.0.0.1:8080/x", headless=True)
    hc = kat_cmd[1]
    assert {"-headless", "-system-chrome", "-no-sandbox"} <= set(hc)  # render in Chrome, run as root
    assert "-aff" not in hc and hc[hc.index("-cs") + 1] == "^" + re.escape("http://127.0.0.1:8080")

    # http_request: scope-checked, read-only, body capped for the model's context
    vapt.fetch = lambda url, limit: (200, {"Server": "nginx", "Content-Type": "text/html"}, "X" * 9000)
    hr = vapt.dispatch("http_request", {"target": "http://t/a"}, ["t"], {})
    assert hr["status"] == 200 and hr["server"] == "nginx" and len(hr["body"]) == 4000
    assert "error" in vapt.dispatch("http_request", {"target": "http://evil/a"}, ["t"], {})

    # reflection: the verdict is decided by code, not the model
    def refl_get(u):  # echo q unescaped, r HTML-escaped, s not at all
        q = dict(parse_qsl(urlsplit(u).query))
        return 200, {}, f"hi {q.get('q', '')} {html.escape(q.get('r', ''))} end"
    leads = vapt.reflection_leads("http://t/s?q=1&r=2&s=3", refl_get)
    assert {"param": "q", "reflects": "unescaped"} in leads
    assert {"param": "r", "reflects": "escaped"} in leads
    assert not any(ld["param"] == "s" for ld in leads)
    assert vapt.reflection_leads("http://t/s", refl_get) == []  # no params, nothing sent

    # check_reflection is active-only; confirmed unescaped hits reach LEADS and the report
    vapt.LEADS.clear()
    vapt.ACTIVE = False
    assert "REFUSED" in vapt.dispatch("check_reflection", {"target": "http://t/s?q=1"}, ["t"], {})["error"]
    vapt.ACTIVE = True
    vapt.fetch = lambda url, limit: refl_get(url)
    out = vapt.dispatch("check_reflection", {"target": "http://t/s?q=1&r=2"}, ["t"], {})
    assert any(ld["reflects"] == "unescaped" for ld in out["leads"])
    assert vapt.LEADS == [{"url": "http://t/s?q=1&r=2", "param": "q"}]
    rep = vapt.build_report("http://t", {"http://t": one_scan}, "x", "m", found_map)
    assert "Confirmed injection points" in rep and "| http://t/s?q=1&amp;r=2 | q |" in rep
    vapt.LEADS.clear()
    vapt.ACTIVE = False

    # setup wizard's .env writer: rewrite a key in place, keep the rest
    envp = pathlib.Path(tempfile.mkdtemp()) / ".env"
    envp.write_text("# comment\nVAPT_MODEL=old\nOTHER=keep\n", encoding="utf-8")
    vapt.set_env_var(str(envp), {"VAPT_MODEL": "claude", "ANTHROPIC_API_KEY": "sk-x"})
    txt = envp.read_text(encoding="utf-8")
    assert "VAPT_MODEL=claude" in txt and "VAPT_MODEL=old" not in txt
    assert "OTHER=keep" in txt and "# comment" in txt and "ANTHROPIC_API_KEY=sk-x" in txt

    # a usable report is produced even when the scan is incomplete and there is no analysis
    down = {"complete": False, "error": "unreachable: connection refused", "findings": []}
    rep_down = vapt.build_report("http://t", {"http://t": down}, "_No analysis_", "m", found_map)
    assert "INCOMPLETE" in rep_down and "None reported" in rep_down and "Site map" in rep_down

    # model picker
    profiles = json.loads(vapt.MODELS_FILE.read_text(encoding="utf-8"))
    for name, p in profiles.items():
        if p.get("key_env"):
            assert p["base_url"].startswith("https://"), name  # keys never travel in clear
            os.environ[p["key_env"]] = ""
            assert refuses(name), name                         # empty key: stop early
            os.environ[p["key_env"]] = "k"
            assert vapt.pick_model(name)["api_key"] == "k"
    assert "temperature" not in vapt.pick_model("claude")["params"]  # Claude rejects it
    assert vapt.pick_model("local:qwen3-vl:4b-instruct")["model"] == "qwen3-vl:4b-instruct"
    assert refuses("nope")
    print("vapt: all checks passed")
