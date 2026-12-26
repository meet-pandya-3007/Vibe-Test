"""Self-check: recon stays on the site, changes nothing, and can't be trapped.
Run: python test_recon.py"""
from recon import MAX_REQUESTS, crawl, katana_endpoints

HTML = {"Content-Type": "text/html"}
SITE = {
    "/": (200, HTML, """<a href="/item/1?ref=x">a</a><a href="/item/2?ref=y">b</a><a href='about'>c</a>
        <a href="http://evil.example/x">d</a><a href="//evil.example/y">e</a><a href="http://shop.example.evil.example/">f</a>
        <a href="http://shop.example@evil.example/">g</a><a href="http://shop.example:81/">h</a><a href="https://shop.example/">i</a>
        <a href="http://evil.example\\@shop.example/">j</a><a href="javascript:alert(1)">k</a><a href="http://[bad">l</a>
        <a href="/logout">m</a><a href="/user?do=delete&id=5">n</a><a href="/logo.png">o</a>
        <form action="/search"><input name="q"><input type=hidden name=t value=SECRET></form>
        <form method=post action="https://evil.example/pay"><input name="a](http://x)|b"></form>
        <script src="/app.js"></script><script>go("/api/inline")</script>"""),
    "/about": (200, HTML, '<form action="/search"><input name="q"><input type=hidden name=t></form><input name=loose>'),
    "/item/1": (200, HTML, '<a href="http://shop.example/admin">x</a>'),
    "/app.js": (200, {"Content-Type": "text/javascript"}, 'fetch(`/rest/users/${id}`);a="/about";b="</div>"'),
    "/robots.txt": (200, {}, "User-agent: *\nDisallow: /private\nDisallow: /*.bak\n"),
    "/sitemap.xml": (200, {}, "<loc>http://shop.example/news?a=1&amp;b=2</loc><loc>http://evil.example/z</loc>"),
    "/admin": (302, {"Location": "/login"}, ""), "/login": (200, HTML, "<title>in</title>"),
    "/private": (403, HTML, ""), "/news": (200, HTML, ""),
}


def run(site, start="http://shop.example"):
    asked = []

    def get(path):
        asked.append(path)
        assert path.startswith("/"), path  # the caller puts the authorized address in front
        return site(path) if callable(site) else site.get(path.partition("?")[0], (404, HTML, ""))
    return crawl(start, get), asked


if __name__ == "__main__":
    r, asked = run(SITE)
    # never leaves the site, changes nothing, submits nothing
    assert not [p for p in asked if "evil" in p or "logout" in p or "delete" in p or "search" in p], asked
    assert r["not_opened"] == ["/logout", "/user"]
    assert "/item/2?ref=y" not in asked and "/logo.png" not in asked  # same page shape; image
    assert r["pages"] == [(200, "/"), (200, "/about"), (302, "/admin"), (200, "/item/1"),
                          (200, "/login"), (200, "/news"), (403, "/private")]
    assert r["params"] == {"/item/1": ["ref"], "/news": ["a", "b"]}
    assert r["forms"] == [
        {"page": "/", "method": "GET", "action": "/search", "inputs": ["q", "t (hidden)"]},
        {"page": "/", "method": "POST", "action": "another site", "inputs": ["a]?http:??x??b"]},
        {"page": "/about", "method": "script", "action": "/about", "inputs": ["loose"]}]
    assert r["scripts"] == ["/api/inline", "/rest/users/"] and r["note"] is None
    assert "SECRET" not in str(r)  # values can be private: names only

    # endless links stop at the limit, and the report says so
    r, asked = run(lambda p: (200, HTML, f'<a href="{p.rstrip("/")}/a">x</a><a href="{p.rstrip("/")}/b">y</a>'))
    assert len(asked) == MAX_REQUESTS and "limit" in r["note"]
    r, asked = run(lambda p: (200, HTML, f'<a href="/cal?month={len(p)}{p[-3:]}">next</a>'))
    assert len(asked) < 6, asked

    # a dead site, Ctrl+C, and a site that lives elsewhere
    def dead(path):
        if path != "/":
            raise OSError
        return 200, HTML, "".join(f'<a href="/{c}">x</a>' for c in "abcdefghij")

    def stop(path):
        if path == "/a":
            raise KeyboardInterrupt
        return 200, HTML, '<a href="/a">x</a>'
    r, asked = run(dead)
    assert "no longer answers" in r["note"] and len(asked) == 6
    r, _ = run(stop)
    assert r["note"] == "stopped by the user" and (200, "/") in r["pages"]
    r, _ = run({"/": (301, {"Location": "https://shop.example/`x"}, "")})
    assert "redirects to https://shop.example," in r["note"]
    # katana output: keep in-scope method+path, drop off-host/other-port/static, dedupe by shape
    kjson = "\n".join([
        '{"request":{"method":"GET","endpoint":"http://shop.example/news?a=1"},"response":{"status_code":200}}',
        '{"request":{"method":"POST","endpoint":"http://shop.example/api/login"}}',
        '{"request":{"method":"GET","endpoint":"http://shop.example/app.js"}}',
        '{"request":{"method":"GET","endpoint":"http://evil.example/steal"}}',
        '{"request":{"method":"GET","endpoint":"http://shop.example:81/other"}}',
        'not json', '{}', '{"request":null}',
        '{"request":{"method":"GET","endpoint":"http://shop.example/news?a=9"}}',
    ])
    eps = katana_endpoints(kjson, "http://shop.example")
    got = {(e["method"], e["path"].partition("?")[0]) for e in eps}
    assert got == {("GET", "/news"), ("POST", "/api/login")}, eps   # off-host/port/static/junk gone, /news deduped
    assert not [e for e in eps if "evil" in e["path"] or ":81" in e["path"] or e["path"].endswith(".js")]

    # seeds (e.g. from katana) are crawled too, but can't escape scope or open risky links
    hit = []
    def getrec(path):
        hit.append(path)
        return SITE.get(path.partition("?")[0], (404, HTML, ""))
    r = crawl("http://shop.example", getrec, seeds=["/news", "/logout", "http://evil.example/x"])
    assert "/news" in hit                        # a plain seed is fetched
    assert not any("logout" in p for p in hit)   # risky seed listed, never opened
    assert not any("evil" in p for p in hit)     # off-host seed rejected
    assert "/logout" in r["not_opened"]

    print("recon: all checks passed")
