"""Recon: map a site's pages, forms and inputs before scanning.

Only reads pages (GET), never submits a form, and can't leave the site: crawl() asks for
paths such as '/login', and the caller adds the one authorized address in front.
ponytail: doesn't run JavaScript. katana_endpoints() parses JS for endpoints (no browser);
forms drawn at runtime still need a headless crawler.
"""
import html
import json
import re
import time
from html.parser import HTMLParser
from urllib.parse import parse_qsl, quote, urljoin, urlsplit

MAX_REQUESTS, MAX_SECONDS, MAX_ITEMS = 100, 120, 300
PORTS = {"http": 80, "https": 443}
# Opening these links could change something, so they are listed but not opened.
RISKY = re.compile(r"(log|sign)[-_]?(out|off)|delete|remove|destroy|unsubscribe|purge", re.I)
STATIC = re.compile(r"\.(png|jpe?g|gif|svg|ico|webp|css|woff2?|ttf|eot|map|pdf|zip|gz|mp[34]|webm)$", re.I)
IN_SCRIPT = re.compile(r"""["'`](/[A-Za-z][\w./-]{2,100})""", re.ASCII)


class _Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.forms, self.code = [], [], []
        self.base, self._form, self._loose = "", None, None

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "base":
            self.base = self.base or a.get("href", "")
        elif tag in ("a", "area"):
            self.links.append(a.get("href", ""))
        elif tag in ("iframe", "frame", "script"):
            self.links.append(a.get("src", ""))
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.links.append(a.get("content", "").partition("=")[2].strip("'\" "))
        elif tag == "form":
            self._form = {"method": a.get("method", "").upper() or "GET",
                          "action": a.get("action", ""), "inputs": []}
            self.forms.append(self._form)
        elif tag in ("input", "select", "textarea", "button") and a.get("name"):
            form = self._form or self._loose
            if not form:  # an input with no form around it is handled by a script
                form = self._loose = {"method": "script", "action": "", "inputs": []}
                self.forms.append(form)
            # names come from the site: keep only characters that can't form markup or links
            name = re.sub(r"[^\w.\[\]:-]", "?", a["name"])[:60]
            kind = re.sub(r"[^a-z-]", "", a.get("type", "").lower())[:20]
            form["inputs"].append(f"{name} ({kind})" if kind and kind != "text" else name)

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None

    def handle_data(self, data):
        if self.lasttag == "script":
            self.code.append(data)


def _origin(start):
    u = urlsplit(start)
    return (u.scheme, u.hostname, u.port or PORTS[u.scheme]), f"{u.scheme}://{u.netloc}"


def _to_local(link, page, origin):
    """Path and query if the link stays on `origin`, else None."""
    try:
        t = urlsplit(urljoin(page, link.strip()))
        if (t.scheme, t.hostname, t.port or PORTS.get(t.scheme)) != origin:
            return None
    except ValueError:
        return None
    safe = "/%:;=&+$!~@"
    return quote(t.path or "/", safe=safe) + (f"?{quote(t.query, safe=safe)}" if t.query else "")


def katana_endpoints(jsonl_text, start):
    """Parse katana -jsonl into in-scope {method, path}. Pure: feed it katana's output.

    Reads only request.endpoint and request.method (the documented fields). Every URL is
    re-checked against the target's origin here, so katana's own scope flags aren't trusted.
    """
    origin, root = _origin(start)
    found = {}
    for line in jsonl_text.splitlines():
        try:
            req = json.loads(line).get("request") or {}
        except (ValueError, AttributeError):
            continue
        url = req.get("endpoint")
        path = _to_local(url, root, origin) if url else None
        if not path or STATIC.search(path.partition("?")[0]) or path.partition("?")[0].endswith((".js", ".mjs")):
            continue
        method = re.sub(r"[^A-Z]", "", (req.get("method") or "GET").upper())[:10] or "GET"
        bare, _, query = path.partition("?")
        names = frozenset(re.sub(r"[^\w.\[\]:-]", "?", k)[:60]
                          for k, _ in parse_qsl(query, keep_blank_values=True))
        found.setdefault((method, re.sub(r"(?<=/)\d+(?=/|$)", "0", bare), names), path)
        if len(found) >= MAX_ITEMS:
            break
    return [{"method": m, "path": p} for (m, _b, _n), p in found.items()]


def crawl(start, get, seeds=()):
    """Map the site at `start`. get(path) returns (status, headers, text) or raises.

    `seeds` are extra in-scope paths (e.g. from katana) to crawl besides links on the pages.
    """
    origin, root = _origin(start)

    def local(link, page):
        return _to_local(link, page, origin)

    pages, forms, params, scripts, risky = [], {}, {}, set(), set()
    queue, seen, note = [], set(), None

    def add(link, page):
        path = local(link, page) if link else None
        if not path:
            return
        path, _, query = path.partition("?")
        names = {re.sub(r"[^\w.\[\]:-]", "?", k)[:60] for k, _ in parse_qsl(query, keep_blank_values=True)}
        # /item/1 and /item/2, or ?page=1 and ?page=2, are the same page for our purpose
        shape = re.sub(r"(?<=/)\d+(?=/|$)", "0", path), frozenset(names)
        if shape in seen or STATIC.search(path) or len(seen) > 20 * MAX_REQUESTS:
            return
        seen.add(shape)
        if RISKY.search(path + "?" + query):
            risky.add(path)
            return
        if names:
            params.setdefault(path, set()).update(names)
        queue.append(f"{path}?{query}" if query else path)

    add(start, start)
    add("/robots.txt", start)
    add("/sitemap.xml", start)
    for seed in seeds:
        add(seed, start)
    begun, asked, failed = time.monotonic(), 0, 0
    try:
        while queue:
            if asked >= MAX_REQUESTS or time.monotonic() - begun > MAX_SECONDS:
                note = f"stopped at the limit with {len(queue)} link(s) left to open"
                break
            path = queue.pop(0)  # one request at a time, to go easy on the site
            asked += 1
            try:
                status, headers, text = get(path)
                failed = 0
            except Exception:  # hostile servers can break HTTP in many ways
                failed += 1
                if failed == 5:
                    note = "stopped because the site no longer answers"
                    break
                continue
            here, bare = root + path, path.partition("?")[0]
            to = headers.get("Location") if 300 <= status < 400 else None
            if to:
                inside = local(to, here)
                add(to, here)
                if asked == 1 and not inside:
                    away = re.sub(r"[^\w.:/-]", "?", "/".join(to.split("/")[:3]))[:100]
                    note = f"the start page redirects to {away}, which is a different address"
            kind = headers.get("Content-Type") or ""
            if bare == "/robots.txt":
                for rule in re.findall(r"^(?:dis)?allow:\s*(/[^\s*$#]*)\s*$", text, re.I | re.M):
                    add(rule, here)
                continue
            if bare == "/sitemap.xml":
                for loc in re.findall(r"<loc>\s*(.*?)\s*</loc>", text, re.S):
                    add(html.unescape(loc), here)
                continue
            if "javascript" in kind or bare.endswith((".js", ".mjs")):
                scripts.update(IN_SCRIPT.findall(text))
                continue
            if status not in (404, 410):
                pages.append((status, bare))
            if "html" not in kind:
                continue
            page = _Page()
            try:
                page.feed(text)
            except Exception:  # broken markup: keep what was read before it
                pass
            base = urljoin(here, page.base) if page.base else here
            for link in page.links:
                add(link, base)
            for f in page.forms:
                target = local(f["action"], base) if f["action"] else bare
                key = f["method"], target, tuple(f["inputs"])
                if len(forms) < MAX_ITEMS:  # the same search box on every page counts once
                    forms.setdefault(key, bare)
            scripts.update(IN_SCRIPT.findall("\n".join(page.code)))
    except KeyboardInterrupt:
        note = "stopped by the user"
    known = {p for _, p in pages}
    return {
        "requests": asked, "note": note, "pages": sorted(set(pages), key=lambda p: p[1]),
        "forms": [{"page": page, "method": re.sub(r"[^A-Za-z]", "", m)[:10],
                   "action": (to or "another site").partition("?")[0], "inputs": list(inputs)[:40]}
                  for (m, to, inputs), page in forms.items()],
        "params": {p: sorted(n) for p, n in sorted(params.items())},
        "scripts": sorted(s for s in scripts if s not in known and not STATIC.search(s))[:MAX_ITEMS],
        "not_opened": sorted(risky)}
