"""Self-check for the scope boundary. Run: python test_scope.py"""
from scope import safe_target

ALLOW = ["example.com", "127.0.0.1", "app.test.org"]

ALLOWED = {
    "example.com": "http://example.com",
    "EXAMPLE.COM.": "http://example.com",
    "example.com:8080": "http://example.com:8080",
    "https://sub.example.com:8443/x?y=1": "https://sub.example.com:8443/x?y=1",
    "http://127.0.0.1/8": "http://127.0.0.1/8",  # with a scheme, /8 is just a path
    "api.app.test.org": "http://api.app.test.org",
}

REFUSED = [
    "example.com.evil.com",
    "evilexample.com",
    "test.org",                              # subdomain entry does not grant the apex
    "http://example.com/,http://evil.com",   # nuclei splits -u on commas
    "evil.com,x.example.com",
    "127.0.0.1/8",                           # nuclei expands CIDR ranges
    "http://evil.com\\@example.com",         # URL parsers disagree on these
    "http://evil.com@example.com",
    "http://evil.com#@example.com",
    "example.com\nevil.com",
    "*.example.com",
    "file:///etc/passwd",
    "-l",
    "http://[bad",
    "",
    None,
    ["example.com"],
]

if __name__ == "__main__":
    for raw, want in ALLOWED.items():
        assert safe_target(raw, ALLOW) == want, raw
    for raw in REFUSED:
        assert safe_target(raw, ALLOW) is None, raw
    assert safe_target("example.com", []) is None  # fail closed
    print("scope: all checks passed")
