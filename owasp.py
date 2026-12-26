"""OWASP Top 10:2025 - which category a finding belongs to, and what a scan can't tell you.

CWE lists are OWASP's own, from https://top10.owasp.org/2025/
"""
import re

# code: (name, how much a scan without a login covers, what it checks, what needs a person, CWEs)
TOP10 = {
    "A01": ("Broken Access Control", "partly", "exposed files, known access bugs",
            "log in as two users and try to open each other's data",
            "22 23 36 59 61 65 200 201 219 276 281 282 283 284 285 352 359 377 379 402 424 425 "
            "441 497 538 540 548 552 566 601 615 639 668 732 749 862 863 918 922 1275"),
    "A02": ("Security Misconfiguration", "partly", "missing headers, debug pages, unsafe settings",
            "review server and cloud settings",
            "5 11 13 15 16 260 315 489 526 547 611 614 776 942 1004 1174"),
    "A03": ("Software Supply Chain Failures", "partly", "known CVEs in software visible from outside",
            "check the app's own packages, for example with npm audit or pip-audit",
            "447 1035 1104 1329 1357 1395"),
    "A04": ("Cryptographic Failures", "barely", "certificates and TLS, on https sites only",
            "check how passwords and private data are stored",
            "261 296 319 320 321 322 323 324 325 326 327 328 329 330 331 332 334 335 336 337 338 "
            "340 342 347 523 757 759 760 780 916 1240 1241"),
    "A05": ("Injection", "partly", "known injection bugs in known products",
            "test the site's own forms and inputs, listed in the site map",
            "20 74 76 77 78 79 80 83 86 88 89 90 91 93 94 95 96 97 98 99 103 104 112 113 114 115 "
            "116 129 159 470 493 500 564 610 643 644 917"),
    "A06": ("Insecure Design", "barely", "a few known design bugs in known products",
            "look for ways to abuse the app's rules, such as prices, limits and skipped steps",
            "73 183 256 266 269 286 311 312 313 316 362 382 419 434 436 444 451 454 472 501 522 525 "
            "539 598 602 628 642 646 653 656 657 676 693 799 807 841 1021 1022 1125"),
    "A07": ("Authentication Failures", "partly", "default passwords, known login bugs",
            "test login limits, password reset, logout and two-factor",
            "258 259 287 288 289 290 291 293 294 295 297 298 299 300 302 303 304 305 306 307 308 309 "
            "346 350 384 521 613 620 640 798 940 941 1390 1391 1392 1393"),
    "A08": ("Software or Data Integrity Failures", "barely", "known bugs that show in the response",
            "review updates, build pipeline and how the app reads saved objects",
            "345 353 426 427 494 502 506 509 565 784 829 830 915 926"),
    "A09": ("Security Logging and Alerting Failures", "barely", "exposed log files",
            "check that this scan shows up in the logs and raised an alert",
            "117 221 223 532 778"),
    "A10": ("Mishandling of Exceptional Conditions", "barely", "a few pages that leak error details",
            "send broken and unexpected input and see how the app fails",
            "209 215 234 235 248 252 274 280 369 390 391 394 396 397 460 476 478 484 550 636 703 754 "
            "755 756"),
}
BY_CWE = {cwe: code for code, row in TOP10.items() for cwe in row[4].split()}
# 4 in 10 nuclei web checks have no CWE. These tags are clear enough to place them.
BY_TAG = {"default-login": "A07", "misconfig": "A02", "exposure": "A01"}


def categories(cwes, tags):
    """OWASP codes for a finding. Empty if it isn't a weakness, such as detected software."""
    found = {BY_CWE[n] for n in re.findall(r"\d+", " ".join(cwes or [])) if n in BY_CWE}
    by_tag = next((code for tag, code in BY_TAG.items() if tag in tags), None)
    # A clear tag also beats A06 (design flaws): by CWE alone, missing headers and some leaked
    # files land there, but OWASP's text lists headers under A02, and a leaked file is A01.
    if by_tag and found <= {"A06"}:
        found = {by_tag}
    if "cve" in tags:  # a published bug in someone else's software
        found.add("A03")
    return sorted(found)
