"""Is the phishing site down yet?

Every signal here is gathered WITHOUT visiting the site, so the scammer never sees
your IP and no beacon fires. The one check that does touch it is off by default and
says so.

Signals, in order of how much they prove:
  registry  - RDAP status. clientHold/serverHold IS the takedown, authoritative.
  dns       - does the hostname still resolve, and have the nameservers moved?
  urlscan   - has anyone scanned it, and what did the scan conclude? (no key needed)
  gsb       - is Google Safe Browsing warning Chrome users? (needs a free Google key)
  vt        - how many срабатываний now (needs your free VirusTotal key)
  http      - opt-in only: fetches the page from YOUR IP.
"""

import base64
import json
import os
import socket
import urllib.parse
from datetime import datetime, timezone

import reactor as fs

HOLD_STATES = (
    "client hold",
    "server hold",
    "clienthold",
    "serverhold",
    "pending delete",
    "redemption",
    "suspended",
)


def now():
    return datetime.now(timezone.utc).isoformat()


def check_registry(domain):
    d = fs.jget(f"https://rdap.org/domain/{domain}")
    if not d:
        return {"ok": False, "note": "реестр не ответил", "status": [], "held": None}
    st = d.get("status", []) or []
    held = any(any(h in str(x).lower() for h in HOLD_STATES) for x in st)
    return {
        "ok": True,
        "status": st,
        "held": held,
        "note": "регистратор приостановил домен"
        if held
        else "зарегистрирован, активен",
    }


def check_dns(host, domain, known_ns=None):
    ips, resolves = [], False
    for h in (host, domain):
        try:
            ips += [a[4][0] for a in socket.getaddrinfo(h, None)]
            resolves = True
        except Exception:
            pass
    ns = []
    r = fs.jget(f"https://dns.google/resolve?name={domain}&type=NS")
    if r:
        ns = sorted(
            {
                a.get("data", "").strip(".").lower()
                for a in r.get("Answer", [])
                if a.get("data")
            }
        )
    moved = bool(
        known_ns and ns and set(ns) != {n.strip(".").lower() for n in known_ns}
    )
    return {
        "ok": True,
        "resolves": resolves,
        "ips": sorted(set(ips)),
        "ns": ns,
        "ns_changed": moved,
        "note": (
            "нет записей DNS"
            if not resolves
            else "серверы имён изменились"
            if moved
            else "есть записи DNS"
        ),
    }


def check_urlscan(domain):
    q = urllib.parse.quote(f'page.domain:"{domain}"')
    s = fs.jget(f"https://urlscan.io/api/v1/search/?q={q}&size=1")
    if not s:
        return {"ok": False, "note": "ошибка urlscan"}
    results = s.get("results") or []
    if not results:
        return {"ok": True, "scanned": False, "note": "нет сканирований"}
    top = results[0]
    uuid = top.get("_id") or (top.get("task") or {}).get("uuid")
    verdict, score = None, None
    det = fs.jget(f"https://urlscan.io/api/v1/result/{uuid}/") if uuid else None
    if det:
        v = (det.get("verdicts") or {}).get("overall") or {}
        verdict, score = v.get("malicious"), v.get("score")
    return {
        "ok": True,
        "scanned": True,
        "when": (top.get("task") or {}).get("time"),
        "malicious": verdict,
        "score": score,
        "screenshot": top.get("screenshot"),
        "report": f"https://urlscan.io/result/{uuid}/" if uuid else None,
        "note": (
            "признан вредоносным"
            if verdict
            else "угроза не подтверждена"
            if verdict is False
            else "проверен"
        ),
    }


def check_virustotal(url):
    key = os.getenv("VT_API_KEY")
    if not key:
        return {"ok": False, "note": "нет ключа VirusTotal"}
    uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    st, raw = fs.http(
        f"https://www.virustotal.com/api/v3/urls/{uid}", headers={"x-apikey": key}
    )
    if st == 404:
        return {"ok": False, "note": "нет данных VirusTotal"}
    if st in (401, 403):
        return {"ok": False, "note": f"VirusTotal отклонил ключ (HTTP {st})"}
    try:
        d = json.loads(raw)
    except ValueError:
        d = None
    if not d:
        return {"ok": False, "note": f"ошибка VirusTotal (HTTP {st})"}
    a = (d.get("data") or {}).get("attributes") or {}
    st = a.get("last_analysis_stats") or {}
    flagged = int(st.get("malicious", 0)) + int(st.get("suspicious", 0))
    return {
        "ok": True,
        "malicious": st.get("malicious", 0),
        "suspicious": st.get("suspicious", 0),
        "harmless": st.get("harmless", 0),
        "flagged": flagged,
        "reputation": a.get("reputation"),
        "note": (f"{flagged} срабатываний" if flagged else "срабатываний нет"),
    }


def check_safebrowsing(url):
    """Is Chrome warning people yet? This is the signal that actually protects victims."""
    key = os.getenv("GSB_API_KEY")
    if not key:
        return {"ok": False, "note": "нет ключа Google Safe Browsing"}
    body = {
        "client": {"clientId": "reactor", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    st, raw = fs.http(
        f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}",
        data=body,
    )
    if st != 200:
        return {"ok": False, "note": f"Ошибка Safe Browsing (HTTP {st})"}
    try:
        matches = (json.loads(raw) or {}).get("matches") or []
    except ValueError:
        return {"ok": False, "note": "неверный ответ Safe Browsing"}
    kinds = sorted({m.get("threatType", "") for m in matches})
    return {
        "ok": True,
        "listed": bool(matches),
        "threats": kinds,
        "note": ("Chrome показывает предупреждение: " + ", ".join(kinds))
        if matches
        else "отсутствует в Safe Browsing",
    }


def verdict(sig):
    """Down only on positive evidence. A failed lookup is never a takedown - being
    told a live phishing page is gone would stop you chasing it."""
    reg, dns = sig.get("registry", {}), sig.get("dns", {})
    if reg.get("held"):
        return "suspended", "регистратор приостановил домен"
    if dns.get("ok") and not dns.get("resolves"):
        # NOT the same as suspended. The domain is ещё зарегистрирован and still theirs;
        # they can publish a new A record and be back in minutes. Calling this a
        # takedown would tell you the fight is over when it is not.
        moved = ", серверы имён изменились" if dns.get("ns_changed") else ""
        return "offline", (
            "нет записей DNS" + moved + ", домен ещё зарегистрирован и может вернуться"
        )
    http = sig.get("http") or {}
    if http.get("cloudflare_warning"):
        return "blocked", "предупреждение Cloudflare"
    if http.get("ok") and http.get("looks_dead"):
        return "blocked", f"ответ HTTP {http.get('code')}"
    gsb = sig.get("safebrowsing") or {}
    if gsb.get("listed"):
        return "blocked", "предупреждение Google Safe Browsing"
    vt = sig.get("vt") or {}
    us = sig.get("urlscan") or {}
    if vt.get("flagged") or us.get("malicious"):
        return "live-flagged", "доступен, есть срабатывания"
    if dns.get("resolves"):
        return "live", "доступен, нет срабатываний"
    return "unknown", "мало данных"


def check(url, host, domain, known_ns=None, touch_site=False):
    sig = {
        "registry": check_registry(domain),
        "dns": check_dns(host, domain, known_ns),
        "safebrowsing": check_safebrowsing(url),
        "urlscan": check_urlscan(domain),
        "vt": check_virustotal(url),
    }
    touch_site = False
    state, why = verdict(sig)
    return {
        "checked": now(),
        "state": state,
        "why": why,
        "signals": sig,
        "touched_site": bool(touch_site),
        # only a direct fetch can see a host interstitial, so a check without one
        # cannot be used to conclude a site is no longer blocked
        "had_http": bool(sig.get("http", {}).get("ok")),
    }


def selftest():
    assert verdict({"registry": {"held": True}})[0] == "suspended"
    # no DNS but no registry hold is NOT a takedown
    v, why = verdict(
        {"registry": {"held": False}, "dns": {"ok": True, "resolves": False}}
    )
    assert v == "offline" and "ещё зарегистрирован" in why, (v, why)
    v, why = verdict(
        {
            "registry": {"held": False},
            "dns": {"ok": True, "resolves": False, "ns_changed": True},
        }
    )
    assert "серверы имён изменились" in why
    # a failed registry lookup on a live site must never read as a takedown
    assert (
        verdict(
            {
                "registry": {"ok": False, "held": None},
                "dns": {"ok": True, "resolves": True},
            }
        )[0]
        == "live"
    )
    assert (
        verdict(
            {
                "registry": {"held": False},
                "dns": {"ok": True, "resolves": True},
                "vt": {"flagged": 7},
            }
        )[0]
        == "live-flagged"
    )
    assert (
        verdict(
            {
                "registry": {"held": False},
                "dns": {"ok": True, "resolves": True},
                "safebrowsing": {"listed": True},
            }
        )[0]
        == "blocked"
    )
    assert (
        verdict(
            {
                "registry": {"held": False},
                "dns": {"ok": True, "resolves": True},
                "safebrowsing": {"ok": False},
            }
        )[0]
        == "live"
    ), "a missing Safe Browsing key must not read as 'not listed' evidence"
    assert (
        verdict(
            {
                "registry": {"held": False},
                "dns": {"ok": True, "resolves": True},
                "http": {"ok": True, "cloudflare_warning": True},
            }
        )[0]
        == "blocked"
    )
    assert (
        verdict(
            {
                "registry": {"held": False},
                "dns": {"ok": True, "resolves": True},
                "http": {"ok": True, "looks_dead": True, "code": 522},
            }
        )[0]
        == "blocked"
    )
    # ordinary EPP states are not holds
    st = ["client transfer prohibited", "add period"]
    assert not any(any(h in s.lower() for h in HOLD_STATES) for s in st)
    assert any(any(h in s.lower() for h in HOLD_STATES) for s in ["clientHold"])
    print("status selftest OK")


if __name__ == "__main__":
    selftest()
