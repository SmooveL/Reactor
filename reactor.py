#!/usr/bin/env python3
"""Локальная подготовка жалоб. Параметр --send разрешает отправку."""

import argparse
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

import channels
from email.message import EmailMessage

UA = "Mozilla/5.0 (compatible; abuse-reporter/1.0)"
TIMEOUT = 25

import policy
from email.utils import formataddr, formatdate
from pathlib import Path

BRAND_ABUSE = {policy.BRAND: None}

# Always-on email clearinghouses.
CLEARINGHOUSES = [
    ("APWG", "reportphishing@apwg.org"),
    ("Netcraft", "scam@netcraft.com"),
]


# ---------------------------------------------------------------- http helpers


def http(url, data=None, headers=None, method=None, timeout=None):
    """Returns (status, body_text). Never raises on HTTP error status."""
    hdrs = {"User-Agent": UA}
    if headers:
        hdrs.update(headers)
    body = None
    if data is not None:
        body = json.dumps(data).encode()
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(
            req, timeout=timeout or TIMEOUT, context=ssl.create_default_context()
        ) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:  # DNS death, timeout, TLS, whatever
        return 0, f"{type(e).__name__}: {e}"


def jget(url, headers=None, timeout=None):
    st, body = http(url, headers=headers, timeout=timeout)
    if st != 200:
        return None
    try:
        return json.loads(body)
    except ValueError:
        return None


# --------------------------------------------------------------------- recon

# Hosting platforms where each customer gets a subdomain. The tenant label IS the
# site: treating these as ordinary domains would have us reporting Cloudflare or
# Google to their own registrar instead of reporting the scammer.
PLATFORM_SUFFIXES = {
    "pages.dev",
    "workers.dev",
    "r2.dev",
    "vercel.app",
    "netlify.app",
    "netlify.com",
    "github.io",
    "gitlab.io",
    "web.app",
    "firebaseapp.com",
    "hosted.app",
    "run.app",
    "appspot.com",
    "herokuapp.com",
    "onrender.com",
    "fly.dev",
    "surge.sh",
    "glitch.me",
    "repl.co",
    "replit.app",
    "000webhostapp.com",
    "wixsite.com",
    "weeblysite.com",
    "blogspot.com",
    "square.site",
    "myshopify.com",
    "webflow.io",
    "framer.app",
    "bubbleapps.io",
    "notion.site",
    "canva.site",
    "durable.co",
    "trycloudflare.com",
    "ngrok.io",
    "ngrok-free.app",
    "serveo.net",
    "loca.lt",
    "codeanyapp.com",
}

TWO_LABEL_SUFFIXES = {
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "co.jp",
    "com.cn",
    "com.br",
    "com.au",
    "co.nz",
    "co.za",
    "com.tw",
    "com.hk",
    "com.sg",
    "co.kr",
    "com.mx",
    "co.in",
    "com.tr",
}


def platform_suffix(host):
    """The hosting platform this host sits on, or None."""
    h = (host or "").lower().strip(".")
    for suf in PLATFORM_SUFFIXES:
        if h == suf or h.endswith("." + suf):
            return suf
    return None


def registrable_domain(host):
    """Good-enough eTLD+1, with hosting platforms treated as public suffixes."""
    host = (host or "").lower().strip(".")
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return host
    suf = platform_suffix(host)
    if suf:
        # keep the tenant label: evil.pages.dev, not pages.dev
        depth = len(suf.split(".")) + 1
        return ".".join(parts[-depth:]) if len(parts) >= depth else host
    if ".".join(parts[-2:]) in TWO_LABEL_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def rdap_emails(obj):
    """Pull every abuse-ish email out of an RDAP entity tree (vCard jCard)."""
    found = []

    def walk(node, in_abuse):
        if isinstance(node, dict):
            roles = node.get("roles") or []
            abuse = in_abuse or ("abuse" in [r.lower() for r in roles])
            vc = node.get("vcardArray")
            if vc and len(vc) > 1:
                for entry in vc[1]:
                    if (
                        isinstance(entry, list)
                        and len(entry) >= 4
                        and entry[0] == "email"
                    ):
                        found.append((abuse, str(entry[3])))
            for v in node.values():
                walk(v, abuse)
        elif isinstance(node, list):
            for v in node:
                walk(v, in_abuse)

    walk(obj, False)
    # ponytail: if RDAP labelled anything abuse-role, trust only those - the rest
    # is noc@/rir@/registrant noise that gets your mail ignored.
    abuse_first = [e for a, e in found if a] or [e for _, e in found]
    seen, out = set(), []
    for e in abuse_first:
        if e.lower() not in seen and "@" in e:
            seen.add(e.lower())
            out.append(e)
    return out


def recon(url):
    url = policy.deliverable(url)
    p = urllib.parse.urlparse(url)
    host = p.hostname or ""
    dom = registrable_domain(host)
    info = {
        "url": url,
        "host": host,
        "domain": dom,
        "ips": [],
        "registrar": None,
        "registrar_abuse": [],
        "created": None,
        "ns": [],
        "ip_abuse": [],
        "network": None,
        "cloudflare": False,
        "brand": None,
    }

    try:
        info["ips"] = sorted({ai[4][0] for ai in socket.getaddrinfo(host, None)})
    except Exception:
        pass

    d = jget(f"https://rdap.org/domain/{dom}") or jget(
        f"https://rdap.zdnsgtld.com/{dom.rsplit('.', 1)[-1]}/domain/{dom}"
    )
    if d:
        info["registrar_abuse"] = rdap_emails(d)
        for ent in d.get("entities", []):
            if "registrar" in [r.lower() for r in ent.get("roles", [])]:
                vc = ent.get("vcardArray")
                if vc and len(vc) > 1:
                    for e in vc[1]:
                        if isinstance(e, list) and e[0] == "fn":
                            info["registrar"] = str(e[3])
        for ev in d.get("events", []):
            if ev.get("eventAction") == "registration":
                info["created"] = ev.get("eventDate")
        info["ns"] = [n.get("ldhName", "") for n in d.get("nameservers", [])]

    if not info["ns"]:
        st, body = http(f"https://dns.google/resolve?name={dom}&type=NS")
        if st == 200:
            try:
                info["ns"] = [
                    a["data"].strip(".") for a in json.loads(body).get("Answer", [])
                ]
            except Exception:
                pass

    info["cloudflare"] = any("cloudflare" in n.lower() for n in info["ns"])

    for ip in info["ips"][:2]:
        ipd = jget(f"https://rdap.org/ip/{ip}")
        if ipd:
            info["network"] = ipd.get("name") or info["network"]
            info["ip_abuse"] += [
                e for e in rdap_emails(ipd) if e not in info["ip_abuse"]
            ]
    return info


def guess_brand(info):
    return policy.BRAND, None


# ------------------------------------------------------------------ API submits


def submit_netcraft(url, reporter):
    url = policy.deliverable(url)
    if not reporter:
        return "SKIP", "Укажите почту отправителя"
    payload = {
        "email": reporter,
        "urls": [{"url": url, "country": "RU"}],
        "reason": "Suspected impersonation of " + policy.BRAND,
    }
    # A failed connection can hide a successful POST. Never repeat it blindly.
    st, body = http("https://report.netcraft.com/api/v3/report/urls", data=payload)
    if st in (200, 201):
        try:
            data = json.loads(body)
        except ValueError:
            data = None
        if (
            isinstance(data, dict)
            and not data.get("error")
            and not data.get("errors")
            and data.get("success") is not False
            and (
                data.get("uuid")
                or data.get("id")
                or data.get("reportId")
                or data.get("success") is True
                or data.get("status") in ("accepted", "success", "received", "ok")
            )
        ):
            return "OK", "Запрос принят"
        return "UNKNOWN", "Сервис не вернул явного подтверждения."
    if not st:
        return "UNKNOWN", "Нет подтверждения от Netcraft"
    return f"HTTP {st}", body[:300]


def submit_urlscan(url):
    url = policy.deliverable(url)
    key = os.getenv("URLSCAN_API_KEY")
    if not key:
        return "SKIP", "Укажите ключ urlscan.io"
    st, body = http(
        "https://urlscan.io/api/v1/scan/",
        data={"url": url, "visibility": "public", "tags": ["phishing"]},
        headers={"API-Key": key},
    )
    return ("OK" if st == 200 else f"HTTP {st}"), body[:300]


def submit_virustotal(url):
    url = policy.deliverable(url)
    key = os.getenv("VT_API_KEY")
    if not key:
        return "SKIP", "Укажите ключ VirusTotal"
    data = urllib.parse.urlencode({"url": url}).encode()
    req = urllib.request.Request(
        "https://www.virustotal.com/api/v3/urls",
        data=data,
        headers={
            "x-apikey": key,
            "User-Agent": UA,
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return "OK", r.read().decode()[:300]
    except urllib.error.HTTPError as e:
        return f"HTTP {e.code}", e.read().decode()[:300]
    except Exception as e:
        return "ERR", str(e)


API_TARGETS = [
    ("Netcraft", submit_netcraft, True),  # True = needs reporter email arg
    ("urlscan.io", submit_urlscan, False),
    ("VirusTotal", submit_virustotal, False),
]


# ------------------------------------------------------------------- email side


def complaint_body(info, recipient_label, russian=False, signature=""):
    url = policy.target(info["url"])
    dom = info["domain"]
    ips = ", ".join(info.get("ips", [])) or "—"
    if russian:
        text = info.get("ru") or "Требует проверки. Описание пока отсутствует."
        return f"""Здравствуйте!

Прошу проверить возможную имитацию бренда {policy.BRAND}.
Адрес: {url}
Домен: {dom}
IP: {ips}

{text}

Просьба принять меры при подтверждении нарушения и сообщить о результате.

{signature}""".strip()
    text = info.get("en") or "Review required. No page description available."
    return f"""Dear Abuse Team,

Please investigate possible impersonation of {policy.BRAND}.
URL: {url}
Domain: {dom}
IP: {ips}
Registrar: {info.get("registrar") or "—"}
Network: {info.get("network") or "—"}

{text}

Please take appropriate action if confirmed and let us know the outcome.

{signature}""".strip()


def base_mailbox(addr):
    """you+abuse@gmail.com -> you@gmail.com. Gmail selects accounts by the real
    mailbox, not by a plus-alias, and a +tag sends as the base account anyway."""
    local, _, dom = str(addr or "").lower().partition("@")
    return f"{local.split('+')[0]}@{dom}" if dom else ""


def compose_links(to, subject, body, reporter="", gmail_index=None):
    """Hand-off links so you can send from your own mail client instead of letting
    this tool touch SMTP. mailto: is fully local - nothing leaves the machine until
    you press Send in your own app.

    The Gmail link picks the sending account by ADDRESS (`authuser=`), not by the
    /u/N/ slot. A slot is a position in one browser's session list: if that position
    is empty Gmail silently drops you back to /u/0/ and sends from the wrong account.
    An address cannot be wrong. gmail_index stays available as an override for anyone
    who wants to pin the path, but it is not needed and defaults to off."""
    q = urllib.parse.urlencode(
        {"subject": subject, "body": body}, quote_via=urllib.parse.quote
    )
    gp = {"view": "cm", "fs": "1", "to": to, "su": subject, "body": body}
    who = base_mailbox(reporter)
    if who:
        gp["authuser"] = who
    gq = urllib.parse.urlencode(gp, quote_via=urllib.parse.quote)
    path = f"u/{int(gmail_index)}/" if gmail_index not in (None, "", -1) else ""
    return {
        "mailto": f"mailto:{urllib.parse.quote(to)}?{q}",
        "gmail": f"https://mail.google.com/mail/{path}?{gq}",
    }


def build_emls(info, outdir, cfg=None, attachments=(), *, omit_netcraft=False):
    url = policy.target(info["url"])
    cfg = cfg or {}
    reporter = (
        cfg.get("smtp_from")
        or cfg.get("reporter_email")
        or os.getenv("REPORTER_EMAIL", "")
    )
    name = cfg.get("smtp_name") or cfg.get("reporter_name", "")
    signature = cfg.get("signature") or name
    country = cfg.get("country", os.getenv("REPORTER_COUNTRY", "RU"))
    local = channels.emails(country, url)
    targets = [(a, "Регистратор") for a in info.get("registrar_abuse", [])]
    targets.extend((a, "Хостинг") for a in info.get("ip_abuse", []))
    targets.extend((address, label) for label, address in CLEARINGHOUSES)
    targets.extend(local)
    if policy.demo(url):
        targets = [
            ("registrar@example.test", "Регистратор"),
            ("review@example.test", "RU-CERT · учебный пример"),
        ]
    os.makedirs(outdir, exist_ok=True)
    seen, out = set(), []
    for addr, label in targets:
        addr = addr.strip().lower()
        if omit_netcraft and addr == "scam@netcraft.com":
            continue
        if (
            addr in seen
            or not re.fullmatch(r"[a-z0-9._+%-]+@[a-z0-9.-]+", addr)
            or policy.official(addr.split("@")[1])
        ):
            continue
        seen.add(addr)
        ru = (
            addr.endswith((".ru", ".su", ".xn--p1ai"))
            or addr == "review@example.test"
            or (country == "RU" and (addr, label) in local)
        )
        m = EmailMessage()
        m["Subject"] = (
            "Проверка возможного фишинга — " if ru else "Suspected phishing — "
        ) + info["domain"]
        m["To"] = addr
        m["Date"] = formatdate(localtime=True)
        if reporter:
            m["From"] = formataddr((name, reporter))
            m["Reply-To"] = reporter
        body = complaint_body(info, label, ru, signature)
        m.set_content(body)
        for shot in attachments:
            m.add_attachment(
                Path(shot).read_bytes(),
                maintype="image",
                subtype="jpeg",
                filename=Path(shot).name,
            )
        from hashlib import sha256

        path = Path(outdir) / (
            sha256(url.encode()).hexdigest()[:12] + "-" + addr + ".eml"
        )
        path.write_bytes(bytes(m))
        out.append((str(path), addr, label, str(m["Subject"]), body))
    return out


def manual_forms(info):
    policy.target(info["url"])
    u = urllib.parse.quote(info["url"], safe="")
    forms = list(channels.forms(os.getenv("REPORTER_COUNTRY", "RU"), info["url"]))
    forms += [
        (
            "Google Safe Browsing",
            f"https://safebrowsing.google.com/safebrowsing/report_phish/?url={u}",
        ),
        (
            "Microsoft SmartScreen",
            f"https://www.microsoft.com/en-us/wdsi/support/report-unsafe-site-guest?url={u}",
        ),
        ("PhishTank", "https://phishtank.org/add_web_phish.php"),
        ("Spamhaus DBL", "https://www.spamhaus.org/report-spam/"),
        ("APWG eCrime", "https://apwg.org/reportphishing/"),
    ]
    if info["cloudflare"]:
        forms.insert(
            0,
            (
                "Cloudflare — сайт использует их сеть",
                "https://abuse.cloudflare.com/phishing",
            ),
        )
    forms.append(
        (
            "ICANN — если регистратор не ответил в течение суток",
            "https://forms.icann.org/en/resources/compliance/complaints/registrars/abuse-report-form",
        )
    )
    return forms


# --------------------------------------------------------------------- output


def run(url, send, outdir, brand=None):
    import server

    url = policy.target(url)
    if send:
        policy.deliverable(url)
    result = server.report(
        dict(url=url, submit=send, do_browser=False, do_emails=True, do_apis=True),
        outdir=outdir,
    )
    if result.get("duplicates"):
        raise ValueError("Есть повторные письма. Проверьте их через интерфейс.")
    for row in result["emails"]:
        print(row["to"], row["status"], row["file"])
    for row in result["apis"]:
        print(row["name"], row["status"])
    return result["recon"]


def selftest():
    assert registrable_domain("www.tegexyy.top") == "tegexyy.top"
    assert registrable_domain("a.b.c.co.uk") == "c.co.uk"
    assert registrable_domain("example.com") == "example.com"
    # a hosting platform's own domain must never become the report target
    assert registrable_domain("evil-login.pages.dev") == "evil-login.pages.dev"
    assert registrable_domain("x.y.scam.workers.dev") == "scam.workers.dev"
    assert registrable_domain("phish.github.io") == "phish.github.io"
    assert platform_suffix("scam.workers.dev") == "workers.dev"
    assert platform_suffix("tegexyy.top") is None
    fake = {
        "entities": [
            {
                "roles": ["registrar"],
                "entities": [
                    {
                        "roles": ["abuse"],
                        "vcardArray": [
                            "vcard",
                            [["email", {}, "text", "abuse@reg.test"]],
                        ],
                    }
                ],
            },
            {
                "roles": ["registrant"],
                "vcardArray": ["vcard", [["email", {}, "text", "someone@else.test"]]],
            },
        ]
    }
    assert rdap_emails(fake)[0] == "abuse@reg.test", rdap_emails(fake)
    noisy = {
        "entities": [
            {
                "roles": ["technical"],
                "vcardArray": ["vcard", [["email", {}, "text", "noc@net.test"]]],
            },
            {
                "roles": ["abuse"],
                "vcardArray": ["vcard", [["email", {}, "text", "abuse@net.test"]]],
            },
        ]
    }
    assert rdap_emails(noisy) == ["abuse@net.test"], rdap_emails(noisy)
    assert guess_brand({}) == (policy.BRAND, None)
    os.environ["REPORTER_COUNTRY"] = "MY"
    my_forms = [
        u for _, u in manual_forms({"url": "https://x.top/", "cloudflare": False})
    ]
    assert "https://aduan.mcmc.gov.my/" in my_forms, (
        "country channels must lead the list"
    )
    os.environ["REPORTER_COUNTRY"] = ""
    assert "https://aduan.mcmc.gov.my/" not in [
        u for _, u in manual_forms({"url": "https://x.top/", "cloudflare": False})
    ]
    info = {
        "url": "https://x.top/gold-apple",
        "host": "x.top",
        "domain": "x.top",
        "ips": [],
        "ns": [],
        "registrar": None,
        "created": None,
        "network": None,
        "registrar_abuse": [],
        "ip_abuse": [],
        "cloudflare": True,
        "brand": None,
    }
    assert guess_brand(info) == (policy.BRAND, None)
    assert "abuse.cloudflare.com" in manual_forms(info)[0][1]
    assert "x.top" in complaint_body(info, "registrar")
    print("selftest OK")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(
        description="Report a phishing URL everywhere at once."
    )
    ap.add_argument("url", nargs="?", help="the phishing URL")
    ap.add_argument(
        "--send", action="store_true", help="actually submit (default is dry run)"
    )
    ap.add_argument(
        "--out", default="reports", help="directory for .eml complaint drafts"
    )
    ap.add_argument(
        "--compose",
        action="store_true",
        help="open every complaint as a prefilled draft in your own mail app "
        "(sends nothing - you press Send yourself)",
    )
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        selftest()
        sys.exit(0)
    if not a.url:
        ap.error("give a URL, or --selftest")
    a.url = policy.target(a.url)
    out = os.path.join(a.out, urllib.parse.urlparse(a.url).hostname or "target")
    if not __import__("intake").guess_brand("", a.url):
        print("Проверьте связь адреса с Золотым Яблоком.")
    info = run(a.url, a.send, out)
    if a.compose:
        import subprocess

        policy.deliverable(a.url)
        import server

        drafts = build_emls(info, out, server.load_config())
        for _path, addr, _label, subj, body in drafts:
            subprocess.Popen(["open", compose_links(addr, subj, body)["mailto"]])
        print(
            f"Opened {len(drafts)} prefilled drafts in your mail app. "
            f"Read each one and press Send yourself — this tool sent nothing."
        )
