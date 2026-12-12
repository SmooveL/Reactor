#!/usr/bin/env python3
"""Локальный интерфейс Reactor. Только loopback."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import investigate
import policy
import mailer
import re
import json
import os
import threading
import queue
import secrets
import form_queue
import urllib.parse
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import automate
import bundle
import campaigns
import casefile
import channels
import escalate
import gmailslots
import intake
import notify
import status
import reactor as fs
from sites import SITES

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG = os.path.join(HERE, "config.json")
REPORTS = os.path.join(HERE, "reports")
RUNS_LOG = os.path.join(REPORTS, "runs.jsonl")
PORT = 8420

DEFAULT_CONFIG = json.loads(
    Path(HERE, "config.example.json").read_text(encoding="utf8")
)
SECRETS = ("smtp_pass", "llm_key", "urlscan_key", "vt_key", "gsb_key")
CONFIG_LOCK = threading.Lock()

STATE = {
    "browser_thread": None,
    "stop": None,
    "commands": None,
    "live": {},
    "host": "",
    "detect": {"running": False, "status": "", "result": [], "error": ""},
    "monitor_stop": threading.Event(),
    "monitor_now": "",
    "monitor_last": "",
    "clip_stop": threading.Event(),
    "clip_hits": None,
}


def run_detection():
    d = STATE["detect"]
    d.update(running=True, status="Запуск браузера…", result=[], error="")
    try:
        found, msg = gmailslots.detect(on_status=lambda m: d.update(status=m))
        d["result"], d["status"] = found, msg
        if found:
            cfg = load_config()
            cfg["identities"] = gmailslots.merge(cfg["identities"], found)
            save_config(cfg)
    except Exception as e:
        d["error"] = (
            gmailslots.CLOSED_MSG
            if "TargetClosed" in type(e).__name__ or "closed" in str(e).lower()
            else "Не удалось открыть Gmail"
        )
    finally:
        d["running"] = False


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    if os.path.exists(CONFIG):
        cfg.update(json.loads(Path(CONFIG).read_text(encoding="utf8")))
    if not cfg.get("identities"):  # migrate the single reporter into slot 0
        cfg["identities"] = [
            {
                "email": cfg.get("reporter_email", ""),
                "name": cfg.get("reporter_name", ""),
                "gmail_index": "",
            }
        ]
        cfg["active"] = 0
    cfg["active"] = max(0, min(int(cfg.get("active") or 0), len(cfg["identities"]) - 1))
    who = cfg["identities"][cfg["active"]]
    cfg["reporter_email"] = who.get("email", "")
    cfg["reporter_name"] = who.get("name", "")
    gi = who.get("gmail_index")
    cfg["gmail_index"] = "" if gi in (None, "", -1) else int(gi)
    return cfg


def clean_identities(raw):
    out = []
    for i in raw or []:
        email = str(i.get("email", "")).strip()
        if not email or "@" not in email:
            continue
        gi = i.get("gmail_index")
        gi = "" if gi in (None, "", -1) or not str(gi).strip().isdigit() else int(gi)
        out.append(
            {"email": email, "name": str(i.get("name", "")).strip(), "gmail_index": gi}
        )
    return out


def save_config(cfg):
    clean = {k: cfg.get(k, v) for k, v in DEFAULT_CONFIG.items()}
    clean["identities"] = clean_identities(clean["identities"])
    if not clean["identities"]:
        clean.update(reporter_email="", reporter_name="", active=0)
    clean["legit_domains"] = [d for d in clean["legit_domains"] if d.strip()]
    if clean.get("proxy"):
        proxy = urllib.parse.urlsplit(clean["proxy"])
        if proxy.scheme != "http" or proxy.username is not None or not proxy.hostname:
            raise ValueError("Укажите HTTP-прокси без логина и пароля.")
    if clean["smtp_from"] and not re.fullmatch(
        r"[^\s@,<>]+@[^\s@,<>]+", clean["smtp_from"]
    ):
        raise ValueError("Проверьте адрес отправителя.")
    clean["legit_domains"] = sorted(
        set(policy.OFFICIAL) | {policy.ascii_host(d) for d in clean["legit_domains"]}
    )
    with CONFIG_LOCK:
        fd = os.open(CONFIG + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf8") as f:
            json.dump(clean, f, ensure_ascii=False, indent=2)
        os.replace(CONFIG + ".tmp", CONFIG)
    return clean


def public_config():
    cfg = load_config()
    for k in SECRETS:
        cfg[k + "_set"] = bool(cfg.pop(k, None))
    return cfg


def merged(payload):
    cfg = load_config()
    for k, v in payload.items():
        if k in DEFAULT_CONFIG and (k not in SECRETS or v):
            cfg[k] = v
    for k in payload.get("clear", []):
        if k in SECRETS:
            cfg[k] = ""
    return cfg


def apply_env(cfg):
    for env, key in [
        ("URLSCAN_API_KEY", "urlscan_key"),
        ("VT_API_KEY", "vt_key"),
        ("GSB_API_KEY", "gsb_key"),
    ]:
        os.environ[env] = str(cfg.get(key, ""))
    os.environ["REPORTER_COUNTRY"] = cfg["country"]
    os.environ["REPORTER_EMAIL"] = cfg["smtp_from"] or cfg["reporter_email"]


POOL = ThreadPoolExecutor(max_workers=3)
JOBS = {}
JOB_LOCK = threading.Lock()
REPORT_LOCK = threading.Lock()


def investigation(url, force=False, start=True):
    cfg = load_config()
    url = policy.target(url, cfg["legit_domains"])
    host = urllib.parse.urlsplit(url).hostname
    with JOB_LOCK:
        job = JOBS.get(url)
        if job and not job.done():
            return {"status": "собирается"}
        if not force:
            if job and job.exception():
                return {
                    "status": "ошибка",
                    "message": "Сбор не завершён. Проверьте доступность сайта, Chromium, песочницу и прокси.",
                }
            c = casefile.load(host)
            data = c.get("collections", {}).get(url)
            if data:
                return dict(
                    status="готово",
                    data={**data, **c.get("descriptions", {}).get(url, {})},
                )
        if not start:
            return {"status": "нет данных"}

        def collect():
            data = investigate.run(url, cfg, REPORTS)
            casefile.record_collection(host, data)

        if sum(not j.done() for j in JOBS.values()) >= 50:
            raise ValueError("Очередь заполнена. Дождитесь завершения сбора.")
        JOBS[url] = POOL.submit(collect)
    return {"status": "собирается"}


def do_apis(url, submit, only_netcraft=False, accepted=()):
    rows = []
    for name, fn, needs_email in fs.API_TARGETS:
        if only_netcraft and name != "Netcraft":
            continue
        if submit and name in accepted:
            rows.append(
                dict(
                    name=name,
                    status="SKIP",
                    detail="Сервис уже принял эту ссылку. Повтор не отправлен.",
                )
            )
            continue
        status, detail = "SKIP", "Предпросмотр"
        if submit:
            status, raw = (
                fn(url, os.getenv("REPORTER_EMAIL")) if needs_email else fn(url)
            )
            detail = (
                raw
                if status in ("SKIP", "UNKNOWN")
                else (
                    "Запрос принят" if status == "OK" else "Не удалось передать ссылку"
                )
            )
        rows.append(dict(name=name, status=status, detail=detail))
    return rows


def report(payload, outdir=None):
    cfg = load_config()
    url = policy.target(payload["url"], cfg["legit_domains"])
    host = urllib.parse.urlsplit(url).hostname
    domain = fs.registrable_domain(host)
    submit = payload.get("submit") is True
    local = policy.demo(url)
    if submit:
        policy.deliverable(url)
    if intake.is_shortener(url):
        raise ValueError("Используйте конечный адрес вместо короткой ссылки.")
    before = casefile.load(host)
    data = before.get("collections", {}).get(url, {})
    saved = before.get("descriptions", {}).get(url, data)
    texts = {
        k: (payload.get(k, saved.get(k, "")) or "").strip()[:4500] for k in ("ru", "en")
    }
    info = (
        dict(
            domain=domain,
            host=host,
            url=url,
            ips=[],
            ns=[],
            registrar="Учебная среда",
            registrar_abuse=[],
            ip_abuse=[],
            cloudflare=False,
        )
        if local
        else fs.recon(url)
    )
    info.update(brand=policy.BRAND, **texts)
    sender = cfg["smtp_from"] or cfg["reporter_email"]
    name = cfg["smtp_name"] or cfg["reporter_name"]
    operator = cfg["operator"] or cfg["reporter_name"] or "Оператор"
    values = dict(
        url=url,
        domain=domain,
        brand=policy.BRAND,
        email=sender,
        name=name,
        comment=policy.BRAND
        + " — "
        + (texts["en"] or texts["ru"] or "Please review this URL."),
    )
    shots = (
        [
            Path(REPORTS) / host / "evidence" / data["id"] / s["file"]
            for s in data.get("shots", [])
        ]
        if payload.get("attach")
        else []
    )
    with REPORT_LOCK:
        apply_env(cfg)
        for a, e in before.get("emails", {}).items():
            if not local and e["label"].startswith(
                ("registrar", "network", "Регистратор", "Хостинг")
            ):
                bucket = (
                    "registrar_abuse"
                    if e["label"].startswith(("registrar", "Регистратор"))
                    else "ip_abuse"
                )
                if a not in info[bucket]:
                    info[bucket].append(a)
        prior = casefile.load(host)
        accepted = set(prior.get("accepted_apis", {}).get(url, {}))
        known_forms = prior.get("form_results", {}).get(url, {})
        if known_forms.get("netcraft", {}).get("verified"):
            accepted.add("Netcraft")
        sites = []
        notices = []
        if payload.get("do_browser"):
            for site in SITES:
                sid = site["id"]
                if site["skip"] or sid not in payload.get("site_ids", []):
                    continue
                if known_forms.get(sid, {}).get("verified") or (
                    sid == "netcraft" and "Netcraft" in accepted
                ):
                    notices.append(
                        site["name"]
                        + " уже подтвердил получение. Повторная форма исключена."
                    )
                else:
                    sites.append(sid)
        # Enabling the preference alone never authorizes disclosure to the API.
        prefer = (
            cfg.get("netcraft_api_first") == "on"
            and payload.get("prefer_netcraft") is True
            and "netcraft" in sites
        )
        # The Netcraft mailbox is a fallback, not a second delivery of the same report.
        omit_netcraft = not local and (
            "Netcraft" in accepted
            or "netcraft" in sites
            or (payload.get("do_apis") and sender)
        )
        if omit_netcraft and payload.get("do_emails", True):
            notices.append(
                "Отдельное письмо в Netcraft исключено, чтобы избежать дубля."
            )
        emls = (
            fs.build_emls(
                info,
                outdir or os.path.join(REPORTS, host),
                cfg,
                shots,
                omit_netcraft=omit_netcraft,
            )
            if payload.get("do_emails", True)
            else []
        )
        recipients = {e[1] for e in emls}
        remote, imap_warning = (
            mailer.sent_matches(cfg, domain, recipients) if not local else (set(), None)
        )
        if submit and imap_warning:
            raise ValueError(imap_warning)
        duplicates = sorted((casefile.duplicates(domain) & recipients) | remote)
        if (
            submit
            and duplicates
            and set(duplicates) - set(payload.get("approved_duplicates", []))
        ):
            return dict(duplicates=duplicates, url=url)
        if (
            submit
            and emls
            and cfg["smtp_host"]
            and (
                "@" not in sender or not cfg["operator"].strip() or not cfg["smtp_from"]
            )
        ):
            raise ValueError("Для SMTP заполните адрес отправителя и имя оператора.")
        rows = []
        for path, addr, label, subject, body in emls:
            links = (
                {}
                if local
                else fs.compose_links(addr, subject, body, sender, cfg["gmail_index"])
            )
            rows.append(
                dict(
                    to=addr,
                    label=label,
                    status="Черновик",
                    subject=subject,
                    body=body,
                    file=os.path.relpath(path, HERE),
                    download="/download/" + host + "/" + Path(path).name,
                    **links,
                )
            )
        apis = (
            do_apis(url, submit, not payload.get("do_apis"), accepted)
            if payload.get("do_apis") or prefer
            else []
        )
        netcraft = next((a for a in apis if a["name"] == "Netcraft"), None)
        if submit and "netcraft" in sites and netcraft and netcraft["status"] != "SKIP":
            sites.remove("netcraft")
            notices.append(
                "Netcraft принял запрос через API. Форма не нужна."
                if netcraft["status"] == "OK"
                else "Netcraft не подтвердил приём. Проверьте ответ. Автоматического повтора через форму не будет."
            )
        with casefile.LOCK:
            c = casefile.record_run(host, url, info, apis, rows, policy.BRAND)
            c.setdefault("descriptions", {})[url] = texts
            casefile.save(c)
        if submit and emls and cfg["smtp_host"]:
            results = mailer.send(
                emls,
                cfg,
                lambda addr, status: casefile.log_mail(
                    host, addr, operator, status, url
                ),
            )
            for row in rows:
                row["status"] = results[row["to"]]
        browser = {"started": False}
        if submit and payload.get("do_browser") and sites:
            browser = start_browser(url, values, sites, host)
        record = dict(
            ts=casefile.now(),
            url=url,
            recon=info,
            apis=apis,
            emails=rows,
            browser=browser,
            notices=notices,
            duplicates=duplicates,
            imap_warning=imap_warning,
            submitted=submit,
            values=values,
            attachments=len(shots),
            manual=[] if local else fs.manual_forms(info),
        )
        with open(RUNS_LOG, "a", encoding="utf8") as f:
            f.write(json.dumps(record) + "\n")
        return record


BROWSER_LOCK = threading.RLock()


def browser_status():
    with BROWSER_LOCK:
        is_open = bool(STATE["browser_thread"] and STATE["browser_thread"].is_alive())
        tabs = list(STATE["live"].values())
        ready = [
            t
            for t in tabs
            if t.get("state") == "ready"
            and t.get("can_autosubmit")
            and not t.get("manual")
        ]
        return dict(
            open=is_open,
            session=STATE.get("session"),
            url=STATE.get("form_url", ""),
            demo=STATE.get("demo", False),
            tabs=tabs,
            total=STATE.get("total", 0),
            waiting=sum(
                t.get("state") in ("captcha", "unconfirmed") and t.get("manual", False)
                for t in tabs
            ),
            confirmed=sum(bool(t.get("verified")) for t in tabs),
            ready=len(ready) if is_open else 0,
        )


def browser_command(payload, action):
    with BROWSER_LOCK:
        info = browser_status()
        if (
            not info["open"]
            or STATE["stop"].is_set()
            or payload.get("session") != info["session"]
        ):
            raise ValueError("Сеанс завершён или изменился. Обновите страницу.")
        if action == "close":
            STATE["stop"].set()
            return dict(closed=True)
        if action == "submit":
            policy.deliverable(info["url"])
            if info["demo"]:
                raise ValueError("Учебные формы отправляются только вручную.")
            # A confirmation only authorizes the stages that the operator saw.
            expected = payload.get("stages", {})
            tabs = [
                t
                for t in info["tabs"]
                if t.get("state") == "ready"
                and not t.get("manual")
                and t.get("can_autosubmit")
                and expected.get(t["site"]) == t["stage"]
            ]
        elif action in ("focus", "skip", "check"):
            tabs = [
                t
                for t in info["tabs"]
                if t.get("site") == payload.get("site")
                and t["state"] not in form_queue.FINAL
            ]
        else:
            raise ValueError("Неизвестное действие")
        if not tabs:
            raise ValueError("Состояние формы изменилось. Проверьте очередь.")
        if STATE["commands"].qsize() + len(tabs) > 40:
            raise ValueError("Подождите завершения предыдущей операции.")
        for tab in tabs:
            STATE["commands"].put_nowait((action, tab["site"], tab["stage"]))
        return dict(queued=len(tabs))


def start_browser(url, values, site_ids, host, *, demo=False):
    cfg = load_config()
    url = policy.target(url) if demo else policy.deliverable(url)
    if demo != policy.demo(url) or host != urllib.parse.urlsplit(url).hostname:
        raise ValueError("Некорректный адрес формы")
    with BROWSER_LOCK:
        if browser_status()["open"] or STATE["detect"]["running"]:
            return {
                "error": "Сначала закройте предыдущие формы или завершите поиск в Gmail."
            }
        commands = queue.Queue(maxsize=40)
        stop = threading.Event()
        session = secrets.token_hex(12)
        total = 2 if demo else len(site_ids)
        STATE.update(
            host=host,
            session=session,
            commands=commands,
            stop=stop,
            live={},
            total=total,
            demo=demo,
            form_url=url,
        )

        def publish(e):
            e.update(session=session, operator=cfg.get("operator") or "Оператор")
            with BROWSER_LOCK:
                STATE["live"][e["site"]] = e
            casefile.record_vendor(host, e)

        def open_forms():
            try:
                automate.run(
                    url,
                    values,
                    site_ids,
                    stop_event=stop,
                    commands=commands,
                    on_result=publish,
                    auto_focus=demo or cfg["captcha_queue"] == "on",
                    demo=demo,
                    learn=not demo,
                )
            except Exception:
                with BROWSER_LOCK:
                    STATE["live"]["browser"] = dict(
                        site="browser",
                        name="Браузер",
                        state="error",
                        status="Не удалось открыть формы. Проверьте Chromium и графический сеанс.",
                        note="",
                    )

        t = threading.Thread(target=open_forms, daemon=True)
        STATE["browser_thread"] = t
        t.start()
        return dict(started=True, count=total, session=session)


# ---------------------------------------------------------------- live monitor


def check_one(host, touch=False):
    c = casefile.load(host)
    if not c.get("host") or policy.demo(c["url"]):
        return None
    policy.deliverable(c["url"])
    recon = c.get("recon") or {}
    apply_env(load_config())
    res = status.check(
        c.get("url") or f"https://{host}/",
        host,
        recon.get("domain") or fs.registrable_domain(host),
        known_ns=recon.get("ns"),
        touch_site=False,
    )
    casefile.record_check(host, res)
    return res


def monitor_loop():
    """Re-check every case that is not already down, on the configured interval.
    A case that has gone down stops being polled - nothing left to learn."""
    while not STATE["monitor_stop"].is_set():
        cfg = load_config()
        if cfg.get("monitor") == "on":
            touch = cfg.get("monitor_touch") == "on"
            for c in casefile.all_cases():
                if STATE["monitor_stop"].is_set():
                    break
                if policy.demo(c["url"]):
                    continue
                if (c.get("takedown") or {}).get("state") == "down":
                    continue
                try:
                    STATE["monitor_now"] = c["host"]
                    before = (c.get("takedown") or {}).get("state")
                    res = check_one(c["host"], touch)
                    if res:
                        notify.on_state(
                            c["host"],
                            c.get("url"),
                            before,
                            res["state"],
                            enabled=cfg.get("notify") == "on",
                        )
                except Exception:
                    pass
            for c in casefile.all_cases():
                if escalate.readiness(c).get("ready"):
                    notify.once(
                        f"icann:{c['host']}",
                        "reactor",
                        f"{c['host']}: срок ответа регистратора истёк. "
                        "Жалоба в ICANN готова.",
                        enabled=cfg.get("notify") == "on",
                    )
            STATE["monitor_now"] = ""
            STATE["monitor_last"] = datetime.now(timezone.utc).isoformat()
        try:
            mins = max(2, int(load_config().get("monitor_minutes") or 15))
        except ValueError:
            mins = 15
        STATE["monitor_stop"].wait(mins * 60)


def clipboard_loop():
    """Watch the clipboard for phishing links so you never have to paste by hand.

    Off by default and explicitly toggled: this reads your clipboard continuously.
    Only extracted URLs are kept - the clipboard text itself is never stored, never
    logged and never leaves the machine."""
    import subprocess

    last = None
    while not STATE["clip_stop"].is_set():
        if load_config().get("clipboard") == "on":
            try:
                txt = subprocess.run(
                    ["pbpaste"], capture_output=True, text=True, timeout=5
                ).stdout
            except Exception:
                txt = ""
            if txt and txt != last:
                last = txt
                known = [c.get("host") for c in casefile.all_cases()]
                found = intake.parse(txt[:4000], known, allow_touch=False)
                fresh = [t for t in found["targets"] if not t["already_reported"]]
                if fresh:
                    STATE["clip_hits"] = {
                        "targets": fresh,
                        "lures": found["lures"],
                        "seen": datetime.now(timezone.utc).isoformat(),
                    }
        STATE["clip_stop"].wait(2)


def read_runs(limit=50):
    runs = []
    for path in (RUNS_LOG,):
        if os.path.exists(path):
            for line in open(path):
                try:
                    runs.append(json.loads(line))
                except ValueError:
                    pass
    return list(reversed(runs))[:limit]


# --------------------------------------------------------------------- server


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass  # quiet

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        # The page and its data change constantly while a case is live. Without this
        # the browser happily serves a cached dashboard and you read stale state.
        self.send_header(
            "Cache-Control", "no-store, no-cache, must-revalidate, max-age=0"
        )
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        self.end_headers()
        self.wfile.write(data)

    def allowed(self):
        host = self.headers.get("Host", "")
        return (
            host
            in (
                f"127.0.0.1:{self.server.server_port}",
                f"localhost:{self.server.server_port}",
            )
            and self.headers.get("Origin", "http://" + host) == "http://" + host
            and self.headers.get("Sec-Fetch-Site") not in ("cross-site", "same-site")
        )

    def do_GET(self):
        if not self.allowed():
            return self._send(403, {"error": "Только локальный доступ"})
        route = urllib.parse.urlparse(self.path).path
        if route in ("/", "/index.html"):
            html = open(os.path.join(HERE, "ui.html"), "rb").read()
            stamp = str(int(os.path.getmtime(os.path.join(HERE, "ui.html"))))
            html = html.replace(b"__BUILD__", stamp.encode())
            return self._send(200, html, "text/html; charset=utf-8")
        if route.startswith("/download/"):
            rel = urllib.parse.unquote(route[len("/download/") :])
            full = os.path.realpath(os.path.join(REPORTS, rel))

            if (
                not full.startswith(os.path.realpath(REPORTS) + os.sep)
                or not full.endswith((".zip", ".eml", ".jpg"))
                or not os.path.isfile(full)
            ):
                return self._send(404, {"error": "Не найдено"})
            data = Path(full).read_bytes()
            if full.endswith(".jpg"):
                return self._send(200, data, "image/jpeg")
            self.send_response(200)
            self.send_header(
                "Content-Type",
                "application/zip" if full.endswith(".zip") else "message/rfc822",
            )
            self.send_header("Content-Length", str(len(data)))
            self.send_header(
                "Content-Disposition",
                f'attachment; filename="{os.path.basename(full)}"',
            )
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            return

        if route == "/api/bootstrap":
            return self._send(
                200,
                {
                    "config": public_config(),
                    "sites": SITES,
                    "countries": channels.countries(),
                    "channels": channels.all_entries(load_config().get("country", "")),
                    "build": str(int(os.path.getmtime(os.path.join(HERE, "ui.html")))),
                },
            )
        if route == "/api/runs":
            return self._send(200, {"runs": read_runs()})
        if route == "/api/detect-status":
            return self._send(200, {**STATE["detect"], "config": public_config()})

        if route == "/api/clipboard":
            return self._send(
                200,
                {
                    "on": load_config().get("clipboard") == "on",
                    "hit": STATE["clip_hits"],
                },
            )

        if route == "/api/monitor-status":
            cfg = load_config()
            return self._send(
                200,
                {
                    "on": cfg.get("monitor") == "on",
                    "minutes": cfg.get("monitor_minutes"),
                    "touch": cfg.get("monitor_touch") == "on",
                    "checking": STATE["monitor_now"],
                    "last_sweep": STATE["monitor_last"],
                    "cases": [casefile.summary(c) for c in casefile.all_cases()],
                },
            )

        if route == "/api/browser-status":
            return self._send(200, browser_status())
        return self._send(404, {"error": "Не найдено"})

    def do_POST(self):
        if not self.allowed() or self.headers.get_content_type() != "application/json":
            return self._send(403, {"error": "Недопустимый запрос"})
        try:
            self.handle_api()
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            msg = str(exc)
            self._send(
                400,
                {
                    "error": msg
                    if re.match("^[А-Я]", msg)
                    and not any(k in msg for k in ("\n", "\r"))
                    else "Проверьте ссылку и параметры."
                },
            )
        except Exception:
            self._send(
                500,
                {
                    "error": "Не удалось выполнить запрос. Проверьте настройки и повторите попытку."
                },
            )

    def handle_api(self):
        route = urllib.parse.urlparse(self.path).path
        length = int(self.headers.get("Content-Length", 0))
        if not 0 <= length <= 750000:
            raise ValueError()
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return self._send(400, {"error": "Неверный JSON"})

        if route == "/api/intake":
            known = [c.get("host") for c in casefile.all_cases()]
            return self._send(
                200,
                intake.parse(
                    payload.get("text", ""),
                    known,
                    allow_touch=payload.get("expand", True),
                ),
            )

        if "host" in payload:
            casefile.case_path(payload["host"])
        if route == "/api/smtp-test":
            return self._send(200, mailer.check(merged(payload)))
        if route == "/api/channels":
            url = policy.target(payload["url"])
            return self._send(
                200,
                {
                    "url": url,
                    "entries": channels.all_entries(load_config()["country"], url),
                    "demo": policy.demo(url),
                },
            )
        if route == "/api/investigate":
            return self._send(
                200,
                investigation(
                    payload["url"],
                    payload.get("force", False),
                    payload.get("start", True),
                ),
            )
        if route == "/api/report":
            return self._send(200, report(payload))
        if route == "/api/report-batch":
            out = []
            for item in payload["targets"][:25]:
                try:
                    out.append(report(dict(item, submit=False, do_browser=False)))
                except Exception:
                    out.append(
                        {
                            "url": item.get("url"),
                            "error": "Не удалось подготовить жалобу",
                        }
                    )
            return self._send(200, dict(results=out))

        if route == "/api/clipboard-set":
            cfg = load_config()
            cfg["clipboard"] = "on" if payload.get("on") else "off"
            save_config(cfg)
            if cfg["clipboard"] == "on":
                if not STATE.get("clip_thread") or not STATE["clip_thread"].is_alive():
                    STATE["clip_thread"] = threading.Thread(
                        target=clipboard_loop, daemon=True
                    )
                    STATE["clip_thread"].start()
            else:
                STATE["clip_hits"] = None
            return self._send(200, {"on": cfg["clipboard"] == "on"})

        if route == "/api/clipboard-clear":
            STATE["clip_hits"] = None
            return self._send(200, {"cleared": True})

        if route == "/api/notify-test":
            ok = notify.send("reactor", "Уведомления работают", "test")
            return self._send(200, {"sent": ok})

        if route == "/api/bundle":
            host = payload.get("host", "")
            try:
                path, contents = bundle.build(host)
            except FileNotFoundError:
                return self._send(404, {"error": "Дело не найдено"})
            return self._send(
                200,
                {
                    "file": os.path.basename(path),
                    "path": os.path.relpath(path, HERE),
                    "contents": contents,
                    "download": "/download/"
                    + urllib.parse.quote(os.path.relpath(path, REPORTS)),
                },
            )

        if route == "/api/campaigns":
            cases = casefile.all_cases()
            groups = campaigns.build(cases)
            by_host = {c["host"]: c for c in cases}
            for g in groups:
                g["complaint"] = campaigns.complaint(g, by_host)
            return self._send(200, {"groups": groups, "cases": len(cases)})

        if route == "/api/escalation":
            c = casefile.load(payload.get("host", ""))
            if not c.get("host"):
                return self._send(404, {"error": "Дело не найдено"})
            r = escalate.readiness(c)
            return self._send(
                200,
                {**r, "form": escalate.ICANN_FORM, "text": escalate.complaint_text(c)},
            )

        if route == "/api/monitor":
            cfg = load_config()
            for k in ("monitor", "monitor_minutes", "monitor_touch"):
                if k in payload:
                    cfg[k] = payload[k]
            save_config(cfg)
            if cfg.get("monitor") == "on":
                STATE["monitor_stop"].set()  # wake the sleeper so it starts now
                STATE["monitor_stop"] = threading.Event()
                if (
                    not STATE.get("monitor_thread")
                    or not STATE["monitor_thread"].is_alive()
                ):
                    STATE["monitor_thread"] = threading.Thread(
                        target=monitor_loop, daemon=True
                    )
                    STATE["monitor_thread"].start()
            return self._send(200, {"config": public_config()})

        if route == "/api/config":
            save_config(merged(payload))
            return self._send(200, {"config": public_config()})

        if route == "/api/switch":
            cfg = load_config()
            cfg["active"] = int(payload.get("active", 0))
            save_config(cfg)
            return self._send(200, {"config": public_config()})

        if route == "/api/demo-forms":
            url = policy.target(payload["url"])
            if not policy.demo(url):
                raise ValueError("Выберите один из трёх учебных адресов.")
            return self._send(
                200,
                start_browser(
                    url, {}, [], urllib.parse.urlsplit(url).hostname, demo=True
                ),
            )
        if route == "/api/submit-all":
            return self._send(200, browser_command(payload, "submit"))
        if route == "/api/form-action":
            if payload.get("action") not in ("focus", "skip", "check"):
                raise ValueError("Неизвестное действие")
            return self._send(200, browser_command(payload, payload.get("action")))
        if route == "/api/close-browser":
            return self._send(200, browser_command(payload, "close"))

        if route == "/api/recipes":
            out = []
            for s_ in SITES:
                p_ = automate.recipe_path(s_["id"])
                out.append(
                    {
                        "id": s_["id"],
                        "name": s_["name"],
                        "steps": len(automate.load_recipe(s_["id"])),
                        "updated": (
                            json.load(open(p_)).get("updated")
                            if os.path.exists(p_)
                            else None
                        ),
                    }
                )
            return self._send(200, {"recipes": out})

        if route == "/api/forget":
            p_ = automate.recipe_path(payload.get("id", ""))
            if os.path.exists(p_):
                os.remove(p_)
            return self._send(200, {"forgotten": payload.get("id")})

        if route == "/api/detect-slots":
            if STATE["detect"]["running"]:
                return self._send(400, {"error": "Поиск уже запущен"})
            if STATE["browser_thread"] and STATE["browser_thread"].is_alive():
                return self._send(
                    400,
                    {
                        "error": "Закройте формы перед поиском. "
                        "Нужен тот же профиль браузера."
                    },
                )
            threading.Thread(target=run_detection, daemon=True).start()
            return self._send(200, {"started": True})

        if route == "/api/history":
            return self._send(
                200, {"cases": [casefile.summary(c) for c in casefile.all_cases()]}
            )

        if route == "/api/case":
            return self._send(200, {"case": casefile.load(payload.get("host", ""))})

        if route == "/api/mark-sent":
            c = casefile.load(payload["host"])
            policy.deliverable(c["url"])
            if payload["to"] not in c["emails"]:
                raise ValueError()
            return self._send(
                200,
                {
                    "case": casefile.log_mail(
                        c["host"],
                        payload["to"],
                        load_config()["operator"] or "Оператор",
                        "MANUAL",
                        c["url"],
                    )
                },
            )
        if route == "/api/recheck":
            res = check_one(payload["host"])
            return self._send(
                200, {"case": casefile.load(payload["host"]), "check": res}
            )

        return self._send(404, {"error": "Не найдено"})


if __name__ == "__main__":
    os.makedirs(REPORTS, exist_ok=True)
    if not os.path.exists(CONFIG):
        save_config(DEFAULT_CONFIG)
    else:
        os.chmod(CONFIG, 0o600)
    if load_config().get("monitor") == "on":
        STATE["monitor_thread"] = threading.Thread(target=monitor_loop, daemon=True)
        STATE["monitor_thread"].start()
    if load_config().get("clipboard") == "on":
        STATE["clip_thread"] = threading.Thread(target=clipboard_loop, daemon=True)
        STATE["clip_thread"].start()
    srv = ThreadingHTTPServer((os.getenv("REACTOR_HOST", "127.0.0.1"), PORT), Handler)
    print(f"reactor GUI -> http://127.0.0.1:{PORT}   (localhost only, Ctrl-C to stop)")
    try:
        if not os.getenv("REACTOR_NO_OPEN"):
            webbrowser.open(f"http://127.0.0.1:{PORT}")
    except Exception:
        pass
    srv.serve_forever()
