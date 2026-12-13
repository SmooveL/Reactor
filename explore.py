"""Этап «exploration» — безопасный анализ фишингового сайта после разведки.

Открывает URL в изолированном одноразовом контексте Playwright (десктоп +
мобильная версия), читает DOM, собирает признаки для описания (формы и поля
ввода, внешние домены, платёжные виджеты), перебирает внутренние переходы
обходом в глубину с возвратом и снимает скриншоты новых страниц.

Защитные правила (задача 3.5 ТЗ):
- отдельный одноразовый контекст без cookies, скачиваний и уведомлений;
- блокировка переходов и редиректов на локальные и частные IP;
- лимиты: не более 10 страниц и 90 секунд на ресурс;
- поддержка необязательного прокси из config.json;
- не кликает submit/вход/отправить и не вводит реальные данные;
- при обнаружении CAPTCHA останавливает обход;
- переходит только по ссылкам внутри того же регистрируемого домена.
"""
import asyncio
import ipaddress
import json
import os
import re
import socket
import time
import urllib.parse
from datetime import datetime, timezone

import reactor as fs
import policy
from form_queue import SNAPSHOT, PROTECTED

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(HERE, "config.json")

DEFAULT_MAX_PAGES = 10
DEFAULT_MAX_CLICKS = 25
DEFAULT_MAX_SECONDS = 90
NAV_TIMEOUT_MS = 20000
SETTLE_MS = 1200

DESKTOP_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
MOBILE_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1"
)

# Кнопки отправки/авторизации, которые нельзя нажимать автоматически
SUBMIT_PAT = re.compile(
    r"submit|send|отправить|пожаловаться|зарегистрировать|подтвердить|"
    r"sign\s*up|login|log\s*in|войти|авториз|оплатить",
    re.I,
)
NON_NAV_PAT = re.compile(r"^(mailto:|tel:|javascript:|#|data:)", re.I)
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

COOKIE_SELECTORS = [
    "button:has-text('Принять')",
    "button:has-text('Согласен')",
    "button:has-text('Хорошо')",
    "button:has-text('Закрыть')",
    "button:has-text('Accept all')",
    "button:has-text('Accept')",
    "button:has-text('Reject all')",
    "button:has-text('Decline')",
]

PAYMENT_HINTS = (
    "yookassa", "yoomoney", "tinkoff", "tbank", "sberbank", "sberpay",
    "cloudpayments", "robokassa", "paykeeper", "unitpay", "qiwi",
    "stripe", "paypal", "payform", "cvv", "cvc", "sbp", "сбп",
)

COLLECT_JS = """() => {
  const host = location.hostname.toLowerCase();
  const readInput = el => ({
    tag: el.tagName.toLowerCase(),
    type: (el.type || el.tagName).toLowerCase(),
    name: el.name || '',
    id: el.id || '',
    placeholder: (el.placeholder || '').slice(0, 80),
    autocomplete: el.autocomplete || ''
  });

  const forms = [...document.querySelectorAll('form')].map((f, idx) => ({
    index: idx,
    action: f.getAttribute('action') || '',
    method: (f.getAttribute('method') || 'get').toLowerCase(),
    inputs: [...f.querySelectorAll('input, textarea, select')].map(readInput)
  }));

  const orphan_inputs = [...document.querySelectorAll('input, textarea')]
    .filter(el => !el.closest('form'))
    .map(readInput);

  const ext = new Set();
  const addExt = raw => {
    if (!raw) return;
    try {
      const u = new URL(raw, location.href);
      if ((u.protocol === 'http:' || u.protocol === 'https:') &&
          u.hostname.toLowerCase() !== host) {
        ext.add(u.hostname.toLowerCase());
      }
    } catch (e) {}
  };
  document.querySelectorAll('script[src], iframe[src], a[href], form[action]').forEach(el => {
    addExt(el.getAttribute('src') || el.getAttribute('href') || el.getAttribute('action'));
  });

  const iframes = [...document.querySelectorAll('iframe[src]')]
    .map(el => el.getAttribute('src') || '')
    .filter(Boolean)
    .slice(0, 20);

  return {
    title: document.title || '',
    text: (document.body ? document.body.innerText : '').slice(0, 4000),
    forms,
    orphan_inputs,
    external_domains: [...ext].sort().slice(0, 50),
    iframes,
    links: [...document.querySelectorAll('a[href]')].map(a => ({
      text: (a.innerText || a.getAttribute('aria-label') || '').trim().slice(0, 80),
      href: a.href,
      visible: !!(a.offsetParent || a.getClientRects().length)
    })).filter(a => a.visible),
    buttons: [...document.querySelectorAll('button, input[type=submit], [role=button]')].map(b => ({
      text: (b.innerText || b.value || b.getAttribute('aria-label') || '').trim().slice(0, 80),
      disabled: !!b.disabled || b.getAttribute('aria-disabled') === 'true',
      tag: b.tagName.toLowerCase()
    }))
  };
}"""

DOM_STATE_JS = """() => (document.body ? document.body.innerText : '') + '\\n' + location.href"""


def now():
    return datetime.now(timezone.utc).isoformat()


def urllib_parse_hostname(url):
    try:
        return (urllib.parse.urlparse(url or "").hostname or "").lower()
    except Exception:
        return ""


def slugify(url):
    host = urllib_parse_hostname(url) or "target"
    if IP_RE.match(host):
        return "ip-" + re.sub(r"\.", "-", host)
    h = fs.registrable_domain(host) or host
    return re.sub(r"[^a-z0-9а-яё]+", "-", h.lower()).strip("-")[:40] or "target"


def same_registrable(url, base_url):
    """Строго тот же регистрируемый домен (с учётом поддоменов)."""
    a = urllib_parse_hostname(url)
    b = urllib_parse_hostname(base_url)
    if not a or not b:
        return False
    if IP_RE.match(a) or IP_RE.match(b):
        return a == b
    return fs.registrable_domain(a) == fs.registrable_domain(b)


def _ip_blocked(ip):
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def is_private_host(host):
    """True для localhost, локальных доменов и любых приватных/служебных IP."""
    h = (host or "").strip().lower().strip("[]").rstrip(".")
    if not h:
        return True
    if h == "localhost" or h.endswith(".localhost") or h.endswith(".local"):
        return True
    try:
        return _ip_blocked(ipaddress.ip_address(h))
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(h, None)
    except OSError:
        return True
    for info in infos:
        try:
            if _ip_blocked(ipaddress.ip_address(info[4][0])):
                return True
        except ValueError:
            continue
    return False


def load_proxy(config_path=None):
    """Читает необязательный прокси (investigate_proxy / proxy) из config.json."""
    path = config_path or CONFIG_PATH
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception:
        return None
    raw = cfg.get("investigate_proxy") or cfg.get("proxy")
    if isinstance(raw, str) and raw.strip():
        return {"server": raw.strip()}
    if isinstance(raw, dict) and raw.get("server"):
        return raw
    return None


def detect_sensitive_fields(forms, orphan_inputs=()):
    """Классифицирует найденные поля форм (пароль, код, карта, телефон, логин)."""
    all_inputs = list(orphan_inputs or ())
    for f in forms or ():
        all_inputs.extend(f.get("inputs") or ())
    found = set()
    for inp in all_inputs:
        sig = " ".join([
            inp.get("type", ""),
            inp.get("name", ""),
            inp.get("id", ""),
            inp.get("placeholder", ""),
            inp.get("autocomplete", ""),
        ]).lower()
        if inp.get("type") == "password" or re.search(r"pass|парол", sig):
            found.add("password")
        if re.search(r"\botp\b|sms|смс|код|pin|confirm.?code|verification", sig):
            found.add("code")
        if re.search(r"card|карт|pan|cvv|cvc|cc-number|expir|срок", sig):
            found.add("card")
        if re.search(r"phone|телефон|\btel\b", sig):
            found.add("phone")
        if inp.get("type") == "email" or re.search(r"e-?mail|почт|login|логин", sig):
            found.add("login_or_email")
    return sorted(found)


def detect_payment_widgets(external_domains, iframes, text):
    hay = " ".join(list(external_domains or ()) + list(iframes or ()) + [text or ""]).lower()
    return sorted({h for h in PAYMENT_HINTS if h in hay})


class Explorer:
    """Открывает сайт в изолированном браузере, снимает десктопные и мобильные
    скриншоты, собирает признаки страниц и обходит внутренние переходы."""

    def __init__(self, url, outdir, max_pages=DEFAULT_MAX_PAGES,
                 max_clicks=DEFAULT_MAX_CLICKS, headless=True,
                 max_seconds=DEFAULT_MAX_SECONDS, allow_private=False, proxy=None):
        self.url = url
        self.outdir = outdir
        self.max_pages = max(1, min(int(max_pages), DEFAULT_MAX_PAGES))
        self.max_clicks = max(0, int(max_clicks))
        self.max_seconds = max(10, min(int(max_seconds), DEFAULT_MAX_SECONDS))
        self.headless = headless
        self.allow_private = bool(allow_private)
        self.proxy = proxy if proxy is not None else load_proxy()
        self.pages_dir = os.path.join(outdir, "pages")
        os.makedirs(self.pages_dir, exist_ok=True)
        self.slug = slugify(url)
        self.pages = []
        self.notes = []
        self.signals = {}
        self.visited_urls = set()

    def _time_left(self, deadline):
        return deadline - time.monotonic()

    async def _new_isolated_context(self, browser, mobile=False):
        ctx_args = {
            "viewport": {"width": 390, "height": 844} if mobile else {"width": 1280, "height": 800},
            "user_agent": MOBILE_UA if mobile else DESKTOP_UA,
            "accept_downloads": False,
            "permissions": [],
            "service_workers": "block",
            "locale": "ru-RU",
        }
        if mobile:
            ctx_args["is_mobile"] = True
            ctx_args["has_touch"] = True
        if self.proxy:
            ctx_args["proxy"] = self.proxy

        ctx = await browser.new_context(**ctx_args)

        async def route_guard(route):
            if route.request.method not in ("GET", "HEAD"):
                return await route.abort("blockedbyclient")
            req_url = route.request.url
            parsed = urllib.parse.urlparse(req_url)
            if parsed.scheme in ("http", "https") and not self.allow_private:
                if policy.official(parsed.hostname) or is_private_host(parsed.hostname):
                    self.notes.append(f"заблокирован запрос на приватный адрес: {parsed.hostname}")
                    await route.abort("blockedbyclient")
                    return
            await route.continue_()

        await ctx.route("**/*", route_guard)
        return ctx

    async def _close_cookies(self, page):
        for sel in COOKIE_SELECTORS:
            try:
                btn = page.locator(sel).first
                if await btn.is_visible(timeout=300):
                    await btn.click(timeout=1000)
                    await page.wait_for_timeout(350)
                    return
            except Exception:
                pass

    async def _collect(self, page):
        return await page.evaluate(COLLECT_JS)

    async def _record(self, page, on_page, device="desktop"):
        data = await self._collect(page)
        idx = len(self.pages) + 1
        suffix = "-mobile" if device == "mobile" else ""
        fname = f"{idx:02d}{suffix}-{self.slug}.png"
        path = os.path.join(self.pages_dir, fname)
        await page.screenshot(path=path, full_page=True)

        forms = data.get("forms") or []
        orphans = data.get("orphan_inputs") or []
        ext_domains = data.get("external_domains") or []
        iframes = data.get("iframes") or []
        raw_text = (data.get("text") or "").replace("\n", " ")

        rec = {
            "index": idx,
            "device": device,
            "url": page.url,
            "title": data.get("title") or "",
            "text": raw_text[:600],
            "full_text": raw_text[:4000],
            "forms": forms,
            "sensitive_fields": detect_sensitive_fields(forms, orphans),
            "external_domains": ext_domains,
            "iframes": iframes,
            "payment_widgets": detect_payment_widgets(ext_domains, iframes, raw_text),
            "shot": os.path.relpath(path, HERE),
            "ts": now(),
        }
        self.pages.append(rec)
        if on_page:
            on_page(rec)
        return rec

    async def _targets(self, page):
        """Видимые переходные элементы: ссылки внутри домена + не-disabled кнопки."""
        out = []
        try:
            elements = await page.query_selector_all("a[href], button, [role=button]")
        except Exception:
            return out
        for el in elements:
            try:
                if not await el.is_visible():
                    continue
                tag = await el.evaluate("e => e.tagName.toLowerCase()")
                try:
                    text = (await el.inner_text() or "").strip()
                except Exception:
                    text = (await el.evaluate(
                        "e => e.value || e.getAttribute('aria-label') || ''")) or ""
                text = text[:80]
                disabled = await el.evaluate(
                    "e => e.disabled || e.getAttribute('aria-disabled') === 'true'")
                if disabled:
                    continue
                href = ""
                if tag == "a":
                    href = (await el.evaluate("e => e.href") or "").strip()
                if SUBMIT_PAT.search(text or href):
                    continue
                if tag == "a":
                    if not href or NON_NAV_PAT.match(href):
                        continue
                    if not same_registrable(href, self.url):
                        continue
                    out.append({"kind": "a", "text": text, "href": href, "el": el})
                else:
                    out.append({"kind": "button", "text": text, "el": el})
            except Exception:
                continue
        seen, uniq = set(), []
        for t in out:
            key = (t["kind"], t["text"], t.get("href", ""))
            if key in seen:
                continue
            seen.add(key)
            uniq.append(t)
        return uniq

    async def _has_captcha(self, page):
        try:
            return (await page.evaluate(SNAPSHOT, PROTECTED))["captcha"]
        except Exception:
            return True

    async def _goto(self, page, url, deadline):
        rem_ms = int(self._time_left(deadline) * 1000)
        if rem_ms <= 1000:
            return False
        try:
            await page.goto(url, wait_until="domcontentloaded",
                            timeout=min(NAV_TIMEOUT_MS, rem_ms))
            await page.wait_for_timeout(SETTLE_MS)
            return True
        except Exception as e:
            self.notes.append(f"переход/возврат не удался: {type(e).__name__}")
            return False

    def _build_signals(self):
        all_forms = []
        fields, ext, iframes, payments = set(), set(), set(), set()
        for p in self.pages:
            all_forms.extend(p.get("forms") or ())
            fields.update(p.get("sensitive_fields") or ())
            ext.update(p.get("external_domains") or ())
            iframes.update(p.get("iframes") or ())
            payments.update(p.get("payment_widgets") or ())
        first = self.pages[0] if self.pages else {}
        desktop_pages = [p for p in self.pages if p.get("device") != "mobile"]
        last = desktop_pages[-1] if desktop_pages else first
        return {
            "url": self.url,
            "final_url": last.get("url") or self.url,
            "title": first.get("title") or "",
            "text": " ".join(p.get("text") or "" for p in desktop_pages)[:4000],
            "forms_count": len(all_forms),
            "sensitive_fields": sorted(fields),
            "external_domains": sorted(ext),
            "iframes": sorted(iframes),
            "payment_widgets": sorted(payments),
            "pages_captured": len(self.pages),
            "screenshots": [p["shot"] for p in self.pages],
        }

    def _save_report(self):
        self.signals = self._build_signals()
        meta_path = os.path.join(self.outdir, "explore.json")
        payload = {
            "ts": now(),
            "url": self.url,
            "signals": self.signals,
            "notes": self.notes,
            "pages": self.pages,
        }
        try:
            with open(meta_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, ensure_ascii=False)
        except Exception as e:
            self.notes.append(f"не удалось сохранить explore.json: {type(e).__name__}")

    async def _capture_mobile(self, browser, on_page, deadline):
        if len(self.pages) >= self.max_pages or self._time_left(deadline) < 8:
            return
        ctx = await self._new_isolated_context(browser, mobile=True)
        try:
            page = await ctx.new_page()
            page.on("popup", lambda p: asyncio.create_task(p.close()))
            if not await self._goto(page, self.url, deadline):
                return
            await self._close_cookies(page)
            await self._record(page, on_page, device="mobile")
        except Exception as e:
            self.notes.append(f"мобильная версия не снята: {type(e).__name__}")
        finally:
            await ctx.close()

    async def run(self, on_page=None, stop_event=None):
        """Запускает изолированный обход ресурса и возвращает список записей страниц."""
        parsed = urllib.parse.urlparse(self.url or "")
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            self.notes.append("некорректный URL (требуется http:// или https://)")
            return self.pages
        if policy.official(parsed.hostname):
            self.notes.append("Официальный домен ЗЯ заблокирован")
            return self.pages
        if not self.allow_private and is_private_host(parsed.hostname):
            self.notes.append(
                f"переход на локальный/частный адрес заблокирован: {parsed.hostname}")
            return self.pages

        from playwright.async_api import async_playwright

        deadline = time.monotonic() + self.max_seconds
        # Оставляем 1 слот под мобильный скриншот, если лимит страниц > 1
        desktop_budget = self.max_pages - 1 if self.max_pages > 1 else self.max_pages

        async with async_playwright() as pw:
            browser = await pw.chromium.launch(
                headless=self.headless,
                chromium_sandbox=not self.allow_private,
            )
            try:
                ctx = await self._new_isolated_context(browser, mobile=False)
                try:
                    page = await ctx.new_page()
                    page.on("popup", lambda p: asyncio.create_task(p.close()))
                    if not await self._goto(page, self.url, deadline):
                        return self.pages
                    await self._close_cookies(page)

                    if await self._has_captcha(page):
                        self.notes.append("первая страница содержит CAPTCHA — анализ остановлен")
                        await self._record(page, on_page, device="desktop")
                        return self.pages

                    await self._record(page, on_page, device="desktop")
                    self.visited_urls.add(page.url)

                    stack = [page.url]
                    tried = set()
                    clicks = 0

                    while True:
                        if stop_event is not None and stop_event.is_set():
                            self.notes.append("остановлено пользователем")
                            break
                        if self._time_left(deadline) <= 8:
                            self.notes.append(f"достигнут лимит времени ({self.max_seconds} с)")
                            break
                        if len(self.pages) >= desktop_budget:
                            self.notes.append(f"достигнут лимит страниц ({self.max_pages})")
                            break
                        if clicks >= self.max_clicks:
                            self.notes.append(f"достигнут лимит кликов ({self.max_clicks})")
                            break

                        targets = await self._targets(page)
                        candidates = [
                            t for t in targets
                            if (t["kind"], t["text"], t.get("href", "")) not in tried
                        ]

                        if candidates:
                            t = candidates[0]
                            tried.add((t["kind"], t["text"], t.get("href", "")))
                            clicks += 1

                            pages_before = len(ctx.pages)
                            url_before = page.url
                            dom_before = await page.evaluate(DOM_STATE_JS)
                            try:
                                await t["el"].click(timeout=8000)
                                await page.wait_for_timeout(SETTLE_MS)
                            except Exception as e:
                                self.notes.append(
                                    f"клик по «{t['text'][:30]}» не удался: {type(e).__name__}")
                                continue
                            try:
                                while len(ctx.pages) > pages_before:
                                    await ctx.pages[-1].close()
                            except Exception:
                                pass

                            if not same_registrable(page.url, self.url):
                                self.notes.append(f"уход на внешний домен — возврат: {page.url[:80]}")
                                if not await self._goto(page, stack[-1], deadline):
                                    break
                                continue

                            url_after = page.url
                            dom_after = await page.evaluate(DOM_STATE_JS)
                            if url_after == url_before and dom_after == dom_before:
                                continue

                            if await self._has_captcha(page):
                                self.notes.append(
                                    "обнаружена CAPTCHA на вложенной странице — анализ остановлен")
                                break

                            if url_after in self.visited_urls:
                                self.notes.append(
                                    f"страница уже посещена — возврат: {url_after[:80]}")
                                if not await self._goto(page, stack[-1], deadline):
                                    break
                                continue

                            await self._record(page, on_page, device="desktop")
                            self.visited_urls.add(url_after)
                            stack.append(url_after)
                            continue

                        if len(stack) > 1:
                            stack.pop()
                            if not await self._goto(page, stack[-1], deadline):
                                break
                            continue

                        self.notes.append("все переходы пройдены")
                        break
                finally:
                    await ctx.close()

                # Мобильный снимок стартовой страницы в отдельном чистом контексте
                if stop_event is None or not stop_event.is_set():
                    await self._capture_mobile(browser, on_page, deadline)
            finally:
                await browser.close()

        self._save_report()
        return self.pages


def run(url, outdir, max_pages=DEFAULT_MAX_PAGES, max_clicks=DEFAULT_MAX_CLICKS,
        headless=True, on_page=None, stop_event=None,
        max_seconds=DEFAULT_MAX_SECONDS, allow_private=False, proxy=None):
    """Синхронная обёртка для запуска из потоков. Возвращает объект Explorer."""
    ex = Explorer(
        url, outdir,
        max_pages=max_pages,
        max_clicks=max_clicks,
        headless=headless,
        max_seconds=max_seconds,
        allow_private=allow_private,
        proxy=proxy,
    )

    async def _go():
        return await ex.run(on_page=on_page, stop_event=stop_event)

    try:
        pages = asyncio.run(_go())
    except Exception as e:
        ex.notes.append(f"ошибка: {type(e).__name__}: {e}")
        pages = ex.pages
    ex.pages = pages
    return ex


def selftest():
    import tempfile

    for blocked in ("127.0.0.1", "localhost", "10.0.0.1", "192.168.1.5",
                    "172.16.0.1", "169.254.169.254", "::1"):
        assert is_private_host(blocked) is True, blocked
    assert is_private_host("8.8.8.8") is False

    assert same_registrable("https://a.evil.top/x", "https://evil.top/") is True
    assert same_registrable("https://other.top/x", "https://evil.top/") is False

    fields = detect_sensitive_fields([
        {"inputs": [
            {"type": "password", "name": "pwd", "id": "", "placeholder": "", "autocomplete": ""},
            {"type": "text", "name": "card_num", "id": "", "placeholder": "Номер карты", "autocomplete": ""},
            {"type": "text", "name": "otp", "id": "", "placeholder": "Код из СМС", "autocomplete": ""},
        ]}
    ])
    assert fields == ["card", "code", "password"], fields
    assert "yookassa" in detect_payment_widgets(["widget.yookassa.ru"], [], "")

    with tempfile.TemporaryDirectory() as tmp:
        ex = run("http://127.0.0.1:8000/stub", tmp, allow_private=False)
        assert ex.pages == []
        assert any("заблокирован" in n for n in ex.notes), ex.notes

    print("explore selftest OK")


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Безопасный обход и сбор скриншотов ресурса.")
    ap.add_argument("url", nargs="?", help="ссылка для анализа")
    ap.add_argument("--out", default=os.path.join(HERE, "reports", "explore_test"))
    ap.add_argument("--allow-private", action="store_true",
                    help="разрешить localhost/приватные IP (только для локальных заглушек)")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        selftest()
    elif args.url:
        res = run(args.url, args.out, allow_private=args.allow_private)
        print(json.dumps({"signals": res.signals, "notes": res.notes},
                         indent=2, ensure_ascii=False))
    else:
        ap.error("укажите URL или --selftest")