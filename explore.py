"""Этап «exploration» — анализ фишингового сайта после разведки.

После recon открывает отправленный на проверку сайт, читает DOM,
перебирает активные кнопки/ссылки, а при каждом переходе на новую
страницу делает скриншот (первой и всех последующих страниц).

Обход — в глубину С ВОЗВРАТОМ: алгоритм кликает каждую непопробованную
переходную цель на текущей странице; когда они исчерпаны, возвращается
на родительскую страницу (из истории навигации) и кликает там следующую
непопробованную цель. Так охвачены ВСЕ активные переходы, а не только
один путь вглубь.

Защитные правила (как и в automate.py):
- запускается только при явном opt-in из интерфейса;
- headless-режим и disposable-профиль (.browser-profile);
- не кликает submit/отправить-подобные кнопки;
- не решает CAPTCHA — при обнаружении останавливается;
- кликает только по ссылкам внутри того же регистрируемого домена;
- буферы: max_pages / max_clicks / тайм-аут навигации.

Ничего не отправляется и не вводится — только чтение и клик.
"""
import asyncio
import hashlib
import os
import re
from datetime import datetime, timezone

import reactor as fs

HERE = os.path.dirname(os.path.abspath(__file__))
PROFILE_DIR = os.path.join(HERE, ".browser-profile")

DEFAULT_MAX_PAGES = 40
DEFAULT_MAX_CLICKS = 40
NAV_TIMEOUT_MS = 20000
SETTLE_MS = 1200

# Кнопки, которые переходят на другую страницу, но мы их не трогаем
SUBMIT_PAT = re.compile(
    r"submit|send|отправить|пожаловаться|зарегистрировать|подтвердить|sign\s*up|login|log\s*in|войти|авториз",
    re.I,
)
NON_NAV_PAT = re.compile(r"^(mailto:|tel:|javascript:|#|data:)", re.I)

COLLECT_JS = """() => ({
  title: document.title,
  text: (document.body ? document.body.innerText : '').slice(0, 4000),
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
})"""

DOM_HASH_JS = """() => (document.body ? document.body.innerText : '') + '\\n' + location.href"""


def now():
    return datetime.now(timezone.utc).isoformat()


def slugify(url):
    host = urllib_parse_hostname(url) or "target"
    if IP_RE.match(host):
        return "ip-" + re.sub(r"\.", "-", host)
    h = (fs.registrable_domain(host)) or host
    return re.sub(r"[^a-z0-9а-яё]+", "-", h.lower()).strip("-")[:40] or "target"


def urllib_parse_hostname(url):
    try:
        import urllib.parse
        return urllib.parse.urlparse(url or "").hostname or ""
    except Exception:
        return ""


IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def same_registrable(url, base_url):
    """Строго тот же регистрируемый домен (с учётом поддоменов)."""
    a = urllib_parse_hostname(url)
    b = urllib_parse_hostname(base_url)
    if not a or not b:
        return False
    if IP_RE.match(a) or IP_RE.match(b):
        return a == b  # IP-литералы: сравнение точное
    return fs.registrable_domain(a) == fs.registrable_domain(b)


def dom_hash(page):
    return hashlib.sha256(page.evaluate(DOM_HASH_JS).encode("utf-8", "replace")).hexdigest()


class Explorer:
    """Открывает сайт, читает страницы, кликает активные переходы
    со возвратом, делает скриншот при каждом посещении новой страницы."""

    def __init__(self, url, outdir, max_pages=DEFAULT_MAX_PAGES,
                 max_clicks=DEFAULT_MAX_CLICKS, headless=True):
        self.url = url
        self.outdir = outdir
        self.max_pages = max_pages
        self.max_clicks = max_clicks
        self.headless = headless
        self.pages_dir = os.path.join(outdir, "pages")
        os.makedirs(self.pages_dir, exist_ok=True)
        self.slug = slugify(url)
        self.pages = []
        self.notes = []
        self.visited_urls = set()

    async def _collect(self, page):
        return await page.evaluate(COLLECT_JS)

    async def _record(self, page, index, on_page):
        data = await self._collect(page)
        idx = len(self.pages) + 1
        fname = f"{idx:02d}-{self.slug}.png"
        path = os.path.join(self.pages_dir, fname)
        await page.screenshot(path=path, full_page=True)
        rec = {
            "index": idx,
            "url": page.url,
            "title": data.get("title") or "",
            "text": (data.get("text") or "").replace("\n", " ")[:600],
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
            elements = await page.query_selector_all(
                "a[href], button, [role=button]")
        except Exception:
            return out
        for el in elements:
            try:
                visible = await el.is_visible()
                if not visible:
                    continue
                tag = (await el.evaluate("e => e.tagName.toLowerCase()"))
                text = ""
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
<<<<<<< HEAD
                href = ""
                if tag == "a":
                    href = (await el.evaluate("e => e.href") or "").strip()
                if SUBMIT_PAT.search(text or href):
                    continue  # правила проекта: не трогать отправку/вход
                if tag == "a":
=======
                if SUBMIT_PAT.search(text or href):
                    continue  # правила проекта: не трогать отправку/вход
                if tag == "a":
                    href_attr = await el.get_attribute("href") or ""
                    href = (await el.evaluate("e => e.href") or "").strip()
>>>>>>> 17fb884c9e31b9514b7e1c628f201cf54febb1f6
                    if not href or NON_NAV_PAT.match(href):
                        continue
                    if not same_registrable(href, self.url):
                        continue  # внешняя ссылка — не кликать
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
            return bool(await page.evaluate(automate_captcha_js()))
        except Exception:
            return False

    async def _goto(self, page, url):
        """Безопасный переход/возврат по URL."""
        try:
            await page.goto(url, wait_until="domcontentloaded",
                            timeout=NAV_TIMEOUT_MS)
            await page.wait_for_timeout(SETTLE_MS)
            return True
        except Exception as e:
            self.notes.append(f"переход/возврат не удался: {type(e).__name__}")
            return False

    async def run(self, on_page=None, stop_event=None):
        """Возвращает список страниц; в self.notes — события (captcha, budget…).

        Обход в глубину с возвратом: на каждой странице кликаются все
        непопробованные переходные цели; когда они исчерпаны — возвращаемся
        на родительскую страницу и продолжаем. Скриншот делается только при
        посещении НОВОЙ страницы."""
        from playwright.async_api import async_playwright

        async with async_playwright() as pw:
            ctx = await pw.chromium.launch_persistent_context(
                PROFILE_DIR, headless=self.headless,
                args=["--disable-blink-features=AutomationControlled"])
            try:
                page = ctx.pages[0] if ctx.pages else await ctx.new_page()
                await page.goto(self.url, wait_until="domcontentloaded",
                                timeout=NAV_TIMEOUT_MS)
                if await self._has_captcha(page):
                    self.notes.append("первая страница содержит CAPTCHA — анализ остановлен")
                    return self.pages
                await self._record(page, 1, on_page)
                self.visited_urls.add(page.url)

                # Стек пути навигации: список URL посещённых страниц,
                # последний элемент — текущая страница.
                stack = [page.url]
                tried = set()  # ключи (kind, text, href) уже кликнутых целей
                clicks = 0

                while True:
                    if stop_event is not None and stop_event.is_set():
                        self.notes.append("остановлено пользователем")
                        break
                    if len(self.pages) >= self.max_pages:
                        self.notes.append(f"достигнут лимит страниц ({self.max_pages})")
                        break
                    if clicks >= self.max_clicks:
                        self.notes.append(f"достигнут лимит кликов ({self.max_clicks})")
                        break

                    # Собираем цели на текущей странице и оставляем непопробованные.
                    targets = await self._targets(page)
                    candidates = []
                    for t in targets:
                        key = (t["kind"], t["text"], t.get("href", ""))
                        if key not in tried:
                            candidates.append(t)

                    if candidates:
                        t = candidates[0]
                        key = (t["kind"], t["text"], t.get("href", ""))
                        tried.add(key)
                        clicks += 1

                        # Защита от всплывающих окон: запомнить число вкладок
                        # до клика и закрыть любые новые.
                        pages_before = len(ctx.pages)
                        url_before, dom_before = page.url, await dom_hash_async(page)
                        try:
                            await t["el"].click(timeout=10000)
                            await page.wait_for_timeout(SETTLE_MS)
                        except Exception as e:
                            self.notes.append(
                                f"клик по «{t['text'][:30]}» не удался: "
                                f"{type(e).__name__}")
                            continue
                        try:
                            while len(ctx.pages) > pages_before:
                                await ctx.pages[-1].close()
                        except Exception:
                            pass

                        url_after, dom_after = page.url, await dom_hash_async(page)
                        if url_after == url_before and dom_after == dom_before:
                            continue  # кнопка непереходная — следующая цель

                        if await self._has_captcha(page):
                            self.notes.append(
                                "какая-то страница содержит CAPTCHA — анализ остановлен")
                            break

                        if url_after in self.visited_urls:
                            # Эта страница уже посетена другим путём — не
                            # дублируем скриншот, возвращаемся к родителю.
                            self.notes.append(
                                f"страница уже посетена — возврат: {url_after[:80]}")
                            if not await self._goto(page, stack[-1]):
                                break
                            continue

                        # Новая страница: записываем, кладём в стек.
                        await self._record(page, len(self.pages) + 1, on_page)
                        self.visited_urls.add(url_after)
                        stack.append(url_after)
                        continue

                    # На текущей странице нет непопробованных целей —
                    # возврат вверх по стеку.
                    if len(stack) > 1:
                        stack.pop()
                        if not await self._goto(page, stack[-1]):
                            break
                        continue

                    # Вернулись к начальной странице — всё исчерпано.
                    self.notes.append("все переходы уже пройдены")
                    break
            finally:
                await ctx.close()
        return self.pages


def dom_hash_async(page):
    return page.evaluate(DOM_HASH_JS)


def automate_captcha_js():
    # переиспользуем детектор из automate.py, чтобы логика была одной
    from automate import CAPTCHA_JS
    return CAPTCHA_JS


def run(url, outdir, max_pages=DEFAULT_MAX_PAGES, max_clicks=DEFAULT_MAX_CLICKS,
        headless=True, on_page=None, stop_event=None):
    """Синхронная обёртка для запуска из threads. Возвращает страницы."""
    ex = Explorer(url, outdir, max_pages=max_pages, max_clicks=max_clicks,
                  headless=headless)

    async def _go():
        return await ex.run(on_page=on_page, stop_event=stop_event)

    try:
        pages = asyncio.run(_go())
    except Exception as e:
        ex.notes.append(f"ошибка: {type(e).__name__}: {e}")
        pages = ex.pages
    ex.pages = pages
    return ex
