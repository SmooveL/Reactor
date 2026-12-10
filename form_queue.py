"""Передача форм человеку. Наблюдение не нажимает кнопки и не читает ответы CAPTCHA."""

import asyncio
import re
from urllib.parse import urlsplit

# Inspect only the main document. Do not inject scripts into challenge frames.
PROTECTED = (
    'iframe[src*="captcha" i],iframe[title*="captcha" i],iframe[src*="turnstile" i],'
    'iframe[src*="challenges.cloudflare.com"],.cf-turnstile,.g-recaptcha,.h-captcha,'
    '.smart-captcha,[data-sitekey],[id*="captcha" i],[name*="captcha" i],'
    '[name*="turnstile" i],img[src*="captcha" i],[aria-label*="капч" i]'
)
SNAPSHOT = """selector => {
    const visible = el => el.getClientRects().length > 0 &&
        getComputedStyle(el).visibility !== "hidden";
    const text = document.body?.innerText || "";
    const controls = [...document.querySelectorAll(
        'form,button[type=submit],input[type=submit],input[type=url],textarea,form button:not([type])'
    )].some(visible) || [...document.querySelectorAll('button,[role=button]')].some(el =>
        visible(el) && /submit|send report|отправить/i.test(el.innerText));
    const protectedPage = !!document.querySelector(selector) ||
        /verify (that )?you are human|подтвердите,? что вы (человек|не робот)|я не робот|проверка на робота/i.test(text);
    return {captcha:protectedPage,controls,href:location.href,body:text.slice(0,12000),
            loaded:document.readyState === 'complete'};
}"""

RECEIPT = re.compile(
    r"thank you for (?:your |the )?(?:report|submission|feedback)\b|"
    r"\b(?:report|submission|request|url) (?:has been|was) (?:received|submitted|sent)\b|"
    r"we have received your (?:report|submission|request)|"
    r"\b(?:report|submission) (?:was )?successfully submitted\b|"
    r"(?:ваш[ае]? )?(?:жалоба|заявка|обращение|сообщение) (?:успешно )?(?:принят[ао]|получен[ао]|отправлен[ао])\b|"
    r"спасибо за (?:вашу |ваше )?(?:жалобу|обращение|сообщение)\b",
    re.I,
)
NEGATIVE = re.compile(
    r"not (?:been )?(?:accepted|received|submitted)|failed to submit|submission failed|не (?:принят|отправлен)|ошибка отправки",
    re.I,
)
FINAL = {"confirmed", "error", "skipped", "closed"}


def update(entry, state, status):
    entry.update(state=state, status=status, can_autosubmit=state == "ready")
    if state == "confirmed":
        entry.update(verified=True, submitted=True)
    return entry


def handoff(entry):
    entry.update(captcha=True, manual=True)
    return update(
        entry, "captcha", "Пройдите CAPTCHA и отправьте форму в окне сервиса."
    )


async def snapshot(page):
    if page.is_closed():
        return None
    try:
        return await asyncio.wait_for(page.evaluate(SNAPSHOT, PROTECTED), timeout=2)
    except Exception:
        return None


def same_origin(candidate, original):
    def origin(s):
        p = urlsplit(s)
        return p.scheme, p.hostname, p.port or (443 if p.scheme == "https" else 80)

    try:
        return origin(candidate) == origin(original)
    except ValueError:
        return False


def receipt(view):
    return bool(RECEIPT.search(view["body"]) and not NEGATIVE.search(view["body"]))


def remember(entry, view):
    # A receipt already on the opening page is never evidence of a new report.
    entry["can_verify"] = bool(
        view and not receipt(view) and (view["controls"] or view["captcha"])
    )
    if view:
        entry["origin"] = (
            urlsplit(view["href"])._replace(path="", query="", fragment="").geturl()
        )


def reconcile(entry, view):
    """A missing challenge alone does not establish that the site received anything."""
    if entry.get("state") in FINAL:
        return entry
    if view and view["captcha"]:
        return handoff(entry)
    if not view or not view["loaded"]:
        return update(
            entry, "unconfirmed", "Ответ страницы пока недоступен. Проверьте вкладку."
        )
    if (
        entry.get("can_verify")
        and same_origin(view["href"], entry.get("origin", ""))
        and not view["controls"]
        and receipt(view)
    ):
        return update(entry, "confirmed", "Сайт подтвердил получение жалобы.")
    if entry.get("manual"):
        return update(
            entry,
            "unconfirmed",
            "Подтверждения нет. Завершите отправку вручную и проверьте ответ.",
        )
    return entry


async def inspect_tab(page, entry):
    if page.is_closed():
        return update(entry, "closed", "Вкладка закрыта без подтверждения.")
    view = await snapshot(page)
    return reconcile(entry, view)


async def manage(pages, entries, publish, stop, commands, submit, harvest, auto_focus):
    """Only the Playwright thread operates on tabs. The UI sends scoped commands."""
    active = None
    last_check = 0
    last_save = asyncio.get_running_loop().time()
    while not stop.is_set():
        now = asyncio.get_running_loop().time()
        if commands and not commands.empty():
            command, sid, stage = commands.get_nowait()
            page = pages.get(sid)
            item = entries.get(sid)
            if not item or not page or stage != item["stage"] or item["state"] in FINAL:
                continue
            if page.is_closed():
                publish(update(item, "closed", "Вкладка закрыта без подтверждения."))
            elif command == "focus":
                try:
                    await page.bring_to_front()
                    active = sid
                except Exception:
                    publish(update(item, "closed", "Не удалось открыть вкладку."))
            elif command == "skip":
                publish(
                    update(
                        item,
                        "skipped",
                        "Оператор пропустил форму. Отправка не подтверждена.",
                    )
                )
            elif command == "check":
                publish(await inspect_tab(page, item))
            elif command == "submit" and item["state"] == "ready":
                try:
                    publish(await submit(page, item))
                except Exception:
                    publish(
                        update(
                            item,
                            "error",
                            "Отправка остановлена. Проверьте адрес и настройки.",
                        )
                    )
            continue
        if now - last_check >= 2:
            last_check = now
            for sid, page in pages.items():
                item = entries[sid]
                if item["state"] in FINAL:
                    continue
                before = item["state"]
                await inspect_tab(page, item)
                if item["state"] != before:
                    publish(item)
            if auto_focus and (not active or entries[active]["state"] in FINAL):
                active = next(
                    (
                        sid
                        for sid in pages
                        if entries[sid].get("manual")
                        and entries[sid]["state"] not in FINAL
                    ),
                    None,
                )
                if active:
                    try:
                        await pages[active].bring_to_front()
                    except Exception:
                        publish(update(entries[active], "closed", "Вкладка закрыта."))
            if not pages or all(p.is_closed() for p in pages.values()):
                break
        if harvest and now - last_save >= 16:
            last_save = now
            await harvest()
        await asyncio.sleep(0.2)
    for sid, page in pages.items():
        item = entries[sid]
        if item["state"] in FINAL:
            continue
        await inspect_tab(page, item)
        if item["state"] not in FINAL:
            update(item, "closed", "Сеанс завершён без подтверждения.")
        publish(item)
