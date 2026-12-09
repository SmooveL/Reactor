"""Разбор СМС без сетевых запросов. Переходы обрабатывает изолированный сборщик."""

import re
import urllib.parse

import reactor as fs
from policy import BRAND, target

# Scam texts mangle links to dodge filters: hxxps, [.], (dot), spaces.
DEOBF = [
    (re.compile(r"\bh(?:xx|XX)(ps?)\b", re.I), r"htt\1"),
    # (.) [.] {.} and the spelled-out (dot) [dot] {dot}, spaces around them eaten
    (re.compile(r"\s*[\(\[\{]\s*\.\s*[\)\]\}]\s*"), "."),
    (re.compile(r"\s*[\(\[\{]\s*dot\s*[\)\]\}]\s*", re.I), "."),
    (re.compile(r"(?<=[a-zа-яё0-9])\s+\.\s+(?=[a-zа-яё0-9])", re.I), "."),
    (re.compile(r"\s+dot\s+", re.I), "."),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\bhttps?\s*:\s*/\s*/", re.I), lambda m: m.group(0).replace(" ", "")),
]


URL_RE = re.compile(r"""(?ix)
 (?<![\w@.-])(?:https?://)?
 (?:[a-zа-яё0-9](?:[a-zа-яё0-9-]{0,61}[a-zа-яё0-9])?\.)+
 (?:[a-z]{2,63}|рф|бел|қаз|рус|москва|онлайн|сайт|xn--[a-z0-9-]+)
 (?![\w-]|\.[\w-])(?::\d+)?(?:[/?#][^\s<>"'«»\[\]]*)?
""")

SHORTENERS = {
    "bit.ly",
    "t.co",
    "tinyurl.com",
    "is.gd",
    "goo.gl",
    "ow.ly",
    "buff.ly",
    "cutt.ly",
    "rb.gy",
    "rebrand.ly",
    "shorturl.at",
    "s.id",
    "lnkd.in",
    "t.ly",
    "tiny.cc",
    "v.gd",
    "shorte.st",
    "bl.ink",
    "trib.al",
    "u.to",
    "clck.ru",
    "qr.ae",
    "wa.link",
    "chl.li",
}

BRAND_HINTS = {
    BRAND: [r"gold[\s._-]*apple", r"золот\w*[\s._-]*яблок", r"zolot\w*[\s._-]*ya?blok"]
}
LURES = [
    (r"срочн|немедлен|только сегодня|urgent|immediately|within \d+", "Срочность"),
    (r"заблокир|блокиров|suspend|deactivat|blocked|locked", "Угроза блокировки"),
    (r"подтверд|проверьте|verif|confirm", "Запрос подтверждения"),
    (r"парол|\bкод|otp|password|one.time|\bpin", "Пароль или код"),
    (r"приз|розыгрыш|выигр|подар|бьюти.?бокс|prize|reward|won", "Приз или розыгрыш"),
    (r"достав|посылк|deliver|parcel|shipping", "Доставка"),
    (r"возврат|вернуть|refund", "Возврат"),
    (r"оплат|карт[уыа]|платёж|payment", "Запрос оплаты"),
    (r"скидк|распродаж", "Скидка"),
    (r"перейдите|click (the )?link", "Призыв перейти по ссылке"),
    (r"unusual (login|activity)|new device|новый вход", "Предупреждение о входе"),
]


def deobfuscate(text):
    out = text or ""
    for pat, rep in DEOBF:
        out = pat.sub(rep, out)
    return out


def extract_urls(text):
    clean = deobfuscate(text or "")
    seen, out = set(), []
    for m in URL_RE.finditer(clean):
        raw = m.group(0).rstrip(".,;:!?)]}’\"'")
        url = (
            raw if raw.lower().startswith(("http://", "https://")) else "https://" + raw
        )
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        if not host or url in seen:
            continue
        # an email address is not a link
        start = m.start()
        if start and clean[start - 1] == "@":
            continue
        seen.add(url)
        out.append(url)
    return out


def guess_brand(text, url=""):
    return (
        BRAND
        if any(re.search(p, (text or "") + " " + url, re.I) for p in BRAND_HINTS[BRAND])
        else None
    )


def lures(text):
    return [label for pattern, label in LURES if re.search(pattern, text, re.I)]


def is_shortener(url):
    return (urllib.parse.urlsplit(url).hostname or "").removeprefix(
        "www."
    ) in SHORTENERS


def parse(text, known_hosts=(), allow_touch=False, extra=None):
    targets, blocked, seen = [], [], set()
    words = URL_RE.sub(" ", deobfuscate(text))
    for u in extract_urls(text):
        try:
            url = target(u, extra)
        except ValueError as e:
            blocked.append({"url": u, "reason": str(e)})
            continue
        if url in seen:
            continue
        seen.add(url)
        h = urllib.parse.urlsplit(url).hostname
        notes = []
        if not guess_brand(words, u):
            notes.append(
                "Нет явного упоминания бренда. Проверьте связь с Золотым Яблоком."
            )
        if is_shortener(url):
            notes.append("Сокращённая ссылка. Сверьте конечный адрес перед подачей.")
        targets.append(
            dict(
                url=url,
                host=h,
                domain=fs.registrable_domain(h),
                brand=BRAND,
                note=" ".join(notes),
                already_reported=h in known_hosts,
            )
        )
    return dict(
        targets=targets,
        lures=lures(text),
        blocked=blocked,
        summary=f"Найдено ссылок: {len(targets)}",
    )


def selftest():
    sms = "Срочно! Золотое Яблоко: подтвердите доставку приза hxxps://box[.]shop/a?id=9"
    assert (
        len(lures(sms)) >= 4
        and parse(sms)["targets"][0]["url"] == "https://box.shop/a?id=9"
    )
    for zone in "ru kz by top shop sa qa ae su рф".split():
        assert parse("gold-apple." + zone)["targets"][0]["brand"] == BRAND
    assert not parse("goldapple.ru sale.goldapple.sa admin@example.com")["targets"]
    assert parse("goldapple.ru.fake-site.top")["targets"]
    assert parse("x.top")["targets"][0]["note"]
    assert len(extract_urls("a.shop/1 a.shop/2 a.shop/1")) == 2
    assert extract_urls("evil (dot) com") == ["https://evil.com"]
    print("intake selftest OK")


if __name__ == "__main__":
    selftest()
