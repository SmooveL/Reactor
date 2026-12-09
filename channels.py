"""Проверенные каналы. У форм без prefill интерфейс предлагает копирование."""

from urllib.parse import quote, urlsplit


def entry(id, kind, org, target, when, note, verified, prefill=None, zones=()):
    return dict(
        id=id,
        kind=kind,
        org=org,
        target=target,
        when=when,
        note=note,
        verified=verified,
        prefill=prefill,
        zones=zones,
    )


ru = [
    entry(
        "cert",
        "email",
        "RU-CERT",
        "info@cert.ru",
        "При признаках фишинга",
        "Письмо включается в черновики. Дублировать его через форму необязательно.",
        "12.12.2026 · HTTP 200, ссылка на почту на странице приёма инцидентов RU-CERT",
    ),
    entry(
        "cert_form",
        "form",
        "RU-CERT",
        "https://www.cert.ru/ru/abuse.shtml",
        "Альтернатива письму",
        "Выберите «Через web-форму» → «Сообщить о фишинг-странице». Оригинал — https://goldapple.ru/.",
        "12.12.2026 · HTTP 200, проверены поля формы. Вход и CAPTCHA не видны, параметр url не заполняет поле.",
    ),
    entry(
        "drweb",
        "form",
        "Dr.Web",
        "https://support.drweb.ru/new/urlfilter/",
        "При пропуске вредоносной ссылки фильтром Dr.Web",
        "Выберите «Пропуск» и соответствующий фильтр. Проверьте адрес и подтвердите согласие вручную.",
        "12.12.2026 · HTTP 200, адрес проверен в поле формы, есть проверка Cloudflare, вход через Госуслуги не нужен.",
        "https://support.drweb.ru/new/urlfilter/?url={qurl}",
    ),
    entry(
        "patrol",
        "form",
        "Доменный патруль",
        "https://domainpatrol.ru/phones/",
        "Только для доменов .ru и .рф",
        "В разделе горячих линий выберите фишинг и компетентную организацию.",
        "12.12.2026 · HTTP 200, проверены поля и SmartCaptcha, вход через Госуслуги не требуется, поле ссылки пустое при передаче url.",
        zones=("ru", "xn--p1ai"),
    ),
]
my = [
    entry(
        "mycert",
        "form",
        "MyCERT Cyber999",
        "https://www.mycert.org.my/cyber999",
        "При инцидентах в Малайзии",
        "Национальный центр реагирования.",
        "HTTP 200",
    ),
    entry(
        "mycert_mail",
        "email",
        "MyCERT Cyber999",
        "cyber999@cybersecurity.my",
        "Для обращения по почте",
        "Если письмо вернётся, используйте форму.",
        "Проверена запись MX",
    ),
    entry(
        "mcmc",
        "form",
        "MCMC",
        "https://aduan.mcmc.gov.my/",
        "Фишинг и поддельные СМС",
        "Регулятор связи Малайзии.",
        "HTTP 200",
    ),
    entry(
        "semakmule",
        "form",
        "PDRM Semak Mule",
        "https://semakmule.rmp.gov.my/",
        "Если известен счёт или телефон",
        "База полиции.",
        "HTTP 200",
    ),
    entry(
        "nsrc",
        "hotline",
        "NSRC",
        "997",
        "Если деньги уже переведены",
        "Звоните сразу.",
        "Горячая линия",
    ),
    entry(
        "cyber999_phone",
        "hotline",
        "Cyber999",
        "1-300-88-2999",
        "Консультация",
        "Обращение по телефону.",
        "На странице Cyber999",
    ),
]
CHANNELS = {
    "RU": dict(name="Россия", entries=ru),
    "MY": dict(name="Малайзия", entries=my),
}


def get(code):
    return CHANNELS.get((code or "").upper())


def countries():
    return [(k, v["name"]) for k, v in CHANNELS.items()]


def all_entries(code, url=""):
    host = (urlsplit(url).hostname or "").encode("idna").decode().rstrip(".")
    result = []
    for e in (get(code) or {}).get("entries", []):
        if host and e["zones"] and host.split(".")[-1] not in e["zones"]:
            continue
        link = (
            e["prefill"].format(url=url, qurl=quote(url, safe=""), domain=host)
            if url and e["prefill"]
            else e["target"]
        )
        result.append(dict(e, link=link))
    return result


def emails(code, url=""):
    return [
        (e["target"], e["org"]) for e in all_entries(code, url) if e["kind"] == "email"
    ]


def forms(code, url=""):
    return [
        (e["org"], e["link"]) for e in all_entries(code, url) if e["kind"] == "form"
    ]


def selftest():
    assert get("my") and get("ru") and not forms("ZZ")
    assert emails("RU") == [("info@cert.ru", "RU-CERT")]
    assert (
        len(forms("RU", "https://пример.рф"))
        == len(forms("RU"))
        > len(forms("RU", "https://a.top"))
    )
    assert "%26" in dict(forms("ru", "https://a.top/?a=1&b=2"))["Dr.Web"]
    assert all(e["verified"] and e["when"] for e in ru)
    print("channels selftest OK")


if __name__ == "__main__":
    selftest()
