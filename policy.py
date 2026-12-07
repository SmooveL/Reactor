"""Единая проверка цели для веб-интерфейса, движка и CLI."""

import json
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit, quote

BRAND = "Золотое Яблоко (goldapple.ru)"
OFFICIAL = tuple("goldapple." + s for s in "ru kz by sa qa ae".split())
CONFIG = Path(__file__).with_name("config.json")
DEMO = ("box-demo.test", "sale-demo.test", "pay-demo.test")


def ascii_host(host):
    host = host.encode("idna").decode("ascii").lower().rstrip(".")
    if len(host) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", label)
        for label in host.split(".")
    ):
        raise ValueError("Некорректное имя сайта")
    return host


def official(host, extra=None):
    if extra is None:
        extra = (
            json.loads(CONFIG.read_text(encoding="utf8")).get("legit_domains", [])
            if CONFIG.exists()
            else []
        )
    host = ascii_host(host)
    return any(
        host == d or host.endswith("." + d)
        for d in (*OFFICIAL, *(ascii_host(i) for i in extra))
    )


def target(url, extra=None):
    url = url.strip()
    if re.search(r"[\x00-\x20\\\x7f]", url) or len(url) > 4096:
        raise ValueError("Проверьте адрес сайта")
    p = urlsplit(url)
    if (
        p.scheme not in ("http", "https")
        or p.username is not None
        or not p.hostname
        or p.port not in (None, 80, 443)
    ):
        raise ValueError(
            "Нужна ссылка HTTP или HTTPS без логина и нестандартного порта"
        )
    h = ascii_host(p.hostname)
    if official(h, extra):
        raise ValueError("Официальный домен Золотого Яблока. Жалобы и сбор запрещены.")
    if (
        "." not in h
        or h.endswith((".localhost", ".local", ".internal"))
        or re.fullmatch(r"(?:0x[a-f0-9]+|[0-9]+)(?:\.(?:0x[a-f0-9]+|[0-9]+))*", h)
    ):
        raise ValueError("Укажите публичное доменное имя")
    return urlunsplit(
        (
            p.scheme,
            h + (":" + str(p.port) if p.port else ""),
            quote(p.path, safe="/%:@!$&'()*+,;=-._~"),
            quote(p.query, safe="/?:@%=&!$'()*+,;[]-._~"),
            quote(p.fragment, safe="/?:@%=&!$'()*+,;[]-._~"),
        )
    )


def demo(url):
    return urlsplit(url).hostname in DEMO


def deliverable(url):
    url = target(url)
    if urlsplit(url).hostname.endswith((".test", ".invalid", ".example")):
        raise ValueError("Для учебного адреса доступны только черновики")
    return url
