"""Почта. В сообщения об ошибках не подставляются ответы сервера."""

import smtplib
import ssl
from contextlib import contextmanager
from pathlib import Path


def error(exc):
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return "Проверьте логин и пароль приложения."
    if isinstance(exc, (ssl.SSLError, smtplib.SMTPNotSupportedError)):
        return "Ошибка TLS. Проверьте сертификат, порт и режим шифрования."
    if isinstance(exc, (ValueError, OverflowError)):
        return "Проверьте адрес сервера, порт (1–65535), логин и шифрование."
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return "Сервер отклонил получателя."
    return (
        "Нет соединения или сервер отклонил запрос. Проверьте адрес, порт и шифрование."
    )


@contextmanager
def connection(cfg):
    port = int(cfg["smtp_port"])
    mode = cfg["smtp_security"]
    if (
        not 0 < port <= 65535
        or not cfg["smtp_host"]
        or mode not in ("SSL", "STARTTLS")
        or bool(cfg["smtp_user"]) != bool(cfg["smtp_pass"])
    ):
        raise ValueError()
    ctx = ssl.create_default_context()
    args = (cfg["smtp_host"], port)
    with (
        smtplib.SMTP_SSL(*args, context=ctx, timeout=12)
        if mode == "SSL"
        else smtplib.SMTP(*args, timeout=12)
    ) as smtp:
        if mode == "STARTTLS":
            smtp.starttls(context=ctx)
        if cfg["smtp_user"]:
            smtp.login(cfg["smtp_user"], cfg["smtp_pass"])
        else:
            smtp.ehlo()
        yield smtp


def check(cfg):
    try:
        with connection(cfg):
            pass
        return dict(
            ok=True,
            message="Подключение успешно. "
            + ("Вход выполнен." if cfg["smtp_user"] else "Без авторизации.")
            + " Писем не отправлено.",
        )
    except Exception as exc:
        return dict(ok=False, message=error(exc))


def send(emls, cfg, record):
    results = {}
    try:
        with connection(cfg) as smtp:
            for path, addr, *_ in emls:
                try:
                    smtp.sendmail(
                        cfg["smtp_from"] or cfg["reporter_email"],
                        [addr],
                        Path(path).read_bytes(),
                    )
                    status = "SENT"
                except Exception as exc:
                    status = "FAIL · " + error(exc)
                results[addr] = status
                record(addr, status)
    except Exception as exc:
        for _, addr, *_ in emls:
            if addr not in results:
                results[addr] = "FAIL · " + error(exc)
                record(addr, results[addr])
    return results


def sent_matches(cfg, domain, recipients):
    """Поиск дублей в заголовках. Не меняет флаги писем и не читает тела."""
    import imaplib
    import re
    from email import policy
    from email.parser import BytesHeaderParser
    from email.utils import getaddresses

    if not cfg.get("imap_host") or not recipients:
        return set(), None
    try:
        folder = cfg["imap_folder"]
        if re.search(r'["\\\r\n]', folder):
            raise ValueError()
        with imaplib.IMAP4_SSL(
            cfg["imap_host"],
            int(cfg["imap_port"]),
            ssl_context=ssl.create_default_context(),
            timeout=9,
        ) as client:
            client.login(cfg["smtp_user"], cfg["smtp_pass"])
            if client.select('"' + folder + '"', readonly=True)[0] != "OK":
                raise ValueError()
            ok, ids = client.search(None, "SUBJECT", '"' + domain + '"')
            if ok != "OK":
                raise ValueError()
            found = set()
            for index in ids[0].split()[-100:]:
                status, items = client.fetch(
                    index, "(BODY.PEEK[HEADER.FIELDS (TO SUBJECT)])"
                )
                if status != "OK":
                    raise ValueError()
                msg = BytesHeaderParser(policy=policy.default).parsebytes(items[0][1])
                if re.search(
                    r"(?<![a-z0-9-])" + re.escape(domain) + r"(?![a-z0-9.-])",
                    str(msg["Subject"]),
                    re.I,
                ):
                    found.update(
                        addr.lower() for _, addr in getaddresses(msg.get_all("To", []))
                    )
            return found.intersection(recipients), None
    except Exception:
        return (
            set(),
            "Не удалось проверить «Отправленные». Проверьте сервер IMAP, папку и доступ по паролю приложения.",
        )
