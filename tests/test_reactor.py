"""Локальные проверки. Никакие письма и сведения не выходят за пределы машины."""

import asyncio
import json
import os
import secrets
import socket
import ssl
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch, MagicMock
from email import policy as email_policy
from email.parser import BytesParser
import automate
import bundle
import casefile
import channels
import intake
import investigate
import mailer
import policy
import reactor
import server
import transport


class Workspace(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.reports = self.root / "reports"
        self.reports.mkdir()
        for module in (server, bundle, casefile):
            self.mock(module, "REPORTS", str(self.reports))
        for module in (policy, server):
            self.mock(
                module,
                "CONFIG",
                self.root / "config.json"
                if module is policy
                else str(self.root / "config.json"),
            )
        self.mock(server, "RUNS_LOG", str(self.reports / "runs.jsonl"))
        self.mock(server, "JOBS", {})
        env = patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        self.config = dict(
            server.DEFAULT_CONFIG,
            operator="Иван",
            smtp_from="team@example.org",
            smtp_name="Группа",
            signature="Подпись",
        )
        server.save_config(self.config)

    def mock(self, module, attr, value):
        p = patch.object(module, attr, value)
        p.start()
        self.addCleanup(p.stop)

    def test_official(self):
        server.save_config(dict(self.config, legit_domains=["new.example.org"]))
        for name in (*policy.OFFICIAL, "new.example.org"):
            for url in (
                "https://" + name,
                "https://m." + name.upper() + ".:443/p",
                "https://" + name.replace(".", "。"),
            ):
                for fn in (
                    policy.target,
                    reactor.submit_virustotal,
                    reactor.submit_urlscan,
                    lambda u: server.report(dict(url=u, submit=True)),
                    server.investigation,
                ):
                    with self.assertRaises(ValueError):
                        fn(url)
        self.assertEqual(
            policy.target("https://goldapple.ru.fake-site.top"),
            "https://goldapple.ru.fake-site.top",
        )
        for url in [
            "file:///etc/hosts",
            "http://127.1",
            "http://0x7f000001",
            "http://[::1]",
            "https://a.com@goldapple.ru",
            "http://goldapple%2eru",
            "https://a.com\\@goldapple.ru",
            "https://localhost",
            "https://x.local",
        ]:
            with self.assertRaises(ValueError):
                policy.target(url)
        with self.assertRaises(ValueError):
            server.report(dict(url="https://box-demo.test/", submit=True))
        self.assertFalse(list(self.reports.iterdir()))

    def test_language(self):
        intake.selftest()
        r = intake.parse(
            "Срочно подтвердите возврат! Доставка приза: пример.рф и goldapple.by"
        )
        self.assertEqual(len(r["targets"]), 1)
        self.assertTrue(r["blocked"] and r["targets"][0]["note"])
        self.assertIn("Возврат", r["lures"])
        self.assertEqual(len(channels.forms("RU", "https://x.ru")), 3)
        self.assertEqual(len(channels.forms("RU", "https://x.shop")), 2)
        self.assertIn("info@cert.ru", dict(channels.emails("RU")))
        self.assertIn("%3F", dict(channels.forms("ru", "https://x.top/?a=1"))["Dr.Web"])

    def test_private_redirect(self):
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.2",
            "192.168.1.2",
            "169.254.169.254",
            "::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "224.0.0.1",
            "100.64.0.1",
        ]:
            with (
                patch.object(
                    socket,
                    "getaddrinfo",
                    return_value=[
                        (0, 0, 0, 0, ("1.1.1.1", 80)),
                        (0, 0, 0, 0, (ip, 80)),
                    ],
                ),
                patch.object(socket, "create_connection") as connect,
            ):
                with self.assertRaises(ValueError):
                    transport.fetch("https://redirect.example.org", "test")
                connect.assert_not_called()

    def test_imap(self):
        client = MagicMock()
        client.select.return_value = ("OK", [])
        client.search.return_value = ("OK", [b"1"])
        client.fetch.return_value = (
            "OK",
            [(None, b"To: review@example.org\r\nSubject: Check abc.shop\r\n\r\n")],
        )
        with patch("imaplib.IMAP4_SSL") as imap:
            imap.return_value.__enter__.return_value = client
            found, err = mailer.sent_matches(
                dict(self.config, imap_host="imap.example.org"),
                "abc.shop",
                {"review@example.org"},
            )
            client.select.assert_called_once_with('"Sent"', readonly=True)
            self.assertEqual(found, {"review@example.org"})
            self.assertIsNone(err)

    def test_secrets(self):
        token = secrets.token_hex()
        server.save_config(dict(self.config, smtp_pass=token, llm_key=token))
        self.assertNotIn(token, json.dumps(server.public_config()))
        self.assertEqual(server.merged({"smtp_pass": ""})["smtp_pass"], token)
        self.assertNotIn(token, mailer.error(Exception(token)))
        if os.name == "posix":
            self.assertEqual(os.stat(server.CONFIG).st_mode & 0o777, 0o600)

    def test_schemes_and_llm(self):
        for text, code in [
            ("Код из СМС", "login"),
            ("Введите пароль", "login"),
            ("опрос с оплатой", "delivery"),
            ("Тест", "other"),
            ("скидка", "shop"),
            ("номер карты", "card"),
            ("приз", "prize"),
        ]:
            self.assertEqual(
                investigate.options([dict(title="", text=text, fields=[])])[0], code
            )
        data = dict(
            pages=[dict(title="Приз", text="Получите приз", fields=[])],
            shots=[{"file": "test.jpg"}],
        )
        (self.root / "test.jpg").write_bytes(b"test")
        fake = {
            "code": "prize",
            "quote": "приз",
            "ru": "На странице указан приз. Видно предложение его получить. Полей нет.",
            "en": "The page mentions a prize. It offers to claim it. No fields are visible.",
        }

        def response(req, timeout):
            self.assertIn(b"data:image/jpeg;base64", req.data)
            result = dict(
                model="local-1", choices=[dict(message=dict(content=json.dumps(fake)))]
            )
            import io

            return io.BytesIO(json.dumps(result).encode())

        with patch("urllib.request.OpenerDirector.open", side_effect=response):
            cfg = dict(self.config, llm_key=secrets.token_hex())
            self.assertEqual(
                investigate.describe(data, self.root, cfg, 5)["model"], "local-1"
            )
            local = dict(cfg, llm_provider="Ollama", llm_key="",
                         llm_url="http://127.0.0.1:11434/v1")
            self.assertEqual(investigate.describe(data, self.root, local, 5)["model"], "local-1")
            self.assertFalse(investigate.model_enabled(dict(local, llm_url="https://example.org")))
            fake["quote"] = "чужой текст"
            self.assertTrue(investigate.describe(data, self.root, cfg, 5)["review"])
        self.assertTrue(investigate.describe(data, self.root, self.config, 5)["review"])

    def test_demos(self):
        urls = ["https://" + h + "/" for h in policy.DEMO]
        for url in urls:
            server.investigation(url)
        for url, code in zip(urls, ["prize", "shop", "card"]):
            server.JOBS[url].result(timeout=85)
            data = server.investigation(url)["data"]
            self.assertEqual(data["code"], code)
            self.assertEqual(len(data["shots"]), 3)
            self.assertEqual(len(data["pages"]), 2)
            self.assertTrue(data["review"] and data["ru"] and data["en"])
            result = server.report(
                dict(
                    url=url, ru="Изменённый текст", en="Edited description", attach=True
                )
            )
            self.assertIn("Edited description", result["values"]["comment"])
            self.assertIn("Изменённый текст", result["emails"][1]["body"])
            host = result["recon"]["host"]
            path, _ = bundle.build(host)
            with zipfile.ZipFile(path) as z:
                self.assertIsNone(z.testzip())
                self.assertEqual(
                    len([f for f in z.namelist() if f.endswith(".jpg")]), 3
                )
                self.assertIn("Изменённый текст", z.read("report.html").decode())
                for f in z.namelist():
                    if not f.endswith(".eml"):
                        continue
                    msg = BytesParser(policy=email_policy.default).parsebytes(z.read(f))
                    self.assertEqual(len(list(msg.iter_attachments())), 3)
                    self.assertIn(policy.BRAND, msg.get_body().get_content())

    def test_form(self):
        async def run():
            from playwright.async_api import async_playwright
            import shutil

            async with async_playwright() as pw:
                b = await pw.chromium.launch(
                    executable_path=None
                    if Path(pw.chromium.executable_path).exists()
                    else shutil.which("chromium")
                )
                page = await b.new_page()
                await page.set_content(
                    '<form><input type="url" name="url"><select name="brand"><option>Выберите</option><option>Другое</option></select><textarea name="comment"></textarea></form>'
                )
                values = {
                    "url": "https://box-demo.test/",
                    "comment": policy.BRAND + " — Example",
                    "brand": policy.BRAND,
                }
                await automate.fill_text(page, values)
                await automate.pick_threats(page)
                self.assertEqual(await page.input_value("select"), "Другое")
                self.assertEqual(await page.input_value("textarea"), values["comment"])
                self.assertEqual(await page.input_value("input"), values["url"])
                await b.close()

        asyncio.run(run())

    def test_smtp(self):
        from aiosmtpd.controller import Controller

        cert = self.root / "cert.pem"
        key = self.root / "key.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-days",
                "1",
                "-keyout",
                str(key),
                "-out",
                str(cert),
            ],
            check=True,
            capture_output=True,
        )
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        os.environ["SSL_CERT_FILE"] = str(cert)
        received = []
        secret = secrets.token_hex(18)

        class Sink:
            async def handle_DATA(self, srv, session, envelope):
                received.append(envelope)
                return "250 OK"

        for mode in ("STARTTLS", "SSL"):
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            kw = (
                dict(tls_context=tls, require_starttls=True)
                if mode == "STARTTLS"
                else dict(ssl_context=tls, auth_require_tls=False)
            )
            ctl = Controller(
                Sink(),
                hostname="127.0.0.1",
                port=port,
                auth_required=True,
                auth_callback=lambda mechanism, user, pw: (
                    user == b"user" and pw == secret.encode()
                ),
                **kw,
            )
            ctl.start()
            try:
                cfg = dict(
                    self.config,
                    smtp_security=mode,
                    smtp_host="127.0.0.1",
                    smtp_port=str(port),
                    smtp_user="user",
                    smtp_pass=secret,
                )
                self.assertTrue(mailer.check(cfg)["ok"])
                self.assertFalse(mailer.check(dict(cfg, smtp_pass=secret + "x"))["ok"])
                self.assertEqual(received, [])
                server.save_config(cfg)
                url = "https://sample." + mode.lower() + ".shop/"
                info = dict(
                    url=url,
                    domain=mode.lower() + ".shop",
                    host="sample." + mode.lower() + ".shop",
                    ips=[],
                    ns=[],
                    registrar_abuse=["abuse@example.ru"],
                    ip_abuse=["abuse@example.org"],
                    cloudflare=False,
                )
                with patch.object(reactor, "recon", return_value=info):
                    req = dict(url=url, submit=True, ru="Описание", en="Description")
                    r = server.report(req)
                    self.assertEqual(len(received), 5)
                    self.assertTrue(all(x["status"] == "SENT" for x in r["emails"]))
                    self.assertEqual(len(server.report(req)["duplicates"]), 5)
                    self.assertEqual(len(received), 5)
                    events = casefile.load(info["host"])["mail_log"]
                    self.assertEqual(len(events), 5)
                    self.assertEqual(events[0]["operator"], "Иван")
                    for ev in events:
                        self.assertTrue(ev["ts"] and ev["to"])
                    for env in received:
                        msg = BytesParser(policy=email_policy.default).parsebytes(
                            env.content
                        )
                        self.assertEqual(env.mail_from, "team@example.org")
                        self.assertEqual(msg["Reply-To"], env.mail_from)
                        self.assertIn(
                            "Описание"
                            if env.rcpt_tos[0].endswith(".ru")
                            else "Description",
                            msg.get_body().get_content(),
                        )
                    received.clear()
                    for f in self.reports.rglob("*"):
                        if f.is_file():
                            self.assertNotIn(secret.encode(), f.read_bytes())
            finally:
                ctl.stop()


if __name__ == "__main__":
    unittest.main()
