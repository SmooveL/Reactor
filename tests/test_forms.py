"""Локальные макеты. Все ответы внешнего API подменены."""

import asyncio
import json
import os
from pathlib import Path
import queue
import shutil
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
import zipfile
from playwright.async_api import async_playwright

import automate
import casefile
import bundle
import form_queue as flow
import policy
import reactor
import server

URL = "https://box-demo.test/"
HOST = "box-demo.test"


def view(text="", **changes):
    v = dict(
        captcha=False,
        controls=False,
        loaded=True,
        body=text,
        href="https://forms.reactor.test/1",
    )
    v.update(changes)
    return v


class FormTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        for obj, key, value in [
            (server, "CONFIG", str(root / "config.json")),
            (policy, "CONFIG", root / "config.json"),
            (casefile, "REPORTS", folder.name),
            (server, "REPORTS", folder.name),
            (bundle, "REPORTS", folder.name),
            (automate, "RECIPES_DIR", str(root / "recipes")),
            (automate, "LOG_PATH", str(root / "forms.log")),
            (server, "RUNS_LOG", str(root / "runs.jsonl")),
        ]:
            p = patch.object(obj, key, value)
            p.start()
            self.addCleanup(p.stop)
        env = patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        self.cfg = dict(
            server.DEFAULT_CONFIG,
            netcraft_api_first="on",
            smtp_from="reports@example.org",
        )
        server.save_config(self.cfg)

    def test_positive_receipt_required(self):
        item = flow.handoff({})
        flow.remember(item, view(captcha=True, controls=True))
        text = "Ваше обращение получено."
        for v in [
            None,
            view(),
            view("Спасибо!"),
            view(text, controls=True),
            view(text, captcha=True),
            view(text, loaded=False),
            view(text, href="https://other.test/"),
            view("Ошибка отправки. " + text),
        ]:
            flow.reconcile(item, v)
            self.assertFalse(item.get("verified"))
            self.assertFalse(item["can_autosubmit"])
        flow.reconcile(item, view(text))
        self.assertTrue(item["verified"])
        self.assertEqual(flow.reconcile(item, None)["state"], "confirmed")

    def test_old_receipt_does_not_count(self):
        item = flow.handoff({})
        text = "Thank you for your report"
        flow.remember(item, view(text, controls=True))
        self.assertEqual(flow.reconcile(item, view(text))["state"], "unconfirmed")

    def test_late_challenge_blocks_even_after_widget_is_gone(self):
        async def run():
            async with async_playwright() as pw:
                executable = (
                    None
                    if Path(pw.chromium.executable_path).exists()
                    else shutil.which("chromium")
                )
                browser = await pw.chromium.launch(executable_path=executable)
                page = await browser.new_page()
                await page.set_content(
                    '<form onsubmit="window.sent=true;return false"><button type=submit>Send</button></form>'
                )
                item = flow.update(
                    dict(reported_url="https://sample.shop/", stage=1), "ready", ""
                )
                flow.remember(item, await flow.snapshot(page))
                await page.evaluate(
                    """()=>{document.querySelector('form').insertAdjacentHTML('afterbegin','<div class="cf-turnstile"></div>')}"""
                )
                await automate.submit_one(page, item, {})
                self.assertEqual(item["state"], "captcha")
                await page.evaluate("document.querySelector('div').remove()")
                await flow.inspect_tab(page, item)
                await automate.submit_one(page, item, {})
                self.assertFalse(await page.evaluate("window.sent"))
                self.assertEqual(item["state"], "unconfirmed")
                await browser.close()

        asyncio.run(run())

    def test_recording_excludes_challenge_fields(self):
        async def run():
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(
                    executable_path=None
                    if Path(pw.chromium.executable_path).exists()
                    else shutil.which("chromium")
                )
                page = await browser.new_page()
                await page.route(
                    "**/*",
                    lambda route: route.fulfill(
                        content_type="text/html",
                        body='<div class="smart-captcha"><input name="code"></div>',
                    ),
                )
                await page.add_init_script(path=automate.RECORDER_JS)
                await page.goto("https://forms.reactor.test/")
                await automate.recording(page, True)
                await page.locator("input").fill("local-test")
                await page.locator("input").blur()
                self.assertEqual(await page.evaluate(automate.HARVEST_JS), [])
                await browser.close()

        asyncio.run(run())

    def test_netcraft_no_blind_retry_or_html_success(self):
        for status, body, expected in [
            (200, "<html>Waiting</html>", "UNKNOWN"),
            (200, '{"success":false}', "UNKNOWN"),
            (201, '{"uuid":"abcd"}', "OK"),
            (0, "", "UNKNOWN"),
            (429, "", "HTTP 429"),
        ]:
            with patch.object(reactor, "http", return_value=(status, body)) as send:
                self.assertEqual(
                    reactor.submit_netcraft(
                        "https://sample.shop/x", "team@example.org"
                    )[0],
                    expected,
                )
                send.assert_called_once()

    def test_duplicate_mail_excluded(self):
        url = "https://sample.shop/x"
        req = dict(
            url=url,
            do_browser=True,
            site_ids=["netcraft"],
            do_emails=True,
            prefer_netcraft=True,
        )
        with patch.object(
            reactor,
            "recon",
            return_value=dict(
                host="sample.shop", domain="sample.shop", url=url, cloudflare=False
            ),
        ):
            record = server.report(req)
            recipients = {m["to"] for m in record["emails"]}
            self.assertNotIn("scam@netcraft.com", recipients)
            self.assertIn("info@cert.ru", recipients)

    def test_session_scope(self):
        e = dict(site="demo1", state="captcha", manual=True, stage=1)
        ready = dict(site="manualtest", state="ready", stage=2, can_autosubmit=True)
        with patch.dict(
            server.STATE,
            browser_thread=threading.current_thread(),
            commands=queue.Queue(),
            stop=threading.Event(),
            session="valid",
            form_url="https://sample.shop/",
            live=dict(demo1=e, manualtest=ready),
            demo=False,
        ):
            for req in [
                dict(session="old", site="demo1"),
                dict(session="valid", site="unknown"),
            ]:
                with self.assertRaises(ValueError):
                    server.browser_command(req, "focus")
            with self.assertRaises(ValueError):
                server.browser_command(
                    dict(session="valid", stages={"manualtest": 1}), "submit"
                )
            server.browser_command(
                dict(session="valid", stages=dict(demo1=1, manualtest=2)), "submit"
            )
            self.assertEqual(
                server.STATE["commands"].get_nowait(), ("submit", "manualtest", 2)
            )
            self.assertTrue(server.STATE["commands"].empty())
            server.STATE["form_url"] = "https://login.goldapple.ru/"
            with self.assertRaises(ValueError):
                server.browser_command(
                    dict(session="valid", stages={"manualtest": 2}), "submit"
                )

    def test_api_preference_dedup(self):
        url = "https://sample.shop/x"
        req = dict(
            url=url,
            submit=True,
            do_browser=True,
            site_ids=["netcraft"],
            do_emails=False,
            prefer_netcraft=True,
        )
        send = Mock(return_value=("OK", ""))
        other = Mock()
        with (
            patch.object(
                reactor,
                "API_TARGETS",
                [("Netcraft", send, True), ("Another", other, False)],
            ),
            patch.object(
                reactor,
                "recon",
                side_effect=lambda u: dict(
                    host="sample.shop", domain="sample.shop", url=u, cloudflare=False
                ),
            ),
            patch.object(
                server, "start_browser", return_value={"started": True}
            ) as browser,
        ):
            server.report(dict(req, submit=False))
            send.assert_not_called()
            server.report(req)
            server.report(req)
            send.assert_called_once_with(url, "reports@example.org")
            browser.assert_not_called()
            server.report(dict(req, url="https://sample.shop/y", prefer_netcraft=False))
            browser.assert_called_once()
            send.return_value = ("UNKNOWN", "Нет ответа")
            server.report(dict(req, url="https://sample.shop/z"))
            self.assertEqual(browser.call_count, 1)
            other.assert_not_called()

    def test_live_demo_queue(self):
        async def run():
            stop = threading.Event()
            commands = queue.Queue()
            events = []
            original = flow.manage

            async def simulate(pages, entries, publish, *args):
                self.assertEqual(len(pages), 2)
                self.assertTrue(all(e["manual"] for e in entries.values()))
                task = asyncio.create_task(original(pages, entries, publish, *args))
                try:
                    # The test only exercises our offline training controls.
                    first = pages["demo1"]
                    await first.get_by_role("checkbox").check()
                    await first.get_by_role("button").click()
                    commands.put(("check", "demo1", 1))
                    commands.put(("skip", "demo2", 1))
                    for _ in range(25):
                        if (
                            entries["demo1"]["state"] == "confirmed"
                            and entries["demo2"]["state"] == "skipped"
                        ):
                            break
                        await asyncio.sleep(0.2)
                finally:
                    stop.set()
                    await task

            def record(entry):
                events.append((entry["site"], entry["state"]))
                casefile.record_vendor(HOST, dict(entry, operator="Анна", session="a"))

            with patch.object(flow, "manage", simulate):
                await automate.open_all(
                    URL,
                    {},
                    headless=True,
                    stop_event=stop,
                    commands=commands,
                    on_result=record,
                    auto_focus=True,
                    demo=True,
                )
            self.assertIn(("demo1", "confirmed"), events)
            self.assertIn(("demo2", "skipped"), events)
            c = casefile.load(HOST)
            self.assertEqual(len(c["captcha_log"]), 4)
            self.assertTrue(
                all(
                    m["cost_rub"] == 0 and m["operator"] == "Анна" and m["ts"]
                    for m in c["captcha_log"]
                )
            )
            path, _ = bundle.build(HOST)
            with zipfile.ZipFile(path) as z:
                self.assertIn("Журнал ручной проверки", z.read("report.html").decode())
                self.assertEqual(len(json.loads(z.read("case.json"))["captcha_log"]), 4)
            self.assertFalse(Path(automate.RECIPES_DIR).exists())

        asyncio.run(run())

    def test_demo_rejects_outside_urls(self):
        for url in [
            "https://example.org/",
            "https://goldapple.ru/",
            "https://box-demo.test.other.org/",
        ]:
            with self.assertRaises(ValueError):
                server.start_browser(url, {}, [], HOST, demo=True)
