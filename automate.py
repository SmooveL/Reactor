"""Playwright driver.

Per site, in parallel (5 at a time):
  1. open the report page, decline cookies
  2. fill text fields (URL / email / name / comment)
  3. pick threat-type dropdowns and radios ("Phishing", "Fraud", "Malicious"...)
  4. replay anything you taught it on a previous run (recipes/<site>.json)
  5. detect whether a CAPTCHA guards the form
  6. Hand challenges to the operator and monitor receipts. Only explicitly
     approved, unprotected stages can use the group submission command.

While tabs are open it records what you click and choose, so next run does it
for you. Passwords are never recorded; your text is stored as {{url}}-style
tokens, never raw.

Vendor forms use a dedicated browser profile. The training session is offline.
"""

import asyncio
from pathlib import Path
import shutil
import form_queue as flow
import policy
import json
import os
import re
from datetime import datetime, timezone

from sites import SITES

HERE = os.path.dirname(os.path.abspath(__file__))
PROFILE_DIR = os.path.join(HERE, ".browser-profile")
RECIPES_DIR = os.path.join(HERE, "recipes")
LOG_PATH = os.path.join(HERE, "reports", "log.jsonl")
RECORDER_JS = os.path.join(HERE, "recorder.js")
MAX_PARALLEL = 5

# ---- field classification -------------------------------------------------
PATTERNS = [
    ("brand", re.compile(r"\bbrand\b|бренд", re.I)),
    ("email", re.compile(r"e-?mail|contact", re.I)),
    (
        "url",
        re.compile(
            r"\burl\b|website|web site|\bsite\b|address|domain|link|search|query|\bq\b",
            re.I,
        ),
    ),
    (
        "comment",
        re.compile(
            r"comment|descri|detail|message|reason|note|additional|explain|remark", re.I
        ),
    ),
    ("name", re.compile(r"(^|[^a-z])name([^a-z]|$)|full.?name|your.?name", re.I)),
]
SKIP_PAT = re.compile(
    r"captcha|turnstile|капч|password|card|phone|subscribe|newsletter", re.I
)

# ---- threat type / category, best choice first ----------------------------
THREAT_WORDS = [
    r"phish",
    r"credential.?(theft|harvest)",
    r"deceptive",
    r"fraud",
    r"scam",
    r"spoof",
    r"impersonat",
    r"malicious",
    r"\bmalware\b",
    r"security risk",
    r"suspicious",
    r"spam",
    r"compromis",
]
THREAT_RE = [re.compile(w, re.I) for w in THREAT_WORDS]
NEGATIVE_RE = re.compile(
    r"not |false positive|clean|safe|benign|remove|unblock|legitimate|dispute this",
    re.I,
)

COLLECT_JS = """
() => Array.from(document.querySelectorAll('input, textarea')).map((el, i) => {
  const r = el.getBoundingClientRect();
  let label = '';
  if (el.labels) for (const l of el.labels) label += ' ' + (l.innerText || '');
  if (el.id) { const fl = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
               if (fl) label += ' ' + (fl.innerText || ''); }
  const p = el.closest('label, .form-group, .field, td, li, div');
  return { i, type: (el.type || el.tagName).toLowerCase(),
    visible: r.width > 0 && r.height > 0 && el.offsetParent !== null,
    disabled: el.disabled || el.readOnly || !!el.closest('[data-sitekey],.cf-turnstile,.g-recaptcha,.h-captcha,.smart-captcha,[id*="captcha" i],[name*="captcha" i]'), filled: !!el.value,
    sig: [el.name, el.id, el.placeholder, el.getAttribute('aria-label'),
          el.getAttribute('title'), label, p ? (p.innerText||'').slice(0,120) : ''
         ].filter(Boolean).join(' ') };
})
"""

# Every <select> with its option texts, and every radio with its label.
CHOICES_JS = """
() => {
  const out = {selects: [], radios: []};
  document.querySelectorAll('select').forEach((el, i) => {
    const r = el.getBoundingClientRect();
    if (!(r.width > 0 && r.height > 0) || el.disabled || el.closest('[data-sitekey],.cf-turnstile,.smart-captcha,[id*="captcha" i],[name*="captcha" i]')) return;
    out.selects.push({ i, name: [el.name,el.id,el.getAttribute('aria-label'),el.labels?.[0]?.innerText].join(' '),
      chosen: el.selectedIndex,
      options: Array.from(el.options).map(o => ({v: o.value, t: (o.text||'').trim()})) });
  });
  document.querySelectorAll('input[type=radio]').forEach((el, i) => {
    const r = el.getBoundingClientRect();
    if (!(r.width > 0 && r.height > 0) || el.disabled || el.closest('[data-sitekey],.cf-turnstile,.smart-captcha,[id*="captcha" i],[name*="captcha" i]')) return;
    let label = '';
    if (el.labels) for (const l of el.labels) label += ' ' + (l.innerText || '');
    const p = el.closest('label, .form-check, .radio, li, td, div');
    out.radios.push({ i, group: el.name || '', checked: el.checked,
      text: [label, el.value, el.getAttribute('aria-label'),
             p ? (p.innerText||'').slice(0,80) : ''].filter(Boolean).join(' ').trim() });
  });
  return out;
}
"""

HARVEST_JS = "() => { try { return JSON.parse(sessionStorage.getItem('__fsrec') || '[]'); } catch(e) { return []; } }"

SUBMIT_SELECTORS = [
    "button[type=submit]",
    "input[type=submit]",
    "button:has-text('Submit Report')",
    "button:has-text('Send Report')",
    "button:has-text('Submit')",
    "button:has-text('Send')",
    "button:has-text('Report')",
    # lookup-first vendors: the first button advances to the report form
    "button:has-text('Check')",
    "button:has-text('Look up')",
    "button:has-text('Lookup')",
    "button:has-text('Search')",
    "a[role=button]:has-text('Submit')",
]

DECLINE_COOKIES = [
    "button:has-text('Reject all')",
    "button:has-text('Reject All')",
    "button:has-text('Decline')",
    "button:has-text('Only necessary')",
    "button:has-text('Necessary only')",
    "button:has-text('Deny')",
    "#onetrust-reject-all-handler",
    ".ot-pc-refuse-all-handler",
]


def classify(field):
    if field["disabled"] or not field["visible"] or field["filled"]:
        return None
    if field["type"] in (
        "hidden",
        "submit",
        "button",
        "checkbox",
        "radio",
        "file",
        "password",
    ):
        return None
    sig = field["sig"]
    if SKIP_PAT.search(sig):
        return None
    if field["type"] == "email":
        return "email"
    if field["type"] == "textarea":
        return "comment"
    for kind, pat in PATTERNS:
        if pat.search(sig):
            return kind
    return "comment" if field["type"] == "textarea" else None


def best_threat_option(texts):
    """Index of the option that best means 'this is phishing'. None if no match."""
    best, best_rank = None, len(THREAT_RE)
    for idx, t in enumerate(texts):
        if not t or NEGATIVE_RE.search(t):
            continue
        for rank, pat in enumerate(THREAT_RE):
            if pat.search(t) and rank < best_rank:
                best, best_rank = idx, rank
                break
    return best


# ---- recipes --------------------------------------------------------------


def recipe_path(site_id):
    if not re.fullmatch(r"[a-z0-9_-]+", site_id):
        raise ValueError("Некорректный идентификатор формы")
    return os.path.join(RECIPES_DIR, f"{site_id}.json")


def load_recipe(site_id):
    p = recipe_path(site_id)
    if not os.path.exists(p):
        return []
    try:
        data = json.load(open(p))
        return data["steps"] if data.get("learned_from_brand") == policy.BRAND else []
    except Exception:
        return []


def tokenize(value, values):
    """Strip anything target-specific out of recorded text and leave a token.

    Substring-level, not whole-value: a free-text answer like
    f"Fake {policy.BRAND} login at tegexyy.top" becomes
    "Fake {{brand}} login at {{domain}}" so it re-renders correctly for the next
    victim brand instead of naming the wrong company."""
    if not isinstance(value, str) or not value.strip():
        return value
    out = value
    if values.get("comment") and out.strip() == str(values["comment"]).strip():
        return "{{comment}}"
    # Longest actual value first, so the URL is tokenized before its own domain.
    for kind in sorted(
        ("url", "email", "comment", "name", "brand", "domain"),
        key=lambda k: -len(str(values.get(k) or "")),
    ):
        actual = str(values.get(kind) or "")
        if len(actual) >= 3:
            out = re.sub(re.escape(actual), "{{%s}}" % kind, out, flags=re.I)
    if "{{" not in out and len(out) > 120:
        return (
            "{{typed}}"  # long unrecognised prose: remember the field, forget the words
        )
    return out


def detokenize(value, values):
    if not isinstance(value, str):
        return value
    if value == "{{typed}}":
        return values.get("comment", "")
    for kind in ("url", "email", "comment", "name", "brand", "domain"):
        value = value.replace("{{%s}}" % kind, str(values.get(kind) or ""))
    return value


def generalizes_as(text, values):
    """How should a recorded menu/radio choice carry over to the NEXT report?

    threat  - "Phishing", "Malicious" - means the same thing every time, replay it
    brand   - names the impersonated company - must be re-picked for the new brand
    target  - names this URL/domain - must be re-derived
    sticky  - unrecognised - replay it, but flag it for your glance
    """
    t = (text or "").strip()
    if not t:
        return "sticky"
    low = t.lower()
    for kind in ("url", "domain", "email"):
        v = str(values.get(kind) or "")
        if len(v) >= 4 and v.lower() in low:
            return "target"
    brand = str(values.get("brand") or "")
    if brand_option([low], False) is not None or (
        len(brand) >= 3 and brand.lower() in low
    ):
        return "brand"
    if not NEGATIVE_RE.search(t) and any(p.search(t) for p in THREAT_RE):
        return "threat"
    return "sticky"


def save_recipe(site_id, steps, values):
    if not steps:
        return 0
    os.makedirs(RECIPES_DIR, exist_ok=True)
    clean, seen = [], set()
    for s in steps:
        act = s.get("act")
        if re.search(
            r"passw|secret|token|парол|captcha|капч|turnstile|api.key",
            s.get("sel", ""),
            re.I,
        ):
            continue
        if act == "fill":
            s = {k: s[k] for k in ("act", "sel", "value")}
        if act == "click" and (
            s.get("type") == "submit"
            or re.search("отправ|пожалова|submit|send|report", s.get("text", ""), re.I)
        ):
            continue
        if act == "fill":
            s = {
                **s,
                "value": tokenize(s.get("value"), values),
                "gen": generalizes_as(s.get("value"), values),
            }
        elif act in ("select", "check"):
            s = {
                **s,
                "gen": generalizes_as(s.get("text"), values),
                "text": tokenize(s.get("text"), values),
            }
        if s.get("gen") == "brand" and act == "select":
            s.update(value="", text="{{brand}}")
        key = (act, s.get("sel"), str(s.get("value")), str(s.get("checked")))
        if key in seen:
            continue
        seen.add(key)
        clean.append(s)
    json.dump(
        {
            "site": site_id,
            "updated": datetime.now(timezone.utc).isoformat(),
            "learned_from_brand": values.get("brand") or None,
            "steps": clean,
        },
        open(recipe_path(site_id), "w"),
        indent=2,
    )
    return len(clean)


async def pick_option_matching(loc, wanted):
    """Choose the <select> option whose visible text mentions `wanted`."""
    try:
        opts = await loc.evaluate(
            "el => Array.from(el.options).map(o => [o.value, o.text])"
        )
    except Exception:
        return None
    if wanted == policy.BRAND:
        idx = brand_option([text for _, text in opts])
        if idx is None:
            return None
        await loc.select_option(value=opts[idx][0], timeout=2500)
        return opts[idx][1]
    for value, text in opts:
        if wanted.lower() in (text or "").lower():
            await loc.select_option(value=value, timeout=2500)
            return text
    return None


async def replay(page, steps, values):
    """Replay learned steps, but re-derive anything that was specific to the last
    target. Returns (steps_applied, flags) - flags are things you should eyeball."""
    done, flags = 0, []
    for st in steps:
        if await has_captcha(page):
            break
        gen = st.get("gen", "sticky")
        try:
            loc = page.locator(st["sel"]).first
            if not await loc.is_visible(timeout=1200):
                continue
            act = st.get("act")

            if act == "fill":
                if await loc.evaluate(
                    "e=>e.type==='password'||e.type==='file'||!!e.value"
                ):
                    continue
                await loc.fill(detokenize(st.get("value", ""), values), timeout=2500)

            elif act == "select":
                if gen == "threat":
                    await loc.select_option(value=st.get("value"), timeout=2500)
                elif gen in ("brand", "target"):
                    wanted = values.get("brand" if gen == "brand" else "domain") or ""
                    hit = await pick_option_matching(loc, wanted) if wanted else None
                    if not hit:
                        flags.append(
                            f"В списке не найден вариант '{wanted}', проверьте вручную"
                        )
                        continue
                else:
                    await loc.select_option(value=st.get("value"), timeout=2500)
                    flags.append(
                        f"прошлый ответ '{(st.get('text') or '')[:32]}' — проверьте"
                    )

            elif act == "check":
                if gen in ("brand", "target"):
                    flags.append("Выберите значение вручную")
                    continue
                if st.get("checked", True):
                    await loc.check(timeout=2500)
                if gen == "sticky":
                    flags.append(
                        f"прошлый выбор '{(st.get('text') or '')[:32]}' — проверьте"
                    )

            elif act == "click":
                if re.search(
                    r"submit|send|report now|отправ|пожалова", st.get("text", ""), re.I
                ):
                    continue  # replaying a submit is the one thing we never do here
                if await loc.evaluate(
                    "e=>!!e.closest('button[type=submit],button:not([type]),input[type=submit]')"
                ):
                    continue
                await loc.click(timeout=2500)
            else:
                continue

            done += 1
            await page.wait_for_timeout(250)
        except Exception:
            continue
    return done, flags


# ---- page work ------------------------------------------------------------


async def recording(page, on):
    """Recorder is armed only while the tab belongs to you."""
    try:
        await page.evaluate(
            f"() => {{ window.__fsrec_on = {'true' if on else 'false'}; }}"
        )
    except Exception:
        pass


async def decline_cookies(page):
    for sel in DECLINE_COOKIES:
        try:
            btn = page.locator(sel).first
            if await btn.is_visible(timeout=350):
                await btn.click(timeout=1500)
                return
        except Exception:
            pass


async def fill_text(page, values):
    try:
        fields = await page.evaluate(COLLECT_JS)
    except Exception:
        return []
    boxes = page.locator("input, textarea")
    done, used = [], set()
    for f in fields:
        kind = classify(f)
        if not kind or kind in used or not values.get(kind):
            continue
        try:
            await boxes.nth(f["i"]).fill(values[kind], timeout=3000)
            used.add(kind)
            done.append(kind)
        except Exception:
            continue
    return done


def brand_option(texts, allow_other=True):
    for pattern in [r"золотое\s+яблоко|gold[ -]?apple"] + (
        [r"^\s*(?:other|другое|иной|другой)\b"] if allow_other else []
    ):
        for i, t in enumerate(texts):
            if re.search(pattern, t, re.I):
                return i
    return None


def choose(name, texts):
    if (
        re.search(r"brand|бренд|компани|impersonat", name, re.I)
        or brand_option(texts, False) is not None
    ):
        return brand_option(texts)
    return best_threat_option(texts)


async def pick_threats(page):
    """Set every dropdown / radio group that looks like a threat classifier."""
    picked = []
    try:
        ch = await page.evaluate(CHOICES_JS)
    except Exception:
        return picked
    selects = page.locator("select")
    for s in ch["selects"]:
        idx = choose(s["name"], [o["t"] for o in s["options"]])
        if idx is None or idx == s["chosen"]:
            continue
        try:
            await selects.nth(s["i"]).select_option(
                value=s["options"][idx]["v"], timeout=2500
            )
            picked.append(f"{s['name'] or 'dropdown'}={s['options'][idx]['t']}")
        except Exception:
            continue
    radios = page.locator("input[type=radio]")
    by_group, seen_groups = {}, set()
    for r in ch["radios"]:
        by_group.setdefault(r["group"], []).append(r)
    for group, members in by_group.items():
        if group in seen_groups or (
            not re.search("brand|бренд", group, re.I)
            and any(m["checked"] for m in members)
        ):
            continue
        idx = choose(group, [m["text"] for m in members])
        if idx is None:
            continue
        try:
            await radios.nth(members[idx]["i"]).check(timeout=2500)
            picked.append(f"{group or 'radio'}={members[idx]['text'][:32]}")
            seen_groups.add(group)
        except Exception:
            continue
    return picked


async def has_captcha(page):
    view = await flow.snapshot(page)
    return not view or view["captcha"]


async def find_submit(page):
    """A backgrounded tab reports differently than a fronted one, so anything that
    is about to be clicked gets fronted first."""
    for sel in SUBMIT_SELECTORS:
        try:
            loc = page.locator(sel).first
            if await loc.count() and await loc.is_visible(timeout=800):
                return loc
        except Exception:
            continue
    return None


def expand(template, url):
    import urllib.parse

    p = urllib.parse.urlparse(url)
    return template.format(
        url=url, qurl=urllib.parse.quote(url, safe=""), domain=p.hostname or url
    )


async def prepare(ctx, site, url, values, recorder_src, sem, entry_cb):
    entry = {
        "site": site["id"],
        "state": "opening",
        "name": site["name"],
        "kind": site["kind"],
        "filled": [],
        "picked": [],
        "replayed": 0,
        "captcha": None,
        "can_autosubmit": False,
        "submitted": False,
        "verified": False,
        "stage": 1,
        "flags": [],
        "status": "открытие",
        "note": site["note"],
        "ts": datetime.now(timezone.utc).isoformat(),
        "reported_url": url,
        "recipe_steps": len(load_recipe(site["id"])),
    }
    page = None
    async with sem:
        try:
            page = await ctx.new_page()
            if recorder_src:
                await page.add_init_script(recorder_src)
            target = expand(site["prefill"], url) if site["prefill"] else site["url"]
            entry["opened"] = target
            response = await page.goto(
                target, wait_until="domcontentloaded", timeout=45000
            )
            if response and response.status >= 400 and not await has_captcha(page):
                raise ValueError("Страница недоступна")
            await recording(page, False)
            protected_at_load = await has_captcha(page)
            if not protected_at_load:
                await decline_cookies(page)
            await page.wait_for_timeout(1500)

            entry["filled"] = await fill_text(page, values)
            if (
                not protected_at_load
                and not entry["filled"]
                and not await has_captcha(page)
            ):
                # SPA sites paint their inputs late. One patient rescan.
                await page.wait_for_timeout(4000)
                if not await has_captcha(page):
                    await decline_cookies(page)
                entry["filled"] = await fill_text(page, values)

            if not protected_at_load and not await has_captcha(page):
                entry["picked"] = await pick_threats(page)
                entry["replayed"], entry["flags"] = await replay(
                    page, load_recipe(site["id"]), values
                )
                if entry["replayed"] and not await has_captcha(page):
                    entry["picked"] += await pick_threats(page)
                    if not entry["filled"]:
                        entry["filled"] = await fill_text(page, values)
            view = await flow.snapshot(page)
            if view is None:
                raise ValueError("Нет ответа от формы")
            flow.remember(entry, view)
            entry["captcha"] = protected_at_load or view["captcha"]
            bits = []
            if entry["filled"]:
                bits.append("заполнено полей: " + str(len(entry["filled"])))
            if entry["picked"]:
                bits.append(f"{len(entry['picked'])} значений выбрано")
            if entry["replayed"]:
                bits.append(f"{entry['replayed']} шагов по рецепту")
            if entry["flags"]:
                bits.append(f"{len(entry['flags'])} требуют внимания")
            text = ", ".join(bits)
            if entry["captcha"]:
                flow.handoff(entry)
            elif await find_submit(page) and not entry["flags"]:
                flow.update(
                    entry, "ready", (text + " · " if text else "") + "готово к отправке"
                )
                await recording(page, True)
            else:
                flow.update(
                    entry,
                    "manual",
                    (text + " · " if text else "") + "проверьте вкладку вручную",
                )
                await recording(page, True)
        except Exception as e:
            flow.update(entry, "error", f"Ошибка открытия ({type(e).__name__})")
    entry_cb(entry)
    return page, entry


DONE_RE = flow.RECEIPT


async def submit_one(page, entry, values):
    """Один подтверждённый оператором этап. После CAPTCHA вкладка навсегда ручная."""
    policy.deliverable(entry["reported_url"])
    if entry.get("state") != "ready" or entry.get("manual") or entry.get("submitted"):
        return entry
    if entry.get("captcha") or await has_captcha(page):
        return flow.handoff(entry)
    try:
        await page.bring_to_front()
        await page.wait_for_timeout(300)
        btn = await find_submit(page)
        if not btn:
            return flow.update(entry, "manual", "Кнопка не найдена. Проверьте вкладку.")
        await recording(page, False)
        before = page.url
        current = await flow.snapshot(page)
        if (
            not current
            or not current["loaded"]
            or not flow.same_origin(before, entry.get("origin", ""))
        ):
            return flow.update(
                entry, "manual", "Страница изменилась. Проверьте вкладку вручную."
            )
        if current["captcha"]:
            return flow.handoff(entry)
        flow.remember(entry, current)
        await btn.click(timeout=6000)
        entry["submitted"] = True
        await page.wait_for_timeout(3500)
        view = await flow.snapshot(page)
        flow.reconcile(entry, view)
        if entry["state"] != "ready":
            return entry
        if (
            view
            and view["controls"]
            and flow.same_origin(view["href"], entry["origin"])
            and entry["stage"] < 3
        ):
            filled = await fill_text(page, values)
            if await has_captcha(page):
                return flow.handoff(entry)
            newly = await pick_threats(page)
            if await has_captcha(page):
                return flow.handoff(entry)
            if (newly or filled) and await find_submit(page):
                entry.update(
                    stage=entry["stage"] + 1,
                    submitted=False,
                    filled=filled,
                    picked=newly,
                )
                await recording(page, True)
                return flow.update(
                    entry,
                    "ready",
                    f"Этап {entry['stage']} готов. Проверьте перед отправкой.",
                )
        return flow.update(
            entry, "unconfirmed", "Нет подтверждения. Повторная отправка отключена."
        )
    except Exception as e:
        return flow.update(
            entry, "error", f"Ошибка отправки ({type(e).__name__}). Проверьте вкладку."
        )


async def open_all(
    url,
    values,
    site_ids=None,
    headless=False,
    stop_event=None,
    commands=None,
    on_result=None,
    learn=True,
    auto_focus=False,
    demo=False,
):
    from playwright.async_api import async_playwright

    if demo:
        url = policy.target(url)
        if not policy.demo(url):
            raise ValueError("Нужен учебный адрес")
        learn = False
    else:
        url = policy.deliverable(url)
    values.update(brand=policy.BRAND, url=url)
    chosen = [
        s for s in SITES if (s["id"] in site_ids if site_ids else not s.get("skip"))
    ]
    if demo:
        chosen = [
            dict(
                id=f"demo{i}",
                name=f"Учебная форма № {i}",
                url=f"https://forms.reactor.test/{i}",
                kind="report",
                prefill=None,
                note="Поставьте отметку и отправьте форму в учебном окне.",
            )
            for i in (1, 2)
        ]
    recorder_src = (
        Path(RECORDER_JS).read_text(encoding="utf8")
        if learn and os.path.exists(RECORDER_JS)
        else ""
    )
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    entries, pages = {}, {}

    def publish(e):
        entries[e["site"]] = e
        e["demo"] = demo
        if demo and e.get("state") == "captcha":
            e["status"] = "Поставьте отметку в учебном окне и отправьте форму в макет."
        if demo and e.get("verified"):
            e["status"] = "Учебный макет подтвердил получение."
        # ponytail: append-on-change, not a bulk write at the end. A killed session
        # used to lose every result it had already produced.
        try:
            with open(LOG_PATH, "a") as f:
                f.write(json.dumps(e) + "\n")
        except Exception:
            pass
        if on_result:
            on_result(dict(e))

    async with async_playwright() as pw:
        executable = (
            None
            if Path(pw.chromium.executable_path).exists()
            else shutil.which("chromium")
        )
        if demo:
            browser = await pw.chromium.launch(
                executable_path=executable,
                headless=headless,
                args=[
                    "--disable-background-networking",
                    "--host-resolver-rules=MAP * ~NOTFOUND",
                ],
            )
            ctx = await browser.new_context(
                service_workers="block", accept_downloads=False
            )
            source = Path(HERE, "demo", "manual.html").read_bytes()

            async def restrict(route):
                if (
                    route.request.url in {s["url"] for s in chosen}
                    and route.request.method == "GET"
                ):
                    return await route.fulfill(
                        content_type="text/html; charset=utf-8", body=source
                    )
                await route.abort()

            await ctx.route("**/*", restrict)
            await ctx.route_web_socket("**/*", lambda ws: ws.close())
        else:
            ctx = await pw.chromium.launch_persistent_context(
                PROFILE_DIR,
                executable_path=executable,
                headless=headless,
                viewport={"width": 1280, "height": 900},
            )
        sem = asyncio.Semaphore(MAX_PARALLEL)
        done = await asyncio.gather(
            *[prepare(ctx, s, url, values, recorder_src, sem, publish) for s in chosen],
            return_exceptions=True,
        )
        for site, res in zip(chosen, done):
            if isinstance(res, tuple):
                page, entry = res
                if page:
                    pages[entry["site"]] = page

            else:
                publish(
                    dict(
                        site=site["id"],
                        name=site["name"],
                        reported_url=url,
                        state="error",
                        status="Не удалось открыть форму.",
                    )
                )

        async def harvest():
            saved = 0
            for sid, page in list(pages.items()):
                if (
                    entries[sid].get("manual")
                    or page.is_closed()
                    or await has_captcha(page)
                ):
                    continue
                try:
                    steps = await page.evaluate(HARVEST_JS)
                except Exception:
                    continue
                n = save_recipe(sid, steps, values)
                if n and entries.get(sid, {}).get("learned") != n:
                    entries[sid]["learned"] = n
                    publish(entries[sid])
                    saved += n
            return saved

        if stop_event is not None:
            await flow.manage(
                pages,
                entries,
                publish,
                stop_event,
                commands,
                lambda p, e: submit_one(p, e, values),
                harvest if learn else None,
                auto_focus,
            )
        else:
            input("Завершите проверку вкладок и нажмите Enter для выхода.")
            for sid, page in pages.items():
                if entries[sid]["state"] not in flow.FINAL:
                    publish(await flow.inspect_tab(page, entries[sid]))
        if learn:
            await harvest()

        await ctx.close()
    return list(entries.values())


def run(
    url,
    values,
    site_ids=None,
    headless=False,
    stop_event=None,
    commands=None,
    on_result=None,
    learn=True,
    auto_focus=False,
    demo=False,
):
    return asyncio.run(
        open_all(
            url,
            values,
            site_ids,
            headless,
            stop_event,
            commands,
            on_result,
            learn,
            auto_focus,
            demo,
        )
    )


def selftest():
    assert (
        classify(
            {
                "type": "text",
                "visible": True,
                "disabled": False,
                "filled": False,
                "sig": "Enter the phishing URL",
                "i": 0,
            }
        )
        == "url"
    )
    assert (
        classify(
            {
                "type": "text",
                "visible": True,
                "disabled": False,
                "filled": True,
                "sig": "url",
                "i": 0,
            }
        )
        is None
    )
    assert (
        classify(
            {
                "type": "text",
                "visible": True,
                "disabled": False,
                "filled": False,
                "sig": "captcha code",
                "i": 0,
            }
        )
        is None
    )
    # threat picking: phishing beats generic, negatives never win
    assert best_threat_option(["Select one", "Spam", "Phishing", "Malware"]) == 2
    assert best_threat_option(["Select", "This is NOT phishing", "Fraud"]) == 2
    assert best_threat_option(["Blue", "Green"]) is None
    assert best_threat_option(["Select a category", "Malicious Site"]) == 1
    assert DONE_RE.search("Thank you for your submission")
    assert DONE_RE.search("Your report has been received")
    assert not DONE_RE.search("Please complete the form below")
    assert not DONE_RE.search(
        "Terms of Service. Categories submitted by users are reviewed."
    ), "boilerplate containing 'submitted' must not read as a confirmation"
    assert brand_option(["Other", "Gold Apple"]) == 1
    assert choose("brand", ["A", "Другое"]) == 1
    tg = {
        "url": "https://www.tegexyy.top/",
        "domain": "tegexyy.top",
        "brand": policy.BRAND,
        "email": "me@example.org",
        "name": "Оператор",
        "comment": "Проверка",
    }
    wa = dict(tg, url="https://x.shop", domain="x.shop")
    got = tokenize(f"Fake {policy.BRAND} login at tegexyy.top", tg)
    assert detokenize(got, wa) == f"Fake {policy.BRAND} login at x.shop"
    assert tokenize("x" * 130, tg) == "{{typed}}", (
        "long unrecognised prose must not be stored raw"
    )
    assert tokenize("Credential harvesting", tg) == "Credential harvesting", (
        "short generic answers stay usable"
    )

    assert generalizes_as("Phishing", tg) == "threat"
    assert generalizes_as(policy.BRAND, tg) == "brand"
    assert generalizes_as("tegexyy.top", tg) == "target"
    assert generalizes_as("Financial services", tg) == "sticky"
    assert generalizes_as("This is not phishing", tg) == "sticky", (
        "negatives are never a threat pick"
    )

    import tempfile

    global RECIPES_DIR
    keep = RECIPES_DIR
    RECIPES_DIR = tempfile.mkdtemp()
    try:
        save_recipe(
            "t",
            [
                {"act": "fill", "sel": "#u", "value": "https://www.tegexyy.top/"},
                {
                    "act": "fill",
                    "sel": "#c",
                    "value": f"Fake {policy.BRAND} login at tegexyy.top",
                },
                {"act": "select", "sel": "#cat", "value": "ph", "text": "Phishing"},
                {"act": "select", "sel": "#brand", "value": "tg", "text": policy.BRAND},
                {
                    "act": "check",
                    "sel": "#r1",
                    "checked": True,
                    "text": "Credential phishing",
                },
            ],
            tg,
        )
        steps = load_recipe("t")
        by = {x["sel"]: x for x in steps}
        assert by["#u"]["value"] == "{{url}}"
        assert by["#c"]["value"] == "Fake {{brand}} login at {{domain}}"
        assert by["#cat"]["gen"] == "threat", "threat category must replay verbatim"
        assert by["#brand"]["gen"] == "brand", (
            "brand dropdown must be re-picked, not replayed"
        )
        assert by["#r1"]["gen"] == "threat"
        blob = json.dumps(steps).lower()
        assert "goldapple.ru" not in blob and "tegexyy" not in blob, (
            "recipe still hard-codes the brand/domain it was learned on: " + blob
        )
    finally:
        RECIPES_DIR = keep
    assert (
        expand("https://x/?u={qurl}&d={domain}", "https://www.bad.top/a?b=1")
        == "https://x/?u=https%3A%2F%2Fwww.bad.top%2Fa%3Fb%3D1&d=www.bad.top"
    )
    print("automate selftest OK")


if __name__ == "__main__":
    selftest()
