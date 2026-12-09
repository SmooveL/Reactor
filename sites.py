"""The vendor blocklist / reputation sites, and how to reach their report form.

kind:
  report  - the page is an actual "report a bad URL" form
  lookup  - the page is a reputation lookup; you look the URL up first, then
            click their dispute / request-change / feedback control
prefill:
  template with {url}, {qurl} (percent-encoded), {domain}. Loads the page with
  the URL already in it - zero typing needed.
note:
  what YOU still have to click after the tool parks the tab. Shown in the GUI.
"""

SITES = [
    dict(
        id="google",
        name="Google Safe Browsing",
        kind="report",
        url="https://safebrowsing.google.com/safebrowsing/report_phish/",
        prefill="https://safebrowsing.google.com/safebrowsing/report_phish/?url={qurl}",
        note="Проверьте адрес, пройдите CAPTCHA и отправьте жалобу.",
    ),
    dict(
        id="microsoft",
        name="Microsoft SmartScreen",
        kind="report",
        url="https://www.microsoft.com/en-us/wdsi/support/report-unsafe-site-guest",
        prefill="https://www.microsoft.com/en-us/wdsi/support/report-unsafe-site-guest?url={qurl}",
        note="Укажите фишинг, пройдите CAPTCHA и отправьте форму.",
    ),
    dict(
        id="fortiguard",
        name="Fortiguard (Fortinet)",
        kind="lookup",
        url="https://www.fortiguard.com/webfilter",
        prefill=None,
        note="После проверки нажмите на карандаш, запросите смену категории на фишинг и укажите почту.",
    ),
    dict(
        id="brightcloud",
        name="BrightCloud (Webroot)",
        kind="lookup",
        url="https://www.brightcloud.com/tools/url-ip-lookup.php",
        prefill=None,
        note="Проверьте ссылку и запросите смену категории на фишинг.",
    ),
    dict(
        id="crdf",
        name="CRDF Threat Center",
        kind="report",
        url="https://threatcenter.crdf.fr/submit_url.html",
        prefill=None,
        note="Проверьте адрес, пройдите CAPTCHA и отправьте форму.",
    ),
    dict(
        id="netcraft",
        name="Netcraft",
        kind="report",
        url="https://report.netcraft.com/report",
        prefill=None,
        note="Используйте при SKIP или FAIL в ответе API Netcraft.",
    ),
    dict(
        id="paloalto",
        name="Palo Alto Networks URL Filtering",
        kind="lookup",
        url="https://urlfiltering.paloaltonetworks.com/",
        prefill=None,
        note="Найдите адрес и предложите сменить категорию на фишинг.",
    ),
    dict(
        id="eset",
        name="ESET",
        kind="report",
        url="https://phishing.eset.com/en-us/report",
        prefill=None,
        note="Проверьте адрес и почту, пройдите CAPTCHA.",
    ),
    dict(
        id="trendmicro",
        name="Trend Micro Site Safety",
        kind="lookup",
        url="https://global.sitesafety.trendmicro.com/",
        prefill=None,
        note="Проверьте адрес и предложите категорию «Фишинг» через обратную связь.",
    ),
    dict(
        id="bitdefender",
        name="Bitdefender",
        kind="lookup",
        url="https://www.bitdefender.com/consumer/support/answer/29358/",
        prefill=None,
        note="Инструкция по отправке. Для писем используйте submit@bitdefender.com.",
    ),
    dict(
        id="mcafee",
        name="McAfee / Trellix SiteLookup",
        kind="lookup",
        url="https://sitelookup.mcafee.com/",
        prefill=None,
        note="Проверьте ссылку и предложите категорию «Фишинг».",
    ),
    dict(
        id="forcepoint",
        name="Forcepoint CSI",
        kind="lookup",
        url="https://csi.forcepoint.com/",
        prefill=None,
        skip=True,
        note="Ранее сервис был недоступен. По умолчанию выключен.",
    ),
    dict(
        id="symantec",
        name="Symantec / Broadcom Site Review",
        kind="lookup",
        url="https://sitereview.symantec.com/",
        prefill="https://sitereview.symantec.com/#/?search={qurl}",
        note="Ознакомьтесь с условиями, проверьте адрес и оспорьте оценку.",
    ),
    dict(
        id="spam404",
        name="Spam404",
        kind="report",
        url="https://www.spam404.com/report.html",
        prefill=None,
        note="Проверьте почту и адрес, пройдите CAPTCHA.",
    ),
    dict(
        id="kaspersky",
        name="Kaspersky OpenTIP",
        kind="lookup",
        url="https://opentip.kaspersky.com/",
        prefill="https://opentip.kaspersky.com/{qurl}/?tab=lookup",
        note="Для отправки вердикта войдите в аккаунт Kaspersky.",
    ),
    dict(
        id="talos",
        name="Cisco Talos",
        kind="lookup",
        url="https://talosintelligence.com/reputation_center/",
        prefill="https://talosintelligence.com/reputation_center/lookup?search={domain}",
        note="Проверьте репутацию и оспорьте результат через поддержку.",
    ),
]

for _s in SITES:
    _s.setdefault("skip", False)  # skip=True: known broken, unchecked by default

BY_ID = {s["id"]: s for s in SITES}
