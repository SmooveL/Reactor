"""Одно чтение HTTP без cookies, наследования заголовков и автоматических редиректов."""

import http.client
import ipaddress
import socket
import ssl
from urllib.parse import urlsplit
from policy import target

MAX_BYTES = 4 * 1024 * 1024


def public_ip(host, port):
    addresses = [
        ipaddress.ip_address(a[4][0])
        for a in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ]
    for ip in addresses:
        if (
            not ip.is_global
            or ip.is_multicast
            or ip.is_reserved
            or (
                ip.version == 6
                and (
                    ip.ipv4_mapped
                    or ip.sixtofour
                    or ip.teredo
                    or ip in ipaddress.ip_network("64:ff9b::/96")
                )
            )
        ):
            raise ValueError("Непубличный адрес")
    return str(addresses[0])


def fetch(url, ua, proxy=""):
    parsed = urlsplit(target(url))
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    ip = public_ip(host, port)
    if proxy:
        p = urlsplit(proxy)
        if p.scheme != "http" or not p.hostname or p.username is not None:
            raise ValueError("Нужен HTTP-прокси без пароля")
        conn = http.client.HTTPConnection(p.hostname, p.port or 8080, timeout=6)
        conn.set_tunnel("[" + ip + "]" if ":" in ip else ip, port)
    else:
        conn = http.client.HTTPConnection(ip, port, timeout=6)
    try:
        conn.connect()
        if parsed.scheme == "https":
            conn.sock = ssl.create_default_context().wrap_socket(
                conn.sock, server_hostname=host
            )
        conn.request(
            "GET",
            (parsed.path or "/") + ("?" + parsed.query if parsed.query else ""),
            headers={
                "Host": parsed.netloc,
                "User-Agent": ua,
                "Accept-Language": "ru,en;q=0.7",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
        )
        r = conn.getresponse()
        data = r.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES or r.getheader(
            "Content-Disposition", ""
        ).lower().startswith("attachment"):
            raise ValueError()
        return (
            r.status,
            dict(
                (k.lower(), v)
                for k, v in r.getheaders()
                if k.lower()
                in (
                    "content-type",
                    "location",
                    "access-control-allow-origin",
                    "content-encoding",
                )
            ),
            data,
        )
    finally:
        conn.close()
