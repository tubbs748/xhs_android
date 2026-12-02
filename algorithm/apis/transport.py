"""HTTPS, cookies, decompression and response interpretation for edith GETs."""

import gzip
import http.client
import json
from http.cookiejar import CookieJar
from urllib.request import Request

from .params import HOST


class EdithTransport:
    """One cookie jar and bounded HTTP requests; no signing or telemetry access."""

    def __init__(self):
        self.cookies = CookieJar()

    def send(self, request: dict, *, timeout=25) -> dict:
        if (request["method"], request["host"]) != ("GET", HOST) or "path" not in request:
            raise ValueError("expected a GET request for edith built by this package")
        target = request["path"] + ("?" + request["raw_query"]
                                    if request["raw_query"] else "")
        cookie_request = Request("https://" + HOST + target, headers=request["headers"])
        self.cookies.add_cookie_header(cookie_request)
        headers = dict(cookie_request.header_items())
        headers["Accept-Encoding"] = "gzip"
        conn = http.client.HTTPSConnection(HOST, timeout=timeout)
        try:
            conn.request("GET", target, headers=headers)
            response = conn.getresponse()
            self.cookies.extract_cookies(response, cookie_request)
            body = response.read()
            if response.getheader("Content-Encoding", "").lower() == "gzip":
                body = gzip.decompress(body)
            try:
                value = json.loads(body)
            except (ValueError, UnicodeDecodeError):
                value = None
            ok = (
                response.status == 200
                and isinstance(value, dict)
                and value.get("code") == 0
                and value.get("success") is True
            )
            return {
                "status": response.status,
                "headers": response.getheaders(),
                "body": body,
                "value": value,
                "ok": ok,
            }
        finally:
            conn.close()
