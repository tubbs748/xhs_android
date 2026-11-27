"""Bounded activate HTTPS transport; retains cookies and decodes response bodies."""

import gzip
import http.client
from http.cookiejar import CookieJar
from urllib.request import Request

from .params import HOST, PATH


class ActivateTransport:
    def __init__(self):
        self.cookies = CookieJar()

    def send(self, request, *, timeout=20):
        if (request["method"], request["host"], request["path"]) != ("POST", HOST, PATH):
            raise ValueError("expected activate POST")
        body = request["body"].encode("ascii")
        req = Request(
            "https://" + HOST + PATH, data=body, headers=request["headers"], method="POST"
        )
        self.cookies.add_cookie_header(req)
        conn = http.client.HTTPSConnection(HOST, timeout=timeout)
        try:
            conn.request("POST", PATH, body=body, headers=dict(req.header_items()))
            response = conn.getresponse()
            self.cookies.extract_cookies(response, req)
            raw = response.read()
            if response.getheader("Content-Encoding", "").lower() == "gzip":
                raw = gzip.decompress(raw)
            return {"status": response.status, "headers": response.getheaders(), "body": raw}
        finally:
            conn.close()
