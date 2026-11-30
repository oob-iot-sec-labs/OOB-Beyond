"""HTTP observations and independent guest serial checks."""

import http.cookiejar
import json
from pathlib import Path
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request


ROOT = Path(__file__).resolve().parents[1]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


class DynamicRuntime:
    def __init__(self, root: Path = ROOT):
        self.root = root
        self.opener = None

    def begin_case(self, verify_tls: bool):
        context = ssl.create_default_context() if verify_tls else ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect(),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
            urllib.request.HTTPSHandler(context=context),
        )

    def request(self, base_url, step, replacements, timeout):
        def expand(value):
            for key, replacement in replacements.items():
                value = value.replace("{{" + key + "}}", replacement)
            return value
        path = expand(step.path)
        parsed = urllib.parse.urlsplit(path)
        if not path.startswith("/") or path.startswith("//") or parsed.scheme or parsed.netloc or parsed.fragment:
            raise ValueError("Request path must stay within the configured origin")
        headers = {key: expand(value) for key, value in step.headers.items()}
        body = expand(step.body)
        request = urllib.request.Request(base_url.rstrip("/") + path,
                                         data=body.encode() if body else None,
                                         headers=headers, method=step.method)
        try:
            response = self.opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            content = response.read(65537)
            return {"method": step.method, "path": path, "request_headers": headers,
                    "request_body": body, "status": response.code,
                    "headers": dict(response.headers), "body": content[:65536].decode(errors="replace"),
                    "truncated": len(content) > 65536}

    def guest(self, session_id, command):
        completed = subprocess.run(
            [sys.executable, str(self.root / "main.py"), "emulate", "exec", session_id,
             "--command", command, "--timeout", "10"],
            cwd=self.root, capture_output=True, text=True, timeout=25,
        )
        try:
            payload = json.loads(completed.stdout)
        except ValueError as error:
            raise RuntimeError(completed.stderr[-2000:] or "Guest execution failed") from error
        if not isinstance(payload.get("exit_code"), int) or not isinstance(payload.get("output"), str):
            raise ValueError("Invalid guest observation")
        if completed.returncode and payload["exit_code"] == 0:
            raise RuntimeError(completed.stderr[-2000:] or "Guest transport failed")
        return payload
