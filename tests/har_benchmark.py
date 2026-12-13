"""Compare two local debug builds and measure HAR import and first-page HTTP timings."""
import argparse
from contextlib import contextmanager
import http.cookiejar
import json
import os
from pathlib import Path
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter
import urllib.error
import urllib.parse
import urllib.request

from demo import Browser, Page, har_form


@contextmanager
def local_server(binary):
    with TemporaryDirectory(prefix="rustscope-har-benchmark-") as state:
        env = dict(os.environ, RUSTSCOPE_STATE=state, RUSTSCOPE_PORT="0")
        password = subprocess.check_output([binary, "account", "bench"], env=env, text=True).strip()
        with subprocess.Popen([binary], env=env, stdout=subprocess.PIPE, text=True) as server:
            try:
                line = server.stdout.readline()
                assert line.startswith("RustScope http://127.0.0.1:"), line
                yield line.split()[1], password, server
            finally:
                server.terminate()


class StopAtRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def setup(origin, password):
    browser = Browser(origin)
    browser.http = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        StopAtRedirect(),
    )
    browser.request("/login", {"user": "bench", "password": password}, 303)
    csrf = Page(browser.request("/")[1]).value("csrf")
    project = post(browser, "/projects", dict(csrf=csrf, name="Benchmark", base="https://demo.test",
                                             days=1))[0]
    return browser, project + "/evidence", csrf


def post(browser, path, fields, headers=None):
    data = fields if isinstance(fields, bytes) else urllib.parse.urlencode(fields).encode()
    request = urllib.request.Request(browser.origin + path, data,
                                    {"Origin": browser.origin, **(headers or {})})
    start = perf_counter()
    try:
        browser.http.open(request, timeout=15).close()
    except urllib.error.HTTPError as response:
        with response:
            assert response.code == 303, (path, response.code, response.read()[:300])
            response.read()
            return response.headers["Location"], (perf_counter() - start) * 1000
    raise AssertionError("Expected a report redirect")


def measure(browser, endpoint, data, repeats, headers=None, expected=None):
    imports, pages = [], []
    for index in range(repeats + 2):
        report, elapsed = post(browser, endpoint, data, headers)
        start = perf_counter()
        _, html = browser.request(report)
        page = (perf_counter() - start) * 1000
        if expected is not None:
            assert f"{expected} total · {expected} reviewed · 0 skipped" in html
            assert html.count("data-response-status=") == min(expected, 20)
        if index >= 2:
            imports.append(elapsed)
            pages.append(page)
    return median(imports), median(pages)


def run(binary, repeats, run_har):
    with local_server(binary) as (origin, password, _):
        browser, endpoint, csrf = setup(origin, password)
        paste = dict(csrf=csrf, status=200, complete="on",
                     headers="Content-Type: application/json\nReferrer-Policy: no-referrer")
        import_ms, page_ms = measure(browser, endpoint, paste, repeats)
        print(f"Paste {'after' if run_har else 'before'}: {import_ms:.2f} ms POST, {page_ms:.2f} ms first GET")
        if not run_har:
            return
        fixture = json.loads(Path("fixtures/har/capture.har").read_bytes())
        entries = fixture["log"]["entries"]
        for size, body_size in ((10, 0), (100, 0), (1000, 0), (10, 6 * 1024 * 1024)):
            fixture["log"]["entries"] = [entries[i % 4] for i in range(size)]
            if body_size:
                fixture["log"]["entries"][0] = dict(entries[0], response=dict(
                    entries[0]["response"], content={"text": "x" * body_size}))
            capture = json.dumps(fixture, separators=(",", ":")).encode()
            data, headers = har_form(csrf, capture, same_origin=True)
            import_ms, page_ms = measure(browser, endpoint + "/har", data, repeats, headers, size)
            print(f"HAR {len(capture):,} bytes, {size:,} reviewed, {body_size:,} body bytes: "
                  f"{import_ms:.2f} ms POST, {page_ms:.2f} ms first GET")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("--binary", type=Path, default=Path("target/debug/rustscope"))
    parser.add_argument("--repeats", type=int, default=9)
    args = parser.parse_args()
    run(args.baseline.resolve(), args.repeats, False)
    run(args.binary.resolve(), args.repeats, True)
