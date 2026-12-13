"""Drive the recorder in desktop Firefox or Chrome against a local fixture site.

Run extension/build.py first. Requires Selenium and a matching browser driver.
The isolated test profile pregrants loopback access so no OS prompt is needed.
"""
import argparse
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import signal
import tempfile
from threading import Thread

from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait

from har_benchmark import local_server


PAGE = """<!doctype html>
<meta charset="utf-8"><link rel="icon" href="data:,"><title>RustScope capture fixture</title>
<button id="actions">Run actions</button><button id="late">Late request</button>
<script>
fetch('/api/users?token=CAPTURE_SECRET_QUERY').then(() => document.body.dataset.loaded = 'yes');
document.getElementById('actions').onclick = async () => {
  await fetch('/api/users', {method: 'POST', body: 'CAPTURE_SECRET_REQUEST'});
  await fetch('/redirect');
  await fetch('/failed').catch(() => {});
  document.body.dataset.actions = 'yes';
};
document.getElementById('late').onclick = async () => {
  await fetch('/late');
  document.body.dataset.late = 'yes';
};
</script>
"""


@contextmanager
def fixture_site():
    visits = []
    second = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)

    class Fixture(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            visits.append(("GET", path))
            if path == "/failed":
                self.close_connection = True
                return
            if path == "/redirect":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{second.server_port}/landing")
            else:
                self.send_response(200)
            self.send_header("Content-Type", "text/html" if path == "/" else "application/json")
            self.send_header("Referrer-Policy", "no-referrer")
            if path == "/api/users":
                self.send_header("Set-Cookie", "sid=CAPTURE_SECRET_COOKIE; HttpOnly; SameSite=Strict")
                self.send_header("Set-Cookie", "plain=CAPTURE_SECRET_SECOND; SameSite=None")
                self.send_header("X-Secret", "CAPTURE_SECRET_HEADER")
            if self.server is second:
                self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(PAGE.encode() if path == "/" else b"CAPTURE_SECRET_BODY")

        def do_POST(self):
            visits.append(("POST", self.path))
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Referrer-Policy", "unsafe-url")
            self.end_headers()

    second.RequestHandlerClass = Fixture
    with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as first, second:
        threads = [Thread(target=server.serve_forever, daemon=True) for server in (first, second)]
        for thread in threads:
            thread.start()
        try:
            yield f"http://127.0.0.1:{first.server_port}/", visits
        finally:
            for server in (first, second):
                server.shutdown()


@contextmanager
def browser(args):
    with tempfile.TemporaryDirectory(prefix="rustscope-recorder-test-") as directory:
        extension = shutil.copytree(Path("target/browser-extension") / args.browser, Path(directory) / "recorder")
        manifest_path = extension / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        # Open the actual popup in a WebDriver tab. Toolbar popups normally query
        # the active RustScope tab and obtain temporary access through activeTab.
        manifest["host_permissions"] = ["http://*/*"]
        manifest["permissions"].append("tabs")
        manifest_path.write_text(json.dumps(manifest))
        popup = extension / "popup.js"
        popup.write_text(popup.read_text().replace(
            "const [tab] = await ext.tabs.query({ active: true, currentWindow: true });",
            'const tab = (await ext.tabs.query({})).find(tab => tab.url?.includes("/evidence"));',
        ))
        if args.browser == "firefox":
            options = webdriver.FirefoxOptions()
            options.binary_location = args.executable
            options.add_argument("-headless")
            extension_uuid = "52b404c7-30c0-4db9-bc05-c6a737957761"
            options.set_preference("extensions.webextensions.uuids", json.dumps({"recorder@rustscope.local": extension_uuid}))
            driver = webdriver.Firefox(options=options, service=webdriver.FirefoxService(args.driver, service_args=["--allow-system-access"]))
            driver.install_addon(str(extension), temporary=True)
            popup_url = f"moz-extension://{extension_uuid}/popup.html"
        else:
            options = webdriver.ChromeOptions()
            options.binary_location = args.executable
            for arg in ("--headless=new", "--no-sandbox", f"--load-extension={extension}",
                        f"--disable-extensions-except={extension}", "--no-proxy-server"):
                options.add_argument(arg)
            driver = webdriver.Chrome(options=options, service=webdriver.ChromeService(args.driver))
            worker = WebDriverWait(driver, 10).until(lambda d: next(
                (target["url"] for target in d.execute_cdp_cmd("Target.getTargets", {})["targetInfos"]
                 if target["type"] == "service_worker" and target["url"].endswith("/worker.js")), None))
            popup_url = worker.replace("/worker.js", "/popup.html")
        try:
            yield driver, popup_url
        finally:
            driver.quit()


def check(args, origin, password, server, target, visits):
    with browser(args) as (driver, popup):
        wait = WebDriverWait(driver, 15)
        find = lambda selector: driver.find_element(By.CSS_SELECTOR, selector)
        driver.get(origin + "/login")
        find("[name=user]").send_keys("bench")
        find("[name=password]").send_keys(password)
        find("button.primary").click()
        find("[name=name]").send_keys("Browser fixture")
        find("[name=base]").send_keys(target)
        find("[name=base]").submit()
        wait.until(lambda d: "/p/" in d.current_url)
        project = driver.current_url.split("?")[0]
        evidence = project + "/evidence"
        driver.get(evidence)
        review = driver.current_window_handle
        for width in (1440, 390):
            driver.set_window_size(width, 900)
            if args.browser == "chrome" and width == 390:
                driver.execute_cdp_cmd("Emulation.setDeviceMetricsOverride",
                                       {"width": 390, "height": 900, "deviceScaleFactor": 1, "mobile": False})
            actual = driver.execute_script("return innerWidth")
            assert actual >= 1200 if width == 1440 else actual <= 600
            assert driver.execute_script("return document.documentElement.scrollWidth <= innerWidth")
            assert find("#capture-start").is_enabled() is False
            if args.screenshots:
                driver.save_screenshot(str(args.screenshots / f"{args.browser}-{actual}-capture.png"))
            if args.browser == "chrome":
                driver.execute_cdp_cmd("Emulation.clearDeviceMetricsOverride", {})

        def connect():
            driver.switch_to.new_window("tab")
            if args.browser == "firefox":
                with driver.context("chrome"):
                    driver.execute_script("""
                        gBrowser.selectedBrowser.loadURI(Services.io.newURI(arguments[0]), {
                            triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal(),
                        });
                    """, popup)
            else:
                driver.get(popup)
            wait.until(lambda d: "Looking for" not in find("#status").text)
            assert find("#connect").is_enabled(), find("#status").text
            find("#connect").click()
            wait.until(lambda d: find("#status").text.startswith("Connected."), "popup did not connect")
            driver.close()
            driver.switch_to.window(review)
            wait.until(lambda d: find("#capture-state").text == "Recorder connected")

        def start(same_origin):
            handles = set(driver.window_handles)
            if same_origin:
                find("#capture-origin").click()
            find("#capture-start").click()
            tab = wait.until(lambda d: next(iter(set(d.window_handles) - handles), None))
            wait.until(lambda d: find("#capture-state").text == "Recording")
            driver.switch_to.window(tab)
            wait.until(lambda d: find("body").get_attribute("data-loaded") == "yes")
            return tab

        def stop():
            driver.switch_to.window(review)
            find("#capture-stop").click()
            wait.until(lambda d: "/capture/" in d.current_url)
            assert find("h1").text == "Browser Capture Preview"
            assert "CAPTURE_SECRET" not in driver.page_source

        connect()
        tab = start(False)
        stop()
        assert "1 reviewed" in driver.page_source and "Outside the exact project URL" in driver.page_source
        assert 'data-response-status="200"' in driver.page_source
        driver.switch_to.window(tab)
        driver.close()
        driver.switch_to.window(review)
        driver.get(evidence)
        connect()
        tab = start(True)
        find("#actions").click()
        wait.until(lambda d: find("body").get_attribute("data-actions") == "yes")
        driver.switch_to.new_window("tab")
        driver.get(target + "unrelated")
        driver.close()
        stop()
        preview = driver.current_url
        html = driver.page_source
        assert visits.count(("POST", "/api/users")) == 1
        assert ("GET", "/landing") in visits and ("GET", "/unrelated") in visits
        assert html.count('data-response-status="200"') == 2, html.count('data-response-status="200"')
        assert html.count('data-response-status="401"') == 1 and html.count('data-response-status="302"') == 1
        assert hashlib.sha256(b"/unrelated").hexdigest() not in html
        assert "Set-Cookie #2" in html and "SameSite=None requires Secure" in html, [
            line.strip() for line in html.splitlines() if "Cookie" in line or "SameSite" in line
        ]
        assert "Request failed before response headers arrived" in html and "Outside the project origin" in html
        driver.switch_to.window(tab)
        find("#late").click()
        wait.until(lambda d: find("body").get_attribute("data-late") == "yes")
        driver.switch_to.window(review)
        driver.refresh()
        wait.until(lambda d: find("h1").text == "Browser Capture Preview")
        assert hashlib.sha256(b"/late").hexdigest() not in driver.page_source
        find("button.primary").click()
        wait.until(lambda d: find("h1").text == "Browser Capture Report")
        report = driver.current_url
        driver.get(preview)
        find("button.primary").click()
        wait.until(lambda d: d.current_url == report)
        driver.get(project + "?section=header-history")
        assert len(driver.find_elements(By.CSS_SELECTOR, "#header-history tbody a")) == 1
        find("#header-history tbody a").click()
        assert driver.current_url == report
        driver.switch_to.window(tab)
        driver.close()
        driver.switch_to.window(review)
        driver.get(evidence)
        connect()
        tab = start(False)
        driver.switch_to.window(review)
        find("#capture-cancel").click()
        wait.until(lambda d: "Capture canceled" in find("#capture-message").text)
        driver.get(project + "?section=header-history")
        assert len(driver.find_elements(By.CSS_SELECTOR, "#header-history tbody a")) == 1
        driver.switch_to.window(tab)
        driver.close()
        driver.switch_to.window(review)
        driver.get(evidence)
        connect()
        tab = start(False)
        driver.close()
        driver.switch_to.window(review)
        wait.until(lambda d: "/capture/" in d.current_url)
        assert "Capture stopped because the target tab closed" in driver.page_source
        driver.get(evidence)
        connect()
        tab = start(False)
        driver.switch_to.window(review)
        server.send_signal(signal.SIGSTOP)
        try:
            WebDriverWait(driver, 30).until(lambda d: "Connection to RustScope was lost" in find("#capture-message").text)
            assert find("#capture-stop").is_enabled() is False
        finally:
            server.send_signal(signal.SIGCONT)
        driver.get(project + "?section=header-history")
        assert len(driver.find_elements(By.CSS_SELECTOR, "#header-history tbody a")) == 1
        driver.switch_to.window(tab)
        driver.close()
        print(f"{args.browser}: capture, scope, first requests, redirects, cookies, one POST, tab isolation, stop, cancel, tab closure, disconnect, idempotent save, and history passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("browser", choices=("chrome", "firefox"))
    parser.add_argument("--executable", required=True)
    parser.add_argument("--driver", required=True)
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    if args.screenshots:
        args.screenshots.mkdir(parents=True, exist_ok=True)
    with local_server(Path("target/debug/rustscope").resolve()) as (origin, password, server), fixture_site() as (target, visits):
        check(args, origin, password, server, target, visits)
