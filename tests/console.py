"""Driven by TestConsoleBrowser against a temporary Go server."""
import os
import shutil
import socket
import sys
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def navigate(page, key):
    page.locator(f'#nav a[href="#{key}"]').click()
    expect(page.locator("#view")).to_have_attribute("data-page", key)
    if page.evaluate("document.documentElement.scrollWidth > window.innerWidth"):
        raise AssertionError(f"{key} overflows viewport {page.viewport_size}")


def mappings(page, reserved):
    navigate(page, "ports")
    expect(page.locator("#results")).to_contain_text("声明式托管")
    expect(page.locator("#results [data-action=delete]")).to_have_count(0)
    page.locator("[data-action=add]").click()
    form = page.locator("#mapping")
    submit = page.locator("button[form=mapping]")
    form.locator("select").select_option("udp")
    form.locator("[name=listen]").fill(reserved)
    form.locator("[name=host]").fill("18081")
    submit.click()
    expect(page.locator("#dialog-error")).to_contain_text("reserved")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", 0))
        port = str(sock.getsockname()[1])
    form.locator("[name=listen]").fill(port)
    submit.click()
    row = page.locator("#results tr").filter(has_text="UDP")
    expect(row).to_contain_text(port)
    page.locator("#filter").select_option("udp")
    expect(page.locator("#results tbody tr")).to_have_count(1)
    expect(row).to_contain_text("18081")
    page.locator("#filter").select_option("")
    page.locator("[data-action=add]").click()
    form.locator("select").select_option("udp")
    form.locator("[name=listen]").fill(port)
    form.locator("[name=host]").fill("18083")
    submit.click()
    expect(page.locator("#dialog-error")).to_contain_text("已有映射")
    page.keyboard.press("Escape")
    row.locator("[data-action=edit]").click()
    expect(form.locator("select")).to_have_value("udp")
    expect(form.locator("[name=listen]")).to_be_disabled()
    form.locator("[name=host]").fill("18082")
    submit.click()
    expect(row).to_contain_text("18082")
    expect(page.locator("#results tbody tr")).to_have_count(2)
    row.locator("[data-action=delete]").click()
    page.locator("#confirm").click()
    expect(row).to_have_count(0)
    expect(page.locator("#results")).to_contain_text("声明式托管")


def exercise(page, url, reserved):
    page.goto(url)
    expect(page.locator("#connection")).to_have_text("已连接")
    expect(page.locator("#alerts")).to_contain_text("1 个网段")
    page.locator("#frequency").click()
    page.locator('[data-rate="0"]').click()
    page.locator("#theme").click()
    page.reload()
    expect(page.locator("html")).to_have_attribute("data-theme", "dark")
    expect(page.locator("#refresh")).to_contain_text("手动刷新")
    expect(page.locator("#connection")).to_have_text("已连接")
    navigate(page, "home")
    navigate(page, "vpn")
    toggle = page.locator("[data-action=toggle]")
    toggle.click()
    page.locator("#confirm").click()
    expect(toggle).to_have_text("恢复线路")
    navigate(page, "routes")
    page.locator("#search").fill("10.9.")
    expect(page.locator("#results")).to_contain_text("备用接管")
    expect(page.locator("#results")).not_to_contain_text("已阻断")
    page.locator("#search").clear()
    page.locator("#filter").select_option("error")
    expect(page.locator("#results")).to_contain_text("已阻断")
    expect(page.locator("#results")).not_to_contain_text("备用接管")
    navigate(page, "vpn")
    toggle.click()
    expect(toggle).to_have_text("暂停线路")
    navigate(page, "net")
    expect(page.locator("#view")).to_contain_text("wg0")
    if page.viewport_size["width"] > 1000:
        page.locator("#sync").click()
        expect(page.locator("#toast")).to_contain_text("配置已是最新")
    mappings(page, reserved)

    # Drop just the status request. Retain the snapshot but block mutations.
    status = "**/api/v1/status"
    page.route(status, lambda route: route.abort())
    page.locator("#refresh").click()
    expect(page.locator("#alerts")).to_contain_text("写操作已暂停")
    expect(page.locator("#results")).to_contain_text("声明式托管")
    expect(page.locator("[data-action=add]")).to_be_disabled()
    expect(page.locator("#sync")).to_be_disabled()
    page.unroute(status)
    page.locator("#refresh").click()
    expect(page.locator("#connection")).to_have_text("已连接")
    expect(page.locator("[data-action=add]")).to_be_enabled()


def main(url, reserved):
    output = Path(os.environ.get("BROWSER_REPORT", "browser-report"))
    output.mkdir(exist_ok=True, parents=True)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=shutil.which("chromium"))
        for width, height in [(1440, 900), (390, 844)]:
            print(f"Chromium {browser.version} at {width}x{height}", flush=True)
            context = browser.new_context(viewport={"width": width, "height": height},
                                          color_scheme="light")
            context.tracing.start(screenshots=True, snapshots=True)
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            try:
                exercise(page, url, reserved)
                if errors:
                    raise AssertionError(errors)
            except Exception:
                context.tracing.stop(path=output / f"trace-{width}.zip")
                page.screenshot(path=output / f"failure-{width}.png", full_page=True)
                raise
            finally:
                context.close()
        browser.close()


if __name__ == "__main__":
    main(*sys.argv[1:])
