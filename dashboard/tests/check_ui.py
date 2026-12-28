from pathlib import Path
from playwright.sync_api import sync_playwright, expect
import subprocess, os, time, urllib.request, json, tempfile
root=Path(__file__).resolve().parents[1]
port=18787
out=Path(os.environ.get("ZENO_TEST_OUTPUT", tempfile.mkdtemp(prefix="zeno-dashboard-test-")))
out.mkdir(parents=True,exist_ok=True)
env=os.environ.copy();env.pop("GOOGLE_APPLICATION_CREDENTIALS",None);env["ZENO_DASHBOARD_PORT"]=str(port)
server=subprocess.Popen(["node","server.mjs"],cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
try:
    url=f"http://127.0.0.1:{port}"
    for i in range(60):
        try:
            with urllib.request.urlopen(url+"/api/data",timeout=1) as r:
                model=json.load(r)["model"]
                assert abs(model["overall"]["score"]-61.18948412698414)<1e-9
                assert model["overall"]["readyMetrics"]==16
                break
        except OSError: time.sleep(.1)
    else: raise RuntimeError("Server unavailable")
    with sync_playwright() as pw:
        browser=pw.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH","/usr/bin/chromium"),headless=True,args=["--no-sandbox","--disable-dev-shm-usage"])
        page=browser.new_page(viewport={"width":1440,"height":1000},device_scale_factor=1,accept_downloads=True)
        errors=[];page.on("pageerror",lambda err:errors.append(str(err)))
        page.goto(url)
        expect(page.locator(".dial-number")).to_have_attribute("data-count-to","61")
        page.wait_for_function("Number(document.querySelector('.dial-number').textContent) < 61")
        expect(page.locator(".dial-number")).to_have_text("61",timeout=6000)
        expect(page.locator(".widget")).to_have_count(6)
        expect(page.locator('[data-widget="perspectives"]')).to_have_attribute("style","--span:7")
        expect(page.locator("#radar-canvas")).to_have_count(0)
        expect(page.locator(".scorecard-tile")).to_have_count(8)
        expect(page.locator(".attention-gauge-card")).to_have_count(10)
        expect(page.locator(".half-gauge")).to_have_count(10)
        expect(page.locator(".outcome-number")).to_have_count(3)
        expect(page.locator(".executive-summary .meter-cell")).to_have_count(300)
        for key, value in [("business","60"),("migration-summary","67"),("regulatory-summary","78")]:
            card=page.locator('[data-widget="'+key+'"]')
            expect(card.locator(".outcome-number")).to_have_text(value)
            expect(card.locator(".meter-lit")).to_have_count(int(value))
            expect(card.locator(".half-gauge")).to_have_count(0)

        page.screenshot(path=str(out/"overview-dark.png"),full_page=True)
        page.get_by_role("button",name="Light theme").click();expect(page.locator("html")).to_have_attribute("data-theme","light")
        page.screenshot(path=str(out/"overview-light.png"),full_page=True)
        page.get_by_role("button",name="Dark theme").click()
        page.get_by_role("button",name="Configure",exact=True).click()
        expect(page.locator(".customize-bar")).to_be_visible()
        page.locator('.hidden-widgets button[data-id="metric:VIS-001"]').click()
        page.locator('[data-widget="metric:VIS-001"] select').select_option("4")
        expect(page.locator('[data-widget="metric:VIS-001"]')).to_have_attribute("style","--span:4")
        page.locator('[data-widget="metric:VIS-001"] button[title="Hide widget"]').click()
        expect(page.locator('[data-widget="metric:VIS-001"]')).to_have_count(0)
        page.locator('.hidden-widgets button[data-id="metric:VIS-001"]').click()
        expect(page.locator('[data-widget="metric:VIS-001"]')).to_be_visible()
        page.get_by_role("button",name="Reset layout").click()
        page.get_by_role("button",name="Done",exact=True).click()
        page.locator('[data-widget="attention"] [data-id="MIG-002"]').click()
        expect(page.locator("dialog[open]")).to_be_visible()
        expect(page.locator("dialog")).to_contain_text("Raw metric value (%)")
        page.get_by_role("button",name="Close details").click()
        page.locator("#workspace").select_option("payments")
        page.locator("#focus").select_option("crypto")
        expect(page.get_by_text("Independent synthetic scope fixture",exact=False)).to_be_visible()
        expect(page.locator(".widget")).to_have_count(6)
        page.locator("#workspace").select_option("all")
        expect(page.locator(".widget")).to_have_count(6)
        page.get_by_role("button",name="Business Impact & HNDL",exact=True).click()
        expect(page.locator(".widget")).to_have_count(8)
        page.screenshot(path=str(out/"business-impact-dark.png"),full_page=True)
        page.get_by_role("button",name="HNDL exposure rate (KRI)",exact=True).first.click()
        expect(page.locator("dialog")).to_contain_text("Ready")
        expect(page.locator("dialog")).to_contain_text("86%")
        page.get_by_role("button",name="Close details").click()
        page.get_by_role("button",name="Executive Overview",exact=True).click()
        page.get_by_role("button",name="Refresh",exact=True).click()
        expect(page.locator("#toast")).to_contain_text("Local Sheet snapshot reloaded")
        page.get_by_role("button",name="Export",exact=True).click()
        with page.expect_download() as download_info:
            page.get_by_role("button",name="Metric data (CSV)").click()
        file=download_info.value.path()
        assert Path(file).read_text(encoding="utf-8-sig").count("\n")==24
        page.get_by_role("button",name="Export",exact=True).click()
        with page.expect_download() as download_info:
            page.get_by_role("button",name="Intelligence model (JSON)").click()
        data=json.loads(Path(download_info.value.path()).read_text())
        assert len(data["metrics"])==24 and abs(data["overall"]["score"]-61.18948412698414)<1e-9
        page.get_by_role("button",name="Toggle navigation").click()
        expect(page.locator(".shell")).to_have_class("shell")
        page.reload();expect(page.locator(".shell")).to_have_class("shell")
        page.get_by_role("button",name="Toggle navigation").click()
        page.set_viewport_size({"width":390,"height":844})
        page.screenshot(path=str(out/"mobile-dark.png"),full_page=True)
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth+1"),"Horizontal mobile overflow"
        assert not errors,errors
        browser.close()
    print(f"Dashboard UI checks passed. Rendered previews: {out}")
finally:
    server.terminate()
    try: server.wait(timeout=5)
    except subprocess.TimeoutExpired: server.kill()
