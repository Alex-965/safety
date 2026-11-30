import json
import subprocess
import sys
from pathlib import Path
from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from shutil import which
out = Path(sys.argv[1])
options = webdriver.ChromeOptions()
options.add_argument("--window-size=1200,760")
options.add_argument("--window-position=0,0")
options.add_argument("--no-first-run")
options.add_argument("--ozone-platform=x11")
options.add_argument("--disable-dev-shm-usage")
options.add_argument("--no-proxy-server")
options.set_capability("acceptInsecureCerts", False)
options.set_capability("goog:loggingPrefs", {"performance": "ALL"})
with webdriver.Chrome(service=Service(which("chromedriver")), options=options) as driver:
    driver.get("https://lab8.test/")
    assert driver.title == "ЛР 8 · HTTPS", driver.title
    responses = [json.loads(x["message"])["message"] for x in driver.get_log("performance")]
    r = next(x["params"]["response"] for x in responses if x["method"] == "Network.responseReceived" and x["params"]["response"]["url"] == driver.current_url)
    assert r["status"] == 200 and r["securityState"] == "secure"
    assert r["securityDetails"]["issuer"] == "Kobzei Lab 8 Root CA"
    evidence = {k:r[k] for k in ("url","status","securityState","securityDetails")}
    evidence["browserVersion"] = driver.capabilities["browserVersion"]
    evidence["acceptInsecureCerts"] = driver.capabilities["acceptInsecureCerts"]
    (out/"browser.json").write_text(json.dumps(evidence, indent=2))
    driver.save_screenshot(str(out/"page.png"))
    assert (out/"page.png").stat().st_size > 5000
    subprocess.run(["import","-window","root","-crop","1200x760+0+0","+repage",str(out/"browser.png")],check=True)

