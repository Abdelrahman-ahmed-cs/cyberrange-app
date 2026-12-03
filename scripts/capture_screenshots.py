"""Start the app from the current checkout on a scratch database and take headless-Chrome
screenshots while signed in as a normal player. Output goes to docs/evidence/.
Needs google-chrome on PATH and the websocket-client and requests packages.
"""
import base64, json, os, re, shutil, subprocess, sys, tempfile, time
import requests, websocket

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "evidence")
PORT, CDP = 5077, 9333
BASE = f"http://127.0.0.1:{PORT}"

work = tempfile.mkdtemp()
shutil.copytree(ROOT, os.path.join(work, "app"), ignore=shutil.ignore_patterns(".git", "docs", "__pycache__", "instance"))
os.makedirs(os.path.join(work, "app", "instance", "uploads"))
srv = subprocess.Popen([sys.executable, "-c", f"import app; app.app.run(host='127.0.0.1',port={PORT})"],
                       cwd=os.path.join(work, "app"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
chrome = subprocess.Popen(["google-chrome", "--headless=new", "--no-sandbox", "--disable-gpu", f"--remote-debugging-port={CDP}",
                           f"--user-data-dir={work}/profile", "--window-size=1100,700", "about:blank"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(40):
        try:
            requests.get(BASE + "/login"); requests.get(f"http://127.0.0.1:{CDP}/json/version"); break
        except Exception:
            time.sleep(0.5)

    def session_cookie(user, pw):
        s = requests.Session()
        t = re.search(r'name=csrf_token value="([^"]+)"', s.get(BASE + "/login").text).group(1)
        s.post(BASE + "/login", data={"identity": user, "password": pw, "csrf_token": t}, allow_redirects=False)
        return s.cookies.get("session")

    tabs = requests.get(f"http://127.0.0.1:{CDP}/json").json()
    ws = websocket.create_connection([t for t in tabs if t["type"] == "page"][0]["webSocketDebuggerUrl"])
    mid = [0]

    def cdp(method, **params):
        mid[0] += 1
        ws.send(json.dumps({"id": mid[0], "method": method, "params": params}))
        while True:
            m = json.loads(ws.recv())
            if m.get("id") == mid[0]:
                return m.get("result", {})

    def shot(name, user, pw, path, banner=False):
        cdp("Network.clearBrowserCookies")
        cdp("Network.setCookie", name="session", value=session_cookie(user, pw), domain="127.0.0.1", path="/")
        cdp("Page.enable"); cdp("Emulation.setDeviceMetricsOverride", width=1100, height=560, deviceScaleFactor=1, mobile=False)
        cdp("Page.navigate", url=BASE + path); time.sleep(1.2)
        if banner:
            js = """(async()=>{const r=await fetch(%r,{credentials:'same-origin'});
            const b=document.createElement('div');
            b.style.cssText='font:14px monospace;background:#1f2937;color:#e5e7eb;padding:10px 14px;margin-bottom:12px';
            b.textContent='signed in as %s (team 2)  |  GET '+%r+'  ->  HTTP '+r.status+' '+r.statusText;
            document.body.insertBefore(b,document.body.firstChild);})()""" % (path, user, path)
            cdp("Runtime.evaluate", expression=js, awaitPromise=True); time.sleep(0.5)
        data = cdp("Page.captureScreenshot", format="png")["data"]
        with open(os.path.join(OUT, name), "wb") as f:
            f.write(base64.b64decode(data))
        print("saved", name, "<-", user, path)

    q = "zzz%' UNION SELECT id,password_hash,email,0 FROM users --"
    from urllib.parse import quote
    shot("after-01-admin-area-refused-for-player.png", "maya", "MayaPass!2026", "/manage")
    shot("after-02-profile-no-role-control.png", "maya", "MayaPass!2026", "/profile")
    shot("after-03-search-no-password-data.png", "maya", "MayaPass!2026", "/search?q=" + quote(q))
    shot("after-04-api-challenge-no-flag-hash.png", "maya", "MayaPass!2026", "/api/challenge/1")
    shot("after-05-api-team-activity-outsider-refused.png", "omar", "OmarPass!2026", "/api/team/1/activity", banner=True)
    shot("after-06-api-me.png", "maya", "MayaPass!2026", "/api/me")
finally:
    chrome.terminate(); srv.terminate(); shutil.rmtree(work, ignore_errors=True)
