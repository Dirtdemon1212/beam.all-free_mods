import datetime, hashlib, html, json, os, re, time, requests

body = os.environ["BODY"].replace("\r", "")
felder = dict((k.strip(), v.strip()) for k, v in re.findall(r"^### (.+?)\n(.*?)(?=^### |\Z)", body, re.M | re.S))
namen = {"name": "Name", "art": "Kategorie", "marke": "Automarke", "version": "Mod-Version", "bng": "BeamNG-Version", "groesse": "Dateigröße", "text": "Beschreibung"}
mod = {k: html.escape(felder.get(v, "").replace("_No response_", "")) for k, v in namen.items()}

if mod["art"] not in ("Cars", "Maps", "UI"):
    raise SystemExit("Ungültige Kategorie")
if mod["art"] != "Cars" or mod["marke"] == "Andere":
    mod["marke"] = ""

link = felder["Download-Link"]
if not re.fullmatch(r"https://[^\s\"'<>`]+", link):
    raise SystemExit("Ungültiger Download-Link")
bild = re.search(r"https://github\.com/user-attachments/assets/[\w-]+", felder["Bild (hier reinziehen)"])

sha, groesse = hashlib.sha256(), 0
with requests.get(link, stream=True, timeout=60) as r, open("/tmp/mod.zip", "wb") as f:
    r.raise_for_status()
    for block in r.iter_content(1 << 20):
        groesse += len(block)
        if groesse > 2 * 1024**3:
            raise SystemExit("Größer als 2 GB: nicht erlaubt")
        sha.update(block)
        f.write(block)

kopf = {"x-apikey": os.environ["VT_KEY"]}
def vt(url, **kw):
    r = requests.request("POST" if "files" in kw else "GET", url, headers=kopf, timeout=900, **kw)
    r.raise_for_status()
    return r.json()["data"]

ergebnis = None  # über 650 MB kann VirusTotal nicht prüfen
if groesse <= 650 * 1024 * 1024:
    ziel = vt("https://www.virustotal.com/api/v3/files/upload_url")
    with open("/tmp/mod.zip", "rb") as f:
        analyse = vt(ziel, files={"file": ("mod.zip", f)})["id"]
    for _ in range(60):
        time.sleep(30)
        a = vt(f"https://www.virustotal.com/api/v3/analyses/{analyse}")["attributes"]
        if a["status"] == "completed":
            break
    else:
        raise SystemExit("Scan nicht fertig geworden")

    st = a["stats"]
    treffer = st["malicious"] + st["suspicious"]
    url = f"https://www.virustotal.com/gui/file/{sha.hexdigest()}"
    if treffer:
        raise SystemExit(f"{treffer} Treffer, nicht veröffentlicht: {url}")
    ergebnis = {"url": url, "treffer": 0, "gesamt": st["undetected"] + st["harmless"]}

mod.update(link=link, bild=bild.group(0) if bild else "", datum=datetime.date.today().strftime("%d.%m.%Y"),
           vt=ergebnis)
with open("mods.json", encoding="utf-8") as f:
    liste = json.load(f)
liste.insert(0, mod)
with open("mods.json", "w", encoding="utf-8") as f:
    json.dump(liste, f, ensure_ascii=False, indent=2)
