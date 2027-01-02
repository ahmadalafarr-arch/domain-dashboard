"""Ahmad's private domain dashboard.

Every day (GitHub Actions): read domains.txt, look up each name in the official registry (RDAP: registrar,
registration date, expiry date, status), merge overrides.csv (manual expiry, price, platforms, notes),
build the dashboard page, encrypt it with DASH_PASSWORD (AES-256-GCM, key from PBKDF2-SHA256) and write
docs/index.html. Without the password the published page is unreadable.
Then e-mail an alert when a domain is 60, 30, 14 or 7 days (or fewer) from expiry; each step is sent once.
"""
import base64
import csv
import json
import os
import smtplib
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone
from email.mime.text import MIMEText
from pathlib import Path

import requests

import fin
import review

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data.json"            # last good lookup per domain (kept when a lookup fails)
SENT = ROOT / "alerts_sent.json"     # alert steps already e-mailed
STEPS = (60, 30, 14, 7)
RED, ORANGE = 30, 60                 # days left: red <= 30, orange <= 60, green above
UA = {"User-Agent": "domain-dashboard/1.0 (personal portfolio)"}


def domains():
    out = []
    for line in (ROOT / "domains.txt").read_text(encoding="utf-8").splitlines():
        d = line.strip().lower()
        if d and not d.startswith("#") and d not in out:
            out.append(d)
    return out


def overrides():
    p = ROOT / "overrides.csv"
    if not p.exists():
        return {}
    return {r["domain"].strip().lower(): r for r in csv.DictReader(open(p, encoding="utf-8")) if r.get("domain")}


def _registrar(js):
    for e in js.get("entities", []) or []:
        if "registrar" in (e.get("roles") or []):
            for v in ((e.get("vcardArray") or [None, []])[1] or []):
                if v and v[0] == "fn" and v[3]:
                    return v[3]
            for p in e.get("publicIds", []) or []:
                if p.get("identifier"):
                    return f"IANA {p['identifier']}"
    return ""


_BOOT = None


def rdap_base(tld):
    """Registry RDAP server for an extension, from IANA's official bootstrap list."""
    global _BOOT
    if _BOOT is None:
        _BOOT = {}
        try:
            for tlds, urls in requests.get("https://data.iana.org/rdap/dns.json", headers=UA, timeout=30).json()["services"]:
                for t in tlds:
                    _BOOT[t.lower()] = urls[0].rstrip("/") + "/"
        except Exception as e:
            print(f"IANA bootstrap failed: {e}")
    return _BOOT.get(tld, "https://rdap.org/")


def lookup(d):
    """RDAP straight from the registry of each extension (fallback: rdap.org)."""
    base = rdap_base(d.rsplit(".", 1)[-1])
    err = "lookup failed"
    for attempt in range(4):
        url = (base if attempt < 3 else "https://rdap.org/") + f"domain/{d}"
        try:
            r = requests.get(url, headers=UA, timeout=40, allow_redirects=True)
            if r.status_code == 404:
                return {"found": False}
            if r.status_code == 429:
                err = "rate limited"
                time.sleep(8 * (attempt + 1))
                continue
            r.raise_for_status()
            js = r.json()
            ev = {e.get("eventAction"): (e.get("eventDate") or "")[:10] for e in js.get("events", []) or []}
            return {"found": True, "registrar": _registrar(js), "created": ev.get("registration", ""),
                    "expires": ev.get("expiration", ""), "updated": ev.get("last changed", ""),
                    "status": [s.lower() for s in js.get("status", []) or []]}
        except Exception as e:
            err = f"{type(e).__name__}"
            time.sleep(4 * (attempt + 1))
    return {"error": err}


def build_rows():
    old = json.loads(DATA.read_text(encoding="utf-8")) if DATA.exists() else {}
    ov = overrides()
    names = domains()
    with ThreadPoolExecutor(max_workers=3) as ex:
        res = dict(zip(names, ex.map(lookup, names)))
    today = date.today()
    rows, store = [], {}
    for d in names:
        r = res[d]
        if "error" in r and d in old:                 # keep yesterday's data if the registry did not answer
            r = dict(old[d], stale=True)
        store[d] = {k: v for k, v in r.items() if k != "stale"}
        o = ov.get(d, {})
        expires = (o.get("expires") or "").strip() or r.get("expires", "")
        registrar = (o.get("registrar") or "").strip() or r.get("registrar", "")
        rl = registrar.lower()
        if rl.startswith("dropcatch.com") or "namebright" in rl:   # DropCatch catches stay in Ahmad's NameBright account
            registrar = "NameBright"
        elif rl.startswith("dynadot"):
            registrar = "Dynadot"
        days = None
        if expires:
            try:
                days = (date.fromisoformat(expires[:10]) - today).days
            except ValueError:
                pass
        st = r.get("status", []) or []
        flag = ("deleting" if any("pending delete" in s or "redemption" in s for s in st) else
                "free" if r.get("found") is False else "")
        light = ("grey" if days is None else "red" if days <= RED else "orange" if days <= ORANGE else "green")
        rows.append({"domain": d, "tld": d.split(".", 1)[1] if "." in d else "", "registrar": registrar,
                     "created": r.get("created", ""), "expires": expires[:10], "days": days, "light": light,
                     "status": ", ".join(st), "flag": flag, "manual": bool((o.get("expires") or "").strip()),
                     "stale": bool(r.get("stale")), "error": r.get("error", ""),
                     "price": (o.get("price") or "").strip(), "platforms": (o.get("platforms") or "").strip(),
                     "notes": (o.get("notes") or "").strip()})
    DATA.write_text(json.dumps(store, indent=1, ensure_ascii=False), encoding="utf-8")
    rows.sort(key=lambda x: (x["days"] is None, x["days"] if x["days"] is not None else 0, x["domain"]))
    return rows


def enrich(rows):
    """Add the private ledger (cost, category, offers), market signals, renewal score and recommendation."""
    try:
        ledger = fin.load()
    except Exception as e:
        print(f"finance ledger not available: {type(e).__name__}: {e}")
        ledger = {}
    try:
        sig = review.signals([r["domain"] for r in rows if r["flag"] != "free"])
    except Exception as e:
        print(f"signals failed: {type(e).__name__}: {e}")
        sig = json.loads(review.SIG.read_text()) if review.SIG.exists() else {}
    for r in rows:
        f = ledger.get(r["domain"], {})
        s = sig.get(r["domain"], {})
        sc, why = review.score(r["domain"], s, f)
        rec, rec_txt = review.recommend(r["domain"], sc, f, bool(s))
        cost, est = review.renewal_cost(r["domain"], f)
        r.update({"category": f.get("category", ""), "fin_status": (f.get("status") or "held").lower(),
                  "buy_cost": f.get("buy_cost", ""), "bought": f.get("bought", ""), "offers": f.get("offers", ""),
                  "best_offer": f.get("best_offer", ""), "renew_cost": cost, "renew_est": est,
                  "has_cost": bool(f.get("buy_cost")), "score": sc if s else None, "why": why if s else [],
                  "rec": rec, "rec_txt": rec_txt, "live": s.get("live", []), "reg": s.get("reg", [])})
        if not r["price"] and f.get("asking"):
            r["price"] = f["asking"]
    mk = marketing()
    ov = overrides()
    for r in rows:
        m = mk.get(r["domain"].lower())
        o = (ov.get(r["domain"].lower(), {}).get("marketing") or "").strip()
        if o:                                           # manual entry, e.g. "done|WhatsApp to yacht companies, Nov 2026"
            k, _, txt = o.partition("|")
            r.update({"mkt": k.strip() if k.strip() in MKT else "done", "mkt_txt": txt.strip() or (k.strip() if k.strip() not in MKT else "")})
        elif m and m["m"] != "draft":
            r["mkt"] = m["m"]
            parts = []
            if m["m"] == "scheduled":
                parts.append(f"تبدأ {m['start']}" if m.get("start") else "موعدها لم يُحدَّد")
            else:
                parts.append(f"بدأت {m['start']}")
                parts.append(f"أُرسل {m['msgs']} إيميل إلى {m['contacted']} من {m['leads']} عميلاً")
                if m.get("replies"):
                    parts.append(f"ردود: {m['replies']}")
            if m["m"] == "done" and m.get("last"):
                parts.append(f"انتهت {m['last']}")
            elif m.get("end"):
                parts.append(f"تنتهي حوالي {m['end']}")
            if m.get("price"):
                parts.append(f"سعر الحملة {m['price']}")
            r["mkt_txt"] = " · ".join(parts)
        else:
            r.update({"mkt": "none", "mkt_txt": ""})
    sold = [{"domain": d, "sold_date": f.get("sold_date", ""), "sold_price": f.get("sold_price", ""),
             "buy_cost": f.get("buy_cost", ""), "venue": f.get("venue", "")}
            for d, f in ledger.items() if (f.get("status") or "").lower() == "sold"]
    return review.kpis(rows, ledger), sorted(sold, key=lambda x: x["sold_date"], reverse=True)


MKT = ("done", "running", "scheduled", "none")
MKT_URL = "https://raw.githubusercontent.com/ahmadalafarr-arch/dfh-mailer/main/marketing.enc"


def marketing():
    """Campaign status per domain from the outreach tool (encrypted to this dashboard's public key)."""
    try:
        import urllib.request
        raw = urllib.request.urlopen(MKT_URL, timeout=30).read()
        data = json.loads(fin.decrypt(raw, fin._priv()).decode("utf-8"))
        print(f"marketing status: {len(data.get('domains', {}))} domains (as of {data.get('at')})")
        return data.get("domains", {})
    except Exception as e:
        print(f"marketing status not available: {type(e).__name__}: {e}")
        return {}


def encrypt(plain, password):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    salt, iv = os.urandom(16), os.urandom(12)
    key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=250000).derive(password.encode())
    ct = AESGCM(key).encrypt(iv, plain.encode("utf-8"), None)
    b = lambda x: base64.b64encode(x).decode()
    return {"salt": b(salt), "iv": b(iv), "ct": b(ct), "iter": 250000}


def write_page(rows, kpi=None, sold=None):
    pw = os.getenv("DASH_PASSWORD", "")
    if not pw:
        sys.exit("DASH_PASSWORD is not set: refusing to publish an unencrypted page")
    payload = json.dumps({"rows": rows, "kpi": kpi or {}, "sold": sold or [], "built": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")},
                         ensure_ascii=False)
    blob = encrypt(payload, pw)
    tpl = (ROOT / "template.html").read_text(encoding="utf-8")
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs" / "index.html").write_text(tpl.replace("__BLOB__", json.dumps(blob)), encoding="utf-8")
    (ROOT / "docs" / ".nojekyll").write_text("")


def tm_links(domain):
    w = domain.split(".", 1)[0]
    return ("<br><span style='font-size:13px'>فحص العلامة التجارية: "
            f"<a href='https://tmsearch.uspto.gov/search/search-results?query={w}&section=default'>أمريكا (USPTO)</a> · "
            f"<a href='https://euipo.europa.eu/eSearch/#basic/1+1+1+1/100+100+100+100/{w}'>أوروبا (EUIPO)</a></span>")


def alerts(rows):
    sent = json.loads(SENT.read_text(encoding="utf-8")) if SENT.exists() else {}
    due = []
    for r in rows:
        if r["days"] is None or r["days"] < -45:
            continue
        key = f"{r['domain']}|{r['expires']}"         # a renewal gives a new expiry date, so alerts start again
        done = set(sent.get(key, []))
        step = next((s for s in sorted(STEPS) if r["days"] <= s), None)
        if step is not None and step not in done:
            due.append((r, step))
            sent[key] = sorted(done | {s for s in STEPS if s >= step})
    if not due:
        print("no alerts")
        SENT.write_text(json.dumps(sent, indent=1), encoding="utf-8")
        return
    user = (os.getenv("EMAIL_USER") or "").strip()
    pw = (os.getenv("EMAIL_APP_PASSWORD") or "").replace(" ", "").strip()
    to = (os.getenv("EMAIL_TO") or "").strip() or user
    if not (user and pw and to):
        print(f"{len(due)} alerts due but e-mail secrets are not set; nothing marked as sent")
        return
    print(f"mail check: user {len(user)} chars, ascii={user.isascii()}, gmail={user.lower().endswith('@gmail.com')}; "
          f"app password {len(pw)} chars, letters-only={pw.isalpha()}, ascii={pw.isascii()}")
    url = os.getenv("DASH_URL", "")
    tips = {60: "سوّقه الآن: راسل المشترين المحتملين أو خفّض السعر.",
            30: "قرّر قريباً: جدّد إن كان يستحق، أو خفّض السعر بقوة، أو اتركه.",
            14: "اقترب الموعد: جدّد الآن أو احذفه من منصات البيع.",
            7: "أيام قليلة: جدّد اليوم أو احذفه من Sedo وAtom وAfternic."}
    def rec_line(r):
        if not r.get("rec_txt"):
            return ""
        sc = f" · النقاط {r['score']}/100" if r.get("score") is not None else ""
        why = "؛ ".join(r.get("why") or [])
        cost = f" · التجديد ~${r['renew_cost']:g}{' (تقديري)' if r.get('renew_est') else ''}"
        return (f"<br><b>التوصية: {r['rec_txt']}</b>{sc}{cost}"
                + (f"<br><span style='color:#555;font-size:13px'>{why}</span>" if why else "")
                + "<br><span style='color:#555;font-size:13px'>اسأل نفسك: لو كان متاحاً اليوم، هل كنت ستشتريه؟</span>"
                + tm_links(r["domain"]))
    items = "".join(
        f"<li style='margin:10px 0'><b dir='ltr'>{r['domain']}</b> · ينتهي {r['expires']} "
        f"({r['days']} يوم) · {r['registrar'] or 'المسجّل غير معروف'}<br><span style='color:#555'>{tips[s]}</span>"
        f"{rec_line(r)}</li>"
        for r, s in sorted(due, key=lambda x: x[0]["days"]))
    html = (f"<div dir='rtl' style='font-family:Arial,sans-serif;font-size:15px'>"
            f"<h2>دومينات تقترب من الانتهاء ({len(due)})</h2><ul>{items}</ul>"
            + (f"<p><a href='{url}'>افتح الداشبورد</a></p>" if url else "") + "</div>")
    msg = MIMEText(html, "html", "utf-8")
    msg["Subject"] = f"تنبيه انتهاء: {len(due)} دومين"
    msg["From"], msg["To"] = user, to
    for attempt in range(3):
        try:
            if attempt == 0:
                s = smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=30)
            else:                                     # second route: port 587 with STARTTLS
                s = smtplib.SMTP("smtp.gmail.com", 587, timeout=30)
                s.ehlo(); s.starttls(); s.ehlo()
            with s:
                s.login(user, pw)
                s.sendmail(user, [x.strip() for x in to.split(",")], msg.as_string())
            break
        except smtplib.SMTPAuthenticationError as e:
            print(f"e-mail login refused by Gmail ({e.smtp_code}): check EMAIL_USER / EMAIL_APP_PASSWORD")
            return
        except Exception as e:
            print(f"e-mail attempt {attempt + 1} failed: {type(e).__name__}: {e}")
            time.sleep(10)
    else:
        print("e-mail not sent; alerts stay pending for tomorrow")
        return
    SENT.write_text(json.dumps(sent, indent=1), encoding="utf-8")
    print(f"alert e-mail sent for {len(due)} domains")


if __name__ == "__main__":
    rows = build_rows()
    bad = [f"{r['domain']} ({r['error']})" for r in rows if r["error"]]
    print(f"{len(rows)} domains, {len(bad)} lookups failed: " + "; ".join(bad))
    kpi, sold = enrich(rows)
    write_page(rows, kpi, sold)
    alerts(rows)
