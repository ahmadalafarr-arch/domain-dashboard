"""Renewal review and portfolio KPIs.

signals(): free market signals per domain, refreshed weekly (signals.json, public data only):
  - which other extensions of the same name are registered (DNS), and which of those are live
    end-user sites (not parked, not for sale). Live end users are the strongest sign of buyers.
score(): 0-100 from those signals + offers/inquiries in the private ledger + extension and length.
recommend(): renew / renew & market / cut price / drop, with the reasons in Arabic.
kpis(): revenue, net profit, ROI, sell-through rate, average sale price, holding period, renewal bill.
"""
import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent
SIG = ROOT / "signals.json"
OTHER = ["com", "net", "org", "io", "co", "ai", "app", "de", "info", "us"]
REFRESH_DAYS, PER_RUN = 7, 45
UA = {"User-Agent": "Mozilla/5.0 (domain-dashboard portfolio check)"}
PARKED = re.compile(r"(this domain (name )?(is|may be) for sale|domain (is )?for sale|buy this domain|make an offer|"
                    r"parked (free|domain)|sedoparking|parkingcrew|bodis|afternic|dan\.com|hugedomains|"
                    r"domain has expired|is available for purchase|godaddy\.com/forsale|atom\.com|"
                    r"spaceship\.com|domainmarket|undeveloped|this web page is parked|future home of)", re.I)
MARKET_HOSTS = ("afternic", "sedo", "dan.com", "hugedomains", "godaddy", "atom.com", "squadhelp", "spaceship",
                "dynadot", "namecheap", "brandbucket", "domainmarket", "undeveloped", "efty", "parking")
# Typical yearly renewal (USD) when the ledger has none: an estimate, shown as such
RENEW = {"com": 11.5, "net": 14, "org": 12, "si": 13, "de": 6, "app": 15, "ai": 80, "io": 45, "info": 20,
         "us": 9, "co": 28}
OWN = ("own",)
# City + service or keyword names: buyers are local/industry businesses, not owners of other extensions,
# so "nobody registered it elsewhere" is no proof of no value (his own rule). Judged separately.
SERVICE = ("gutter", "fence", "remodel", "concrete", "electric", "contractor", "rental", "wedding", "plumb", "mover",
           "roof", "lawyer", "attorney", "clinic", "dental", "teeth", "photograph", "installation", "replacement",
           "repair", "cleaning", "landscap", "hvac", "locksmith", "towing", "insurance", "realestate", "services",
           "company", "yacht", "carrental", "salon", "spa", "restaurant", "dentist", "doctor", "therapy")


DOH = ("https://dns.google/resolve", "https://cloudflare-dns.com/dns-query")


def registered(fqdn):
    """True / False from DNS-over-HTTPS (NXDOMAIN = not registered); None if no resolver answered."""
    for url in DOH:
        try:
            r = requests.get(url, params={"name": fqdn, "type": "NS"}, timeout=10,
                             headers={"accept": "application/dns-json", **UA})
            st = r.json().get("Status")
        except Exception:
            continue
        if st == 3:
            return False
        if st == 0:
            return True
    return None


def site_state(fqdn):
    for scheme in ("https://", "http://"):
        try:
            r = requests.get(scheme + fqdn, headers=UA, timeout=9, allow_redirects=True)
        except Exception:
            continue
        host = r.url.split("/")[2].lower() if "//" in r.url else ""
        if any(m in host for m in MARKET_HOSTS) and fqdn.split(".")[0] not in host.split(".")[0]:
            return "parked"
        body = r.text[:60000] if "text" in r.headers.get("content-type", "") else ""
        if r.status_code >= 400 or len(body) < 1500:
            return "dead"
        return "parked" if PARKED.search(body) else "live"
    return "dead"


def _check(domain):
    sld, tld = domain.split(".", 1)
    reg, live, parked, unknown = [], [], [], 0
    for t in OTHER:
        if t == tld:
            continue
        f = f"{sld}.{t}"
        ok = registered(f)
        if ok is None:
            unknown += 1
        if ok:
            reg.append(t)
            s = site_state(f)
            (live if s == "live" else parked if s == "parked" else []).append(t)
    if unknown > 3:                       # DNS did not answer: do not store a false "nobody registered it"
        return None
    return {"checked": date.today().isoformat(), "reg": reg, "live": live, "parked": parked}


def signals(names):
    old = json.loads(SIG.read_text(encoding="utf-8")) if SIG.exists() else {}
    ctl = (registered("google.net"), registered("zq7xk2vplmw9a.com"))
    print(f"signals: DNS control google.net={ctl[0]} random={ctl[1]}")
    if ctl != (True, False):                # resolver not trustworthy right now: keep old data
        return {d: old[d] for d in names if d in old}
    cut = (date.today() - timedelta(days=REFRESH_DAYS)).isoformat()
    due = [d for d in names if old.get(d, {}).get("checked", "") < cut]
    due = sorted(due, key=lambda d: old.get(d, {}).get("checked", ""))[:PER_RUN]
    if due:
        with ThreadPoolExecutor(max_workers=6) as ex:
            for d, s in zip(due, ex.map(_check, due)):
                if s is not None:
                    old[d] = s
    keep = {d: old[d] for d in names if d in old}
    SIG.write_text(json.dumps(keep, indent=1), encoding="utf-8")
    print(f"signals: {len(due)} refreshed, {len(keep)} known")
    return keep


def _num(x):
    try:
        return float(str(x).replace("$", "").replace(",", "").strip())
    except (TypeError, ValueError):
        return None


def score(domain, sig, fin):
    sld, tld = domain.split(".", 1)
    pts, why = 0, []
    live, reg = sig.get("live", []), sig.get("reg", [])
    if live:
        pts += {1: 25, 2: 35}.get(len(live), 45)
        why.append(f"مواقع شغالة بنفس الاسم: {', '.join('.' + t for t in live)} (مشترون محتملون)")
    if reg:
        pts += min(len(reg), 9) * 3
        why.append(f"الاسم مسجّل في {len(reg)} امتدادات أخرى")
    else:
        why.append("لا أحد سجّل الاسم في امتدادات أخرى")
    offers, inq = _num(fin.get("offers")) or 0, _num(fin.get("inquiries")) or 0
    if offers:
        pts += 20
        why.append(f"وصلته عروض ({int(offers)})")
    elif inq:
        pts += 10
        why.append(f"وصلته استفسارات ({int(inq)})")
    pts += {"com": 10, "net": 4, "org": 4, "ai": 4, "app": 4}.get(tld, 0)
    n = len(sld)
    pts += 8 if n <= 8 else 4 if n <= 12 else -8 if n > 20 else 0
    if re.search(r"[\d-]", sld):
        pts -= 10
        why.append("فيه أرقام أو شرطة")
    return max(0, min(100, pts)), why


def is_geo(domain, fin):
    cat = (fin.get("category") or "").lower()
    if cat == "geo":
        return True
    sld = domain.split(".", 1)[0].lower()
    return cat == "" and len(sld) >= 12 and any(w in sld for w in SERVICE)


def recommend(domain, sc, fin, signal_known):
    cat = (fin.get("category") or "").lower()
    if cat in OWN:
        return "keep", "مشروع شخصي: جدّده"
    if (fin.get("status") or "").lower() in ("sold", "dropped"):
        return "done", "مُباع أو متروك"
    if is_geo(domain, fin):
        if (_num(fin.get("offers")) or 0) or (_num(fin.get("inquiries")) or 0):
            return "renew", "اسم خدمة/جغرافي وصلته عروض: جدّده"
        return "geo", "اسم خدمة/جغرافي: قرّر حسب حجم البحث وسعر النقرة ونتيجة حملة التسويق"
    if not signal_known:
        return "wait", "لم يُفحص بعد"
    if sc >= 55:
        return "renew", "جدّده وسوّقه للمشترين الظاهرين"
    if sc >= 35:
        return "renew_cheap", "جدّده إن كان التجديد رخيصاً، وسوّقه قبل الموعد بشهرين"
    if sc >= 20:
        return "cut", "خفّض السعر بقوة الآن، وإن لم يُبع فاتركه"
    return "drop", "اتركه: احذفه من منصات البيع قبل الانتهاء"


def renewal_cost(domain, fin):
    v = _num(fin.get("renewal_cost"))
    return (v, False) if v is not None else (RENEW.get(domain.split(".", 1)[1], 15), True)


def kpis(rows, ledger):
    today = date.today()
    held = [r for r in rows if (r.get("fin_status") or "held") == "held"]
    sold = [f for f in ledger.values() if (f.get("status") or "").lower() == "sold" and _num(f.get("sold_price"))]
    revenue = sum(_num(f["sold_price"]) for f in sold)
    buy = sum(_num(f.get("buy_cost")) or 0 for f in ledger.values())
    renew_paid = sum(_num(f.get("renewals_paid")) or 0 for f in ledger.values())
    cost = buy + renew_paid
    yr = today - timedelta(days=365)
    sold12 = [f for f in sold if (f.get("sold_date") or "") >= yr.isoformat()]
    holds = []
    for f in sold:
        try:
            holds.append((date.fromisoformat(f["sold_date"]) - date.fromisoformat(f["bought"])).days)
        except (KeyError, ValueError):
            pass
    bill = sum(r["renew_cost"] for r in held if r.get("rec") not in ("drop",))
    bill_all = sum(r["renew_cost"] for r in held)
    due90 = sum(r["renew_cost"] for r in held if r["days"] is not None and 0 <= r["days"] <= 90)
    missing = sum(1 for r in held if not r.get("has_cost"))
    cats = {}
    for r in held:
        c = r.get("category") or "unset"
        cats.setdefault(c, [0, 0.0])
        cats[c][0] += 1
        cats[c][1] += r["renew_cost"]
    return {
        "complete": missing == 0 and bool(ledger),
        "revenue": round(revenue, 2), "cost": round(cost, 2), "net": round(revenue - cost, 2),
        "roi": round((revenue - cost) / cost * 100, 1) if cost else None,
        "sold": len(sold), "sold12": len(sold12),
        "str": round(len(sold12) / (len(held) + len(sold12)) * 100, 1) if held or sold12 else None,
        "asp": round(revenue / len(sold), 2) if sold else None,
        "hold_days": round(sum(holds) / len(holds)) if holds else None,
        "held": len(held), "bill": round(bill_all, 2), "bill_keep": round(bill, 2), "due90": round(due90, 2),
        "missing_cost": missing, "cats": {k: [v[0], round(v[1], 2)] for k, v in cats.items()},
    }
