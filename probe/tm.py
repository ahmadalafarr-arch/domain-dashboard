import requests, re
UA={"User-Agent":"Mozilla/5.0","Accept":"application/json, text/plain, */*"}
c=requests.get("https://tmsearch.uspto.gov/configuration.json",headers=UA,timeout=30)
print("CONFIG",c.status_code,c.text[:1500])
h=requests.get("https://tmsearch.uspto.gov/search/search-information",headers=UA,timeout=30)
print("HTML",h.status_code,len(h.text))
js=re.findall(r'src="([^"]+\.js)"',h.text)
print("JS",js[:10])
for j in js:
    u=j if j.startswith("http") else "https://tmsearch.uspto.gov/"+j.lstrip("/")
    t=requests.get(u,headers=UA,timeout=30).text
    for m in set(re.findall(r'["\'`](/?api[^"\'`\s]{0,80})["\'`]',t)): print("APIREF",j,m)
    for m in re.findall(r'.{120}tmsearch.{160}',t)[:8]: print("CTX",j,m)
