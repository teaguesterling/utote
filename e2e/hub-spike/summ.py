import json,sys
cfg=sys.argv[1]
for v in ["firefox_tcp","chromium","chromium_part","chromium_part_3pcb","firefox","webkit"]:
    r=json.load(open(f"out/{v}-{cfg}.json")); print("=====",v,cfg,r["version"])
    for w in "AB":
        h1=r[w+"_H1"]; print(w,"H1",{k:(x[:70] if isinstance(x,str) else x) for k,x in h1.items()})
        h2=r[w+"_H2"]; print(w,"H2",{k:(x.get("granted"),x.get("refused"),x.get("seenOrigin")) if "granted" in x else x for k,x in h2.items()})
        h3=r[w+"_H3"]; print(w,"H3",{k:(x.get("seenOrigin"),x.get("granted")) for k,x in h3.items()})
        print(w,"H4",r[w+"_H4"]); print(w,"H5",r[w+"_H5"])
    print("H6",{k:(x.get("lsBefore",x.get("lsErr")),x.get("cookieBefore"),x.get("cookieAfter"),x.get("cookieErr")) for k,x in r["H6"].items()})
    for k in ("H78_with_first_party_visit","H78_control_no_visit"):
        print(k)
        for kk,x in r[k].items(): print("  ",kk,x)
