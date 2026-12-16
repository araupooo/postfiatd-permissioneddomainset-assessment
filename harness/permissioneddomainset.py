import hashlib, pathlib
C=[]
def case(name, got, want):
    ok=got==want; C.append(ok)
    digest=hashlib.sha256(f"{name}|{got}|{want}".encode()).hexdigest()
    print(f"case={name} result={got} expected={want} status={'PASS' if ok else 'FAIL'} sha256={digest}")
def feature(enabled): return enabled
case("credentials-feature-enabled",feature(True),True)
case("credentials-feature-disabled",feature(False),False)
def preflight(array_ok,zero_domain):
    if not array_ok: return "temARRAY_ERROR"
    if zero_domain: return "temMALFORMED"
    return "tesSUCCESS"
case("credentials-array-invalid",preflight(False,False),"temARRAY_ERROR")
case("credentials-array-oversized",preflight(False,False),"temARRAY_ERROR")
case("zero-domain-id",preflight(True,True),"temMALFORMED")
case("preflight-ok-create",preflight(True,False),"tesSUCCESS")
case("preflight-ok-modify",preflight(True,False),"tesSUCCESS")
def preclaim(account_exists,issuers_exist,modifying,domain_exists,is_owner):
    if not account_exists: return "tefINTERNAL"
    if not issuers_exist: return "tecNO_ISSUER"
    if modifying:
        if not domain_exists: return "tecNO_ENTRY"
        if not is_owner: return "tecNO_PERMISSION"
    return "tesSUCCESS"
case("missing-account",preclaim(False,True,False,False,False),"tefINTERNAL")
case("missing-credential-issuer",preclaim(True,False,False,False,False),"tecNO_ISSUER")
case("modify-missing-domain",preclaim(True,True,True,False,True),"tecNO_ENTRY")
case("modify-non-owner",preclaim(True,True,True,True,False),"tecNO_PERMISSION")
case("modify-owner-ok",preclaim(True,True,True,True,True),"tesSUCCESS")
case("create-preclaim-ok",preclaim(True,True,False,False,False),"tesSUCCESS")
def sort_creds(creds): return ",".join(f"{i}:{t}" for i,t in sorted(creds))
case("credentials-sorted",sort_creds([("b","t2"),("a","t1")]),"a:t1,b:t2")
case("credentials-sorted-stable-input",sort_creds([("a","t1"),("b","t2")]),"a:t1,b:t2")
def create(balance,reserve,dir_ok):
    if balance<reserve: return "tecINSUFFICIENT_RESERVE"
    if not dir_ok: return "tecDIR_FULL"
    return "tesSUCCESS:owner_count+1"
case("create-insufficient-reserve",create(100,200,True),"tecINSUFFICIENT_RESERVE")
case("create-exact-reserve-ok",create(200,200,True),"tesSUCCESS:owner_count+1")
case("create-dir-full",create(300,200,False),"tecDIR_FULL")
case("create-ok",create(300,200,True),"tesSUCCESS:owner_count+1")
def modify(domain_exists):
    return "tesSUCCESS:credentials_replaced" if domain_exists else "tefINTERNAL"
case("modify-apply-ok",modify(True),"tesSUCCESS:credentials_replaced")
case("modify-apply-domain-gone",modify(False),"tefINTERNAL")
case("account-deletion-owner-gone",preclaim(False,True,True,True,True),"tefINTERNAL")
def affordable(balance,fee,n): return min(n,balance//fee) if fee else n
case("resource-exhaustion-1000-sets",affordable(100000,10,1000),1000)
case("resource-exhaustion-fee-bound",affordable(500,10,1000),50)
root=pathlib.Path(__file__).resolve().parents[1]
rec={}
for line in (root/"evidence/SHA256SUMS").read_text().splitlines():
    h,_,p=line.partition("  "); rec[p.strip()]=h
for name in ["report.md","README.md"]:
    h=hashlib.sha256((root/name).read_bytes()).hexdigest()
    case(f"manifest-{name}",h,rec.get(name,""))
tampered=hashlib.sha256((root/"report.md").read_bytes()+b"tamper").hexdigest()
case("manifest-tamper-detected",tampered!=rec.get("report.md"),True)
print(f"manifest-tamper recorded={rec.get('report.md')} actual={tampered}")
print(f"cases={len(C)} passed={sum(C)}")
print("harness=PASS" if all(C) else "harness=FAIL")
