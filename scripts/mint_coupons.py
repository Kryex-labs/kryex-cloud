"""Mint coupon codes for the pilot.
Usage:  python scripts/mint_coupons.py [count] [template]
        python scripts/mint_coupons.py 20 pro_1yr_free
"""
import os, secrets, string, sys
import pg8000.native
from dotenv import load_dotenv

load_dotenv()
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.main import _DB, ENTITLEMENT_TEMPLATES  # reuse parsed config

count    = int(sys.argv[1]) if len(sys.argv) > 1 else 1
template = sys.argv[2] if len(sys.argv) > 2 else "pro_1yr_free"
assert template in ENTITLEMENT_TEMPLATES, f"unknown template {template}"

ALPHABET = string.ascii_uppercase + string.digits

def code() -> str:
    part = lambda: "".join(secrets.choice(ALPHABET) for _ in range(4))
    return f"KRYEX-{part()}-{part()}"

con = pg8000.native.Connection(_DB["user"], host=_DB["host"], port=_DB["port"],
                               database=_DB["database"], password=_DB["password"],
                               timeout=15, ssl_context=True)
minted = []
for _ in range(count):
    c = code()
    con.run("insert into kryex.coupons(code, entitlement_template) values (:c, :t)",
            c=c, t=template)
    minted.append(c)
con.close()
print(f"Minted {count} × {template}:")
for c in minted:
    print(" ", c)
