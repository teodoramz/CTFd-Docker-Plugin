#!/usr/bin/env python3
"""Many parallel admin calls that each hit Docker (image list); counts failures."""
import sys
from concurrent.futures import ThreadPoolExecutor
from ctfdlib import Ctfd
a = Ctfd().login_admin()
n = int(sys.argv[1]) if len(sys.argv) > 1 else 16
def one(_):
    return a.s.get(a.base + "/admin/containers/api/images", timeout=60).status_code
for rnd in range(3):
    with ThreadPoolExecutor(n) as ex:
        codes = list(ex.map(one, range(n)))
    print(f"round {rnd}: {n} parallel image-list calls ->", {c: codes.count(c) for c in set(codes)})
