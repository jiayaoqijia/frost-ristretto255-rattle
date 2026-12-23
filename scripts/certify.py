# Copyright 2026 The frost-ristretto255-rattle Authors
# SPDX-License-Identifier: GPL-3.0-only

# Writes Pocklington certificates that a number is a prime, for specs/Lemmas/Order.antt: python3 certify.py N
import math, random, sys
random.seed(1)
def mr(n):
    if n < 2: return False
    for p in [2,3,5,7,11,13,17,19,23,29,31,37]:
        if n % p == 0: return n == p
    d, s = n-1, 0
    while d % 2 == 0: d//=2; s+=1
    for a in [2,3,5,7,11,13,17,19,23,29,31,37,41]:
        x = pow(a,d,n)
        if x in (1,n-1): continue
        for _ in range(s-1):
            x = x*x % n
            if x == n-1: break
        else: return False
    return True
def rho(n):
    if n % 2 == 0: return 2
    while True:
        x = y = random.randrange(2, n); c = random.randrange(1, n); d = 1
        while d == 1:
            x = (x*x+c) % n; y = (y*y+c) % n; y = (y*y+c) % n; d = math.gcd(abs(x-y), n)
        if d != n: return d
def brent(n, limit=3000000):
    for c in range(1, 20):
        y, r, q, g = 2, 1, 1, 1
        x = ys = 2; steps = 0
        while g == 1 and steps < limit:
            x = y
            for _ in range(r): y = (y*y+c) % n
            k = 0
            while k < r and g == 1:
                ys = y
                for _ in range(min(128, r-k)):
                    y = (y*y+c) % n; q = q*abs(x-y) % n
                g = math.gcd(q, n); k += 128; steps += 128
            r *= 2
        if g == n:
            g = 1
            while g == 1:
                ys = (ys*ys+c) % n; g = math.gcd(abs(x-ys), n)
        if 1 < g < n: return g
    return None
HINTS = [198211423230930754013084525763697, 276602624281642239937218680557139826668747]
def factor(n, out, rest):
    # primes into out; composite parts that resist go into rest
    if n == 1: return
    if mr(n): out.append(n); return
    for p in range(2, 100000):
        if n % p == 0:
            out.append(p); factor(n//p, out, rest); return
        if p*p > n: break
    for h in HINTS:
        if n % h == 0 and h != n:
            factor(h, out, rest); factor(n//h, out, rest); return
    d = brent(n)
    if d is None: rest.append(n); return
    factor(d, out, rest); factor(n//d, out, rest)
done = {}; order = []
def cert(n):
    if n in done: return
    if n < 2000:
        done[n] = None; order.append(n); return
    fs = []; rest = []; factor(n-1, fs, rest); fs.sort(reverse=True)
    qs = []; prod = 1
    for q in fs:
        if prod*prod > n: break
        qs.append(q); prod *= q
    assert prod*prod > n, (n, fs, rest)
    for a in range(2, 200):
        if pow(a, n-1, n) != 1: continue
        if all(math.gcd(pow(a,(n-1)//q,n)-1, n) == 1 for q in qs): break
    else: raise Exception(n)
    for q in set(qs): cert(q)
    done[n] = (a, qs); order.append(n)
n = int(sys.argv[1], 0)
cert(n)
for m in order:
    c = done[m]
    name = "prime-ristretto-l" if m == n else f"prime-{m}"
    lit = hex(m) if m == n else str(m)
    pub = "pub " if m == n else ""
    if c is None:
        print(f"{name} : IsPrime {lit}\n{name} = small-prime {lit} refl\n")
    else:
        a, qs = c
        lst = " ∷ ".join(map(str, qs)) + " ∷ []"
        w = "no_primes"
        for q in reversed(qs): w = f"(with_prime prime-{q} {w})" if w != "no_primes" else f"(with_prime prime-{q} no_primes)"
        print(f"{pub}{name} : IsPrime {lit}\nunfolding gcd power\n{name} =\n    pocklington _ {a} ({lst})\n      {w} refl\n")
