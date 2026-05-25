import math

def continued_fraction(num, den):
    cf = []
    while den:
        cf.append(num // den)
        num, den = den, num % den
    return cf

def convergents(cf):
    h_prev, k_prev = 1, 0
    h_curr, k_curr = cf[0], 1
    yield (h_curr, k_curr)
    for a in cf[1:]:
        h_next = a * h_curr + h_prev
        k_next = a * k_curr + k_prev
        h_prev, k_prev = h_curr, k_curr
        h_curr, k_curr = h_next, k_next
        yield (h_curr, k_curr)

def wieners_attack(e, N):
    for h, k in convergents(continued_fraction(e, N)):
        if h == 0:
            continue
        if (e * k - 1) % h != 0:
            continue
        phi = (e * k - 1) // h
        s = N - phi + 1
        disc = s*s - 4*N
        if disc < 0:
            continue
        sqrt_disc = math.isqrt(disc)
        if sqrt_disc * sqrt_disc != disc:
            continue
        return k
    return None

N = 5741203223359452357213105611040574950234078582040437621041123855034958337495486721144465170568993300830497120019397766476539644432109158257471824733044237
e = 1096658817464106640279412053582440199364242431604891354212441175102521479689092405178624998928629610088026851025373471001342323838929029274845910674243429
c = 718850355247353996729346178660644606204514110949204027645854098596147538136527651321459048621323998875322747878933731865540814029634476548614166832919136

d = wieners_attack(e, N)
if d is None:
    print("Wiener's attack failed")
else:
    print(f"Recovered d: {d}")
    m = pow(c, d, N)
    flag = m.to_bytes((m.bit_length() + 7) // 8, 'big').decode(errors='replace')
    print(f"Flag: {flag}")
