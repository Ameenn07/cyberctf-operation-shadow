import gmpy2

c = 1266507512491487374247293344111756490476513029285443844597819556900086291943375793050609084879467531970303277383637093076829803781102105746604744305509430137015822487424164215675692321125

# Take the exact integer cube root of c.
# Because the challenge satisfies m^3 < N, no modular reduction occurred,
# so c == m^3 over the integers and the cube root recovers m directly.
m, exact = gmpy2.iroot(c, 3)

if not exact:
    print("Cube root not exact — attack assumption (m^3 < N) failed")
else:
    m = int(m)
    flag = m.to_bytes((m.bit_length() + 7) // 8, 'big').decode(errors='replace')
    print(f"Recovered m: {m}")
    print(f"Flag: {flag}")
