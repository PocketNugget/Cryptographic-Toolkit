"""
Mathematical tools for cryptographic operations.
Includes GCD algorithms, Extended Euclidean Algorithm, and polynomial operations.
"""


def gcd(a, b):
    """Euclidean GCD algorithm."""
    print("--- Euclidean GCD Algorithm Steps ---")
    while b:
        print(f"GCD({a}, {b}) = GCD({b}, {a} mod {b}) = GCD({b}, {a % b})")
        a, b = b, a % b
    print("-----------------------------------")
    return a


def polynomial_mod(fx, gx):
    """Polynomial division (modulo) over GF(2)."""
    deg_fx = fx.bit_length() - 1
    deg_gx = gx.bit_length() - 1

    while deg_fx >= deg_gx:
        shift = deg_fx - deg_gx
        shifted_gx = gx << shift
        fx ^= shifted_gx
        deg_fx = fx.bit_length() - 1
    return fx


def poly_gcd(fx, gx):
    """GCD for polynomials over GF(2)."""
    print("--- Polynomial GCD Steps (binary representation) ---")
    while gx:
        remainder = polynomial_mod(fx, gx)
        print(f"GCD({bin(fx)}, {bin(gx)}) = GCD({bin(gx)}, {bin(remainder)})")
        fx, gx = gx, remainder
    print("-------------------------------------------------")
    return fx


def extended_euclidean(m, b):
    """Extended Euclidean Algorithm to find the multiplicative inverse of b mod m."""
    a1, a2, a3 = 1, 0, m
    b1, b2, b3 = 0, 1, b

    print("--- Extended Euclidean Algorithm Steps ---")
    print(f" Q  |  A1  |  A2  |  A3  |  B1  |  B2  |  B3 ")
    print("----|------|------|------|------|------|------")

    while b3 != 0:
        q = a3 // b3 if b3 != 0 else 0
        print(f"{q:<3} | {a1:<4} | {a2:<4} | {a3:<4} | {b1:<4} | {b2:<4} | {b3:<4}")
        if b3 == 1:
            print("----------------------------------------")
            return b2 % m

        t1, t2, t3 = a1 - q * b1, a2 - q * b2, a3 - q * b3
        a1, a2, a3 = b1, b2, b3
        b1, b2, b3 = t1, t2, t3

    print(f"{' ':>3} | {a1:>4} | {a2:>4} | {a3:>4} | {b1:>4} | {b2:>4} | {b3:>4}")
    print("----------------------------------------")
    raise ValueError(f"No multiplicative inverse for {b} mod {m} exists.")

