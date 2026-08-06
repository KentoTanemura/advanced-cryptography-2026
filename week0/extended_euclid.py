"""Extended Euclidean algorithm and modular arithmetic helpers."""


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Return (g, x, y) such that ax + by = g = gcd(a, b)."""
    old_r, r = abs(a), abs(b)
    old_s, s = 1, 0
    old_t, t = 0, 1

    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t

    x = old_s if a >= 0 else -old_s
    y = old_t if b >= 0 else -old_t
    return old_r, x, y


def mod_inverse(a: int, modulus: int) -> int:
    """Return a^(-1) modulo modulus, or raise ValueError if it does not exist."""
    if modulus <= 1:
        raise ValueError("modulus must be greater than 1")

    g, x, _ = extended_gcd(a, modulus)
    if g != 1:
        raise ValueError(f"{a} has no inverse modulo {modulus}")
    return x % modulus


def mod_divide(a: int, b: int, modulus: int) -> int:
    """Return a / b modulo modulus."""
    return (a * mod_inverse(b, modulus)) % modulus


if __name__ == "__main__":
    g, x, y = extended_gcd(35, 13)
    assert (g, 35 * x + 13 * y) == (1, 1)
    assert mod_inverse(35, 13) == 3
    assert mod_divide(3, 2, 5) == 4

    print(f"gcd(35, 13) = {g}; 35*({x}) + 13*({y}) = 1")
    print(f"35^(-1) mod 13 = {mod_inverse(35, 13)}")
    print(f"3 / 2 mod 5 = {mod_divide(3, 2, 5)}")
