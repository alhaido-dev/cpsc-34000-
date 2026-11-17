# CPSC 34000 Algorithms and Data Structures
# Week 12, Thursday, In-class Exercise
# Hash functions: string sum, integer (kx mod m), mid-square,
# polynomial hash codes, and the multiplication method.

import math


# ---------------------------------------------------------------------------
# 1. Hash function for character strings with modulus 20.
#    hash0(a0 a1 ... aN-1) = (sum of ord(ai)) mod 20
# ---------------------------------------------------------------------------
def hash0(s):
    total = 0
    for ch in s:
        total += ord(ch)
    return total % 20


# ---------------------------------------------------------------------------
# 2. Hash function for integer keys.
#    h(x) = (k * x) mod m, with m = 37 and k = 21
# ---------------------------------------------------------------------------
def hash_int(x, k=21, m=37):
    return (k * x) % m


# ---------------------------------------------------------------------------
# 3. Mid-square method.
#    Square x, take n = number of digits in x^2, and pull out r digits
#    from the middle starting at index (n - r) // 2.
#    Example: 9181^2 = 84290761, n = 8, r = 3, start = 2 -> 290
# ---------------------------------------------------------------------------
def mid_square(x, r=3):
    square = str(x * x)
    n = len(square)
    if n <= r:                  # square is too short, use the whole thing
        return int(square)
    start = (n - r) // 2
    return int(square[start:start + r])


# ---------------------------------------------------------------------------
# 4. Polynomial hash code for character strings with p = 7.
#    h(w) = sum of X[i] * p^i, where X[i] = ord(w[i])
# ---------------------------------------------------------------------------
def poly_hash(s, p=7):
    total = 0
    power = 1                   # p^0
    for ch in s:
        total += ord(ch) * power
        power *= p
    return total


# Same polynomial, but with the handout's vowel table (a=0, e=1, i=2, o=3, u=4).
# Only used to check against the worked example "aaei" -> 735.
VOWELS = {"a": 0, "e": 1, "i": 2, "o": 3, "u": 4}


def poly_hash_vowels(s, p=7):
    total = 0
    power = 1
    for ch in s:
        total += VOWELS[ch] * power
        power *= p
    return total


# ---------------------------------------------------------------------------
# 5. Multiplication method.
#    h(x) = floor(m * {A * x}), where {y} = y - floor(y) is the fractional part
#    A ~ (sqrt(5) - 1) / 2 ~ 0.6180339887, m = 31
# ---------------------------------------------------------------------------
A = 0.6180339887


def frac(y):
    return y - math.floor(y)


def mult_hash(x, m=31):
    return math.floor(m * frac(A * x))


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
def main():
    print("1. hash0 (sum of ord) mod 20")
    for s in ["hello", "abc", "data", "hashing", ""]:
        print("   hash0({!r}) = {}".format(s, hash0(s)))
    # "abc" -> 97 + 98 + 99 = 294, 294 % 20 = 14
    assert hash0("abc") == 14
    assert hash0("") == 0

    print("\n2. h(x) = (21x) mod 37")
    for x in [0, 1, 2, 10, 37, 100, 12345]:
        print("   h({}) = {}".format(x, hash_int(x)))
    assert hash_int(1) == 21
    assert hash_int(2) == 5          # 42 % 37
    assert hash_int(37) == 0

    print("\n3. Mid-square (r = 3)")
    for x in [9181, 1234, 5678, 4567, 12]:
        print("   x = {:<6} x^2 = {:<10} -> {}".format(x, x * x, mid_square(x)))
    assert mid_square(9181) == 290   # handout example: 84290761 -> 290

    print("\n4. Polynomial hash code (p = 7, ord values)")
    for s in ["aaei", "abc", "hello", "cat", "act"]:
        print("   h({!r}) = {}".format(s, poly_hash(s)))
    # "abc" -> 97*1 + 98*7 + 99*49 = 97 + 686 + 4851 = 5634
    assert poly_hash("abc") == 5634
    # Order matters, unlike hash0
    assert poly_hash("cat") != poly_hash("act")
    # Handout worked example with the vowel table
    print("   handout example (vowel table) h('aaei') = {}".format(poly_hash_vowels("aaei")))
    assert poly_hash_vowels("aaei") == 735

    print("\n5. Multiplication method (A = 0.6180339887, m = 31)")
    for x in [1, 2, 3, 10, 100, 123456]:
        print("   h({}) = {}".format(x, mult_hash(x)))
    assert math.floor(1.212) == 1
    assert abs(frac(1.212) - 0.212) < 1e-9
    assert mult_hash(1) == 19        # floor(31 * 0.618...) = 19
    for x in range(1000):
        assert 0 <= mult_hash(x) < 31

    print("\nAll tests passed.")


if __name__ == "__main__":
    main()
