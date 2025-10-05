"""
A simple, from-scratch implementation of the RSA encryption algorithm.

This module provides the functions needed to generate RSA keys, encrypt
plaintext data, and decrypt it back. Here are the major pieces :

1. Key Generation (generate_keys):
   - Start by generating two large prime numbers
   - Calculate the values of n and Euler's totient (tot)
   - Use tot to find e (public exponent)
   - Use tot and e to find d (private exponent)
   - Return e, d, n 

2. Encryption (encrypt_string):
   - Encrypt the ASCII value of each character and concatenate using spaces
   - This is done using the recipient's PUBLIC KEY (e, n).

3. Decryption (`decrypt_string`):
   - Decrypt each space separated number and join to form a string
   - This requires the owner's PRIVATE KEY (d, n), which is why only they
     can read the original message.
"""

import random


def demonstration():
    msg = input("Enter message to be encrypted : ")
    print(f"Original : {msg}")

    e, d, n = generate_keys()
    print(f"Public key (e, n) : ({e}, {n})")
    print(f"Private key (d, n) : ({d}, {n})")

    encrypted = encrypt_string(msg, e, n)
    print(f"Encrypted (using public key) : {encrypted}")

    decrypted = decrypt_string(encrypted, d, n)
    print(f"Decrypted (using private key): {decrypted}")


def generate_keys():
    """
    Generates a new RSA public and private key pair.
    Returns a tuple (e,d,n)
                    e : public exponent
                    d : private exponent
                    n : modulus (common)
    """
    p, q = get_p_q()

    n = p * q  # Modulus
    tot = (p - 1) * (q - 1)  # Euler's Totient

    # try/except handles the rare case where the chosen p and q
    # does not yield a valid e or d
    try:
        e = find_e(tot)  # Find public exponent that is coprime to tot
        d = find_d(e, tot)  # Find d such that (d * e) % tot = 1
    except ValueError:
        # In case something fails, try again
        print("Key generation failed, retrying...")
        return generate_keys()

    return e, d, n


def encrypt_string(data, e, n):
    """
    Encrypts data using the recipient's public key (e, n).
    Returns a space-separated string of encrypted integer values.
    """

    # Each ASCII value becomes  (value ^ e) % n
    # and concatenate with spaces
    return " ".join(str(pow(ord(ch), e, n)) for ch in data)


def decrypt_string(encrypted_data, d, n):
    """
    Decrypts a string of encrypted data using the owner's private key (d, n).
    Returns the original, decrypted string.
    """

    # Split on spaces to get the ASCII values
    # Each value becomes  (value ^ d) % n
    return "".join(chr(pow(int(x), d, n)) for x in encrypted_data.split())


def get_p_q():
    """Generates two distinct prime numbers from a specified range."""

    # Find two distinct prime numbers between 100 and 500
    # This is for demonstration; real-world RSA uses much larger primes.
    primes = [i for i in range(100, 500) if is_prime(i)]
    if len(primes) < 2:
        raise ValueError("Could not find enough primes in the specified range.")

    p, q = random.sample(primes, 2)
    return p, q


def find_e(tot):
    """Finds e such that 1 < e < tot and gcd(e, tot) = 1"""

    for x in range(3, tot):
        if gcd(x, tot) == 1:
            return x
    raise ValueError(f"no value of e found")


def find_d(e, tot):
    """Finds d such that (d * e) % tot = 1 using extended Euclidean algorithm"""

    gcd, x, _ = extended_gcd(e, tot)
    if gcd != 1:
        raise ValueError("no value of d found.")
    return x % tot


def extended_gcd(a, b):
    """Returns gcd(a, b) along with the coefficients of bezout's identity"""

    if b == 0:
        return a, 1, 0
    gcd, x1, y1 = extended_gcd(b, a % b)
    x = y1
    y = x1 - (a // b) * y1
    return gcd, x, y


def is_prime(n):
    return n > 1 and all(n % i for i in range(2, int(n**0.5) + 1))


def gcd(a, b):
    while b:
        a, b = b, a % b
    return a


if __name__ == "__main__":
    demonstration()
