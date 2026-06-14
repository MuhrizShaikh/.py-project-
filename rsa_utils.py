"""
rsa_utils.py

This module provides RSA helper functions and key generation.
All cryptographic calculations are implemented in pure Python without external dependencies.
"""

import math
import random


class RSA:
    """
    Implements RSA encryption and decryption.
    Used for key exchange layer.
    """

    def __init__(self, key_size_min: int = 100, key_size_max: int = 300):
        self.key_size_min = key_size_min
        self.key_size_max = key_size_max
        self.p = 0
        self.q = 0
        self.n = 0
        self.phi = 0
        self.e = 0
        self.d = 0
        self.generate_keys()

    @staticmethod
    def is_prime(num: int) -> bool:
        """Checks if a number is prime using trial division."""
        if num < 2:
            return False
        if num in (2, 3):
            return True
        if num % 2 == 0 or num % 3 == 0:
            return False
        # Trial division up to square root of num
        for i in range(5, int(math.isqrt(num)) + 1, 6):
            if num % i == 0 or num % (i + 2) == 0:
                return False
        return True

    def _generate_prime(self) -> int:
        """Generates a random prime number within the configured size range."""
        while True:
            candidate = random.randint(self.key_size_min, self.key_size_max)
            if self.is_prime(candidate):
                return candidate

    def _mod_inverse(self, a: int, m: int) -> int:
        """Calculates the modular multiplicative inverse of a mod m."""
        a = a % m
        # Extended Euclidean Algorithm
        m0, x0, x1 = m, 0, 1
        if m == 1:
            return 0
        while a > 1:
            q = a // m
            t = m
            # m is remainder now, process same as Euclid's algo
            m = a % m
            a = t
            t = x0
            x0 = x1 - q * x0
            x1 = t
        # Make x1 positive
        if x1 < 0:
            x1 = x1 + m0
        return x1

    def generate_keys(self):
        """Generates a new RSA public and private key pair."""
        # Choose two distinct primes
        self.p = self._generate_prime()
        while True:
            self.q = self._generate_prime()
            if self.q != self.p:
                break

        # Calculate n and Euler's totient phi(n)
        self.n = self.p * self.q
        self.phi = (self.p - 1) * (self.q - 1)

        # Choose e coprime to phi(n)
        common_es = [65537, 17, 3, 5, 257]
        chosen_e = None
        for candidate in common_es:
            if candidate < self.phi and math.gcd(candidate, self.phi) == 1:
                chosen_e = candidate
                break

        if chosen_e is None:
            # Fallback: search for a coprime e
            candidate = 3
            while True:
                if math.gcd(candidate, self.phi) == 1:
                    chosen_e = candidate
                    break
                candidate += 2

        self.e = chosen_e

        # Compute the private exponent d
        self.d = self._mod_inverse(self.e, self.phi)

    def get_public_key(self) -> tuple:
        """Returns the public key tuple (e, n)."""
        return self.e, self.n

    def get_private_key(self) -> tuple:
        """Returns the private key tuple (d, n)."""
        return self.d, self.n

    def encrypt_string(self, text: str, pub_key: tuple = None) -> list:
        """
        Encrypts a string character-by-character.
        Returns a list of encrypted integers.
        """
        e, n = pub_key if pub_key else (self.e, self.n)
        encrypted_values = [pow(ord(char), e, n) for char in text]
        return encrypted_values

    def decrypt_string(self, encrypted_values: list, priv_key: tuple = None) -> str:
        """
        Decrypts a list of integers back to a string.
        """
        d, n = priv_key if priv_key else (self.d, self.n)
        decrypted_chars = [chr(pow(val, d, n)) for val in encrypted_values]
        return "".join(decrypted_chars)

    def encrypt_matrix(self, matrix: list, pub_key: tuple = None) -> list:
        """
        Encrypts a 2x2 Hill key matrix (list of 4 integers).
        Returns a list of 4 encrypted integers.
        """
        e, n = pub_key if pub_key else (self.e, self.n)
        flattened = [matrix[0][0], matrix[0][1], matrix[1][0], matrix[1][1]]
        encrypted_values = [pow(val, e, n) for val in flattened]
        return encrypted_values

    def decrypt_matrix(self, encrypted_values: list, priv_key: tuple = None) -> list:
        """
        Decrypts a list of 4 integers back to a 2x2 Hill key matrix.
        """
        d, n = priv_key if priv_key else (self.d, self.n)
        decrypted_vals = [pow(val, d, n) for val in encrypted_values]
        if len(decrypted_vals) != 4:
            raise ValueError("Encrypted Hill key matrix must consist of 4 integers.")
        
        matrix = [
            [decrypted_vals[0], decrypted_vals[1]],
            [decrypted_vals[2], decrypted_vals[3]]
        ]
        return matrix
