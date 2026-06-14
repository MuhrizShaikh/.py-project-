"""
ciphers.py

This module contains the implementation of the Playfair Cipher and the Hill Cipher.
Both ciphers are implemented using Object-Oriented Programming (OOP) principles.
"""

import math


class PlayfairCipher:
    """
    Implements the Playfair Cipher (Substitution Layer).
    Uses a 5x5 grid of letters. J is merged into I.
    """

    def __init__(self, keyword: str):
        self.keyword = keyword.upper().replace("J", "I")
        self.matrix = []
        self.char_to_pos = {}
        self._generate_matrix()

    def _generate_matrix(self):
        """Generates the 5x5 key matrix based on the keyword."""
        # Find unique letters in the keyword (A-Z, replacing J with I)
        seen = set()
        key_chars = []
        for char in self.keyword:
            if char.isalpha() and char not in seen:
                seen.add(char)
                key_chars.append(char)

        # Fill the remaining alphabet letters (excluding J)
        alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"  # Note: J is omitted
        for char in alphabet:
            if char not in seen:
                seen.add(char)
                key_chars.append(char)

        # Build the 5x5 matrix and coordinates lookup map
        self.matrix = [key_chars[i : i + 5] for i in range(0, 25, 5)]
        for r in range(5):
            for c in range(5):
                self.char_to_pos[self.matrix[r][c]] = (r, c)

    def _prepare_text(self, text: str, decrypt: bool = False) -> str:
        """Cleans and format input text for the Playfair cipher."""
        # Clean the text: keep only alphabetic, replace J with I, convert to uppercase
        clean_text = "".join([c.upper() for c in text if c.isalpha()]).replace("J", "I")
        
        if decrypt:
            return clean_text

        # Prepare digraphs (pairs) for encryption
        prepared = []
        i = 0
        while i < len(clean_text):
            char1 = clean_text[i]
            if i + 1 < len(clean_text):
                char2 = clean_text[i + 1]
                if char1 == char2:
                    # Repeated letter in the pair: insert filler 'X'
                    prepared.append(char1)
                    prepared.append("X")
                    i += 1
                else:
                    prepared.append(char1)
                    prepared.append(char2)
                    i += 2
            else:
                # Odd character remaining: pad with 'X'
                prepared.append(char1)
                prepared.append("X")
                i += 1
        return "".join(prepared)

    def encrypt(self, plaintext: str) -> str:
        """Encrypts the plaintext using the Playfair cipher rules."""
        if not plaintext:
            return ""
        
        prepared = self._prepare_text(plaintext, decrypt=False)
        ciphertext = []

        # Process text two characters at a time
        for i in range(0, len(prepared), 2):
            char1, char2 = prepared[i], prepared[i + 1]
            r1, c1 = self.char_to_pos[char1]
            r2, c2 = self.char_to_pos[char2]

            if r1 == r2:
                # Same row: shift right (wrap around)
                c1_new = (c1 + 1) % 5
                c2_new = (c2 + 1) % 5
                ciphertext.append(self.matrix[r1][c1_new])
                ciphertext.append(self.matrix[r2][c2_new])
            elif c1 == c2:
                # Same column: shift down (wrap around)
                r1_new = (r1 + 1) % 5
                r2_new = (r2 + 1) % 5
                ciphertext.append(self.matrix[r1_new][c1])
                ciphertext.append(self.matrix[r2_new][c2])
            else:
                # Rectangle: swap columns
                ciphertext.append(self.matrix[r1][c2])
                ciphertext.append(self.matrix[r2][c1])

        return "".join(ciphertext)

    def decrypt(self, ciphertext: str) -> str:
        """Decrypts the ciphertext using the Playfair cipher rules."""
        if not ciphertext:
            return ""
        
        prepared = self._prepare_text(ciphertext, decrypt=True)
        # Playfair ciphertext must have even length
        if len(prepared) % 2 != 0:
            raise ValueError("Ciphertext length must be even for Playfair decryption.")

        plaintext = []

        for i in range(0, len(prepared), 2):
            char1, char2 = prepared[i], prepared[i + 1]
            r1, c1 = self.char_to_pos[char1]
            r2, c2 = self.char_to_pos[char2]

            if r1 == r2:
                # Same row: shift left (wrap around)
                c1_new = (c1 - 1) % 5
                c2_new = (c2 - 1) % 5
                plaintext.append(self.matrix[r1][c1_new])
                plaintext.append(self.matrix[r2][c2_new])
            elif c1 == c2:
                # Same column: shift up (wrap around)
                r1_new = (r1 - 1) % 5
                r2_new = (r2 - 1) % 5
                plaintext.append(self.matrix[r1_new][c1])
                plaintext.append(self.matrix[r2_new][c2])
            else:
                # Rectangle: swap columns
                plaintext.append(self.matrix[r1][c2])
                plaintext.append(self.matrix[r2][c1])

        return "".join(plaintext)


class HillCipher:
    """
    Implements the Hill Cipher (Diffusion Layer).
    Uses a 2x2 key matrix modulo 26.
    """

    def __init__(self, key_matrix: list):
        self.key_matrix = key_matrix
        self._validate_key()

    def _validate_key(self):
        """Validates that the key matrix is a 2x2 matrix with a modular inverse mod 26."""
        if not isinstance(self.key_matrix, list) or len(self.key_matrix) != 2:
            raise ValueError("Hill key matrix must be a 2x2 list of lists.")
        for row in self.key_matrix:
            if not isinstance(row, list) or len(row) != 2:
                raise ValueError("Hill key matrix must be a 2x2 list of lists.")
            for val in row:
                if not isinstance(val, int):
                    raise ValueError("Matrix elements must be integers.")

        # Calculate determinant modulo 26
        det = (self.key_matrix[0][0] * self.key_matrix[1][1] - 
               self.key_matrix[0][1] * self.key_matrix[1][0]) % 26
        
        # Determinant must be coprime with 26
        if math.gcd(det, 26) != 1:
            raise ValueError(
                f"Determinant ({det}) of the Hill matrix is not coprime with 26. "
                "The matrix does not have a modular inverse modulo 26."
            )

    def _mod_inverse(self, a: int, m: int) -> int:
        """Finds modular multiplicative inverse of 'a' modulo 'm' using Extended Euclidean Algorithm."""
        a = a % m
        for x in range(1, m):
            if (a * x) % m == 1:
                return x
        raise ValueError(f"No modular inverse exists for {a} mod {m}")

    def _get_matrix_inverse(self) -> list:
        """Computes the modular inverse of the 2x2 key matrix modulo 26."""
        a = self.key_matrix[0][0]
        b = self.key_matrix[0][1]
        c = self.key_matrix[1][0]
        d = self.key_matrix[1][1]

        det = (a * d - b * c) % 26
        det_inv = self._mod_inverse(det, 26)

        # Inverse of [[a, b], [c, d]] is det_inv * [[d, -b], [-c, a]]
        inv = [
            [(d * det_inv) % 26, (-b * det_inv) % 26],
            [(-c * det_inv) % 26, (a * det_inv) % 26]
        ]
        return inv

    def encrypt(self, plaintext: str) -> str:
        """Encrypts the plaintext using the Hill cipher (2x2 matrix multiplication modulo 26)."""
        # Clean plaintext: uppercase A-Z only
        clean_text = "".join([c.upper() for c in plaintext if c.isalpha()])
        if not clean_text:
            return ""

        # Pad with 'X' if odd length
        if len(clean_text) % 2 != 0:
            clean_text += "X"

        ciphertext = []
        for i in range(0, len(clean_text), 2):
            p1 = ord(clean_text[i]) - 65
            p2 = ord(clean_text[i + 1]) - 65

            # Matrix multiplication
            c1 = (self.key_matrix[0][0] * p1 + self.key_matrix[0][1] * p2) % 26
            c2 = (self.key_matrix[1][0] * p1 + self.key_matrix[1][1] * p2) % 26

            ciphertext.append(chr(c1 + 65))
            ciphertext.append(chr(c2 + 65))

        return "".join(ciphertext)

    def decrypt(self, ciphertext: str) -> str:
        """Decrypts the ciphertext using the Hill cipher."""
        clean_text = "".join([c.upper() for c in ciphertext if c.isalpha()])
        if not clean_text:
            return ""

        if len(clean_text) % 2 != 0:
            raise ValueError("Ciphertext length must be even for Hill decryption.")

        inv_matrix = self._get_matrix_inverse()
        plaintext = []

        for i in range(0, len(clean_text), 2):
            c1 = ord(clean_text[i]) - 65
            c2 = ord(clean_text[i + 1]) - 65

            # Matrix multiplication with key inverse
            p1 = (inv_matrix[0][0] * c1 + inv_matrix[0][1] * c2) % 26
            p2 = (inv_matrix[1][0] * c1 + inv_matrix[1][1] * c2) % 26

            plaintext.append(chr(p1 + 65))
            plaintext.append(chr(p2 + 65))

        return "".join(plaintext)
