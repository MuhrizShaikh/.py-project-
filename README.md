# Three-Layer Secure Cipher System Using Playfair, Hill, and RSA

A hybrid, three-layer cryptographic system combining substitution, diffusion, and key exchange layers in pure Python.

## Project Goal
This system implements a layered encryption and decryption scheme:
1. **Playfair Cipher (Layer 1 - Substitution)**: Substitutes letter pairs in a 5x5 grid generated from a user keyword, handling double letters and odd padding.
2. **Hill Cipher (Layer 2 - Diffusion)**: Diffuses the substitution output using a 2x2 matrix modulo 26, multiplying coordinates to achieve diffusion.
3. **RSA Algorithm (Layer 3 - Key Exchange)**: Generates random prime numbers and key pairs to securely encrypt the Playfair keyword and Hill key matrix.

RSA ensures keys can be securely transmitted, while Playfair and Hill ciphers encrypt the actual message.

---

## File Responsibilities

* **`ciphers.py`**:
  * `PlayfairCipher` class: Handles matrix generation, text cleaning (J to I, duplicate handling with 'X', odd padding), and substitution encryption/decryption rules.
  * `HillCipher` class: Handles validation of 2x2 matrix (coprime determinant check with 26), Extended Euclidean Algorithm for modular inverse, and matrix operations modulo 26.
* **`rsa_utils.py`**:
  * `RSA` class: Implements trial-division-based prime checking, key generation ($p$, $q$, $n$, $\phi(n)$, $e$, $d$), and modular exponentiation for string and matrix encryption/decryption.
* **`main.py`**:
  * Starts a local HTTP server on port 8080.
  * Serves a clean, dark-mode, glassmorphism Web GUI.
  * Handles `/api/encrypt`, `/api/decrypt`, and `/api/keys` endpoints.
  * Runs a terminal CLI menu in parallel with the web server.

---

## Execution Guide

To run this application, execute the following command in your terminal:
```bash
python main.py
```

Upon launching:
1. The program automatically starts a local web server at `http://localhost:8080/`.
2. It attempts to open the Web GUI automatically in your default browser.
3. Simultaneously, a text-based interactive menu is shown in the terminal console. You can encrypt, decrypt, and view keys using either interface!

---

## Time Complexity Analysis

Let $L_{key}$ be the length of the Playfair keyword, $L_{text}$ be the length of the plaintext message, and $E$ and $D$ be the RSA public/private exponents.

| Layer / Algorithm | Operation | Time Complexity | Space Complexity | Details |
| :--- | :--- | :--- | :--- | :--- |
| **Playfair Keygen** | Matrix Generation | $O(L_{key} + 25) \approx O(L_{key})$ | $O(1)$ | Unique characters filtered and stored in a fixed 5x5 grid. |
| **Playfair Enc / Dec** | Text Processing & Substitution | $O(L_{text})$ | $O(L_{text})$ | Iterates over the digraph pairs, performing $O(1)$ lookups. |
| **Hill Key Validation** | Coprime / Determinant checks | $O(1)$ | $O(1)$ | Constant calculations for a 2x2 matrix. |
| **Hill Enc / Dec** | Matrix Multiplication | $O(L_{text})$ | $O(L_{text})$ | Multiplies 2-element vectors by key (or key inverse) matrix modulo 26. |
| **RSA Keygen** | Prime finding & mod inverse | $O(\sqrt{N_{prime}} + \log \phi(n)) \approx O(1)$ | $O(1)$ | Finding small primes (100-300) and running modular multiplicative inverse. |
| **RSA Encrypt** | Character & Key encryption | $O(L_{string} \cdot \log E)$ | $O(L_{string})$ | Computes $m^e \pmod n$ for each character / matrix element. |
| **RSA Decrypt** | Character & Key decryption | $O(L_{string} \cdot \log D)$ | $O(L_{string})$ | Computes $c^d \pmod n$ for each cipher integer. |

---

## Sample Execution Output (CLI & GUI API)

### Example Input
* **Plaintext**: `HELLO WORLD`
* **Playfair Key**: `SECURITY`
* **Hill Matrix**: `[[3,3],[2,5]]`

### Execution Trace & Timings

```text
=========================
THREE-LAYER CIPHER SYSTEM
=========================
1. Encrypt Message
2. Decrypt Message
3. View RSA Keys
4. Exit
Select an option (1-4): 1

--- ENCRYPTION LAYER ---
Enter Plaintext: HELLO WORLD
Enter Playfair Keyword (default: SECURITY): SECURITY
Enter 2x2 Hill Matrix as 4 space-separated integers (default: 3 3 2 5): 3 3 2 5

--- ENCRYPTION RESULT ---
Playfair Ciphertext: FUOQNXPUQL
Final Ciphertext (Hill Output): XGMEELBADJ
RSA Encrypted Playfair Key: [39097, 30379, 36015, 30045, 14934, 11488, 38167, 3550]
RSA Encrypted Hill Key: [32057, 32057, 12690, 31920]

--- PERFORMANCE ANALYSIS ---
Playfair Encryption Time: 0.045 ms
Hill Encryption Time: 0.052 ms
RSA Key Encryption Time: 0.112 ms
Total Encryption Time: 0.209 ms
```
