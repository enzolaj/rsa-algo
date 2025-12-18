# RSA Algorithm Demonstrations

This project is an **interactive exploration** of RSA cryptography, prime number generation, and the mathematical foundations that make modern encryption secure.

You can:
- **Generate** RSA key pairs and encrypt/decrypt images to see the math in action
- **Generate** cryptographic primes using true randomness from your webcam
- **Attempt** to break RSA by brute force to understand why it's secure

---

## Installation

```bash
pip install opencv-python pillow
```

**Dependencies:**
- `opencv-python` - Webcam access for true random prime generation
- `pillow` (PIL) - Image processing for encryption visualization
- `tkinter` - GUI framework (usually included with Python)

---

## 1. RSA Image Encryption Visualizer (`rsa_demo.py`)

**Concept:**  
A visual demonstration of RSA encryption that shows how mathematical operations transform data. You can watch plaintext images become encrypted ciphertext and then decrypt back to the original.

---

### How RSA Works

RSA is built on **modular arithmetic** and the difficulty of **factoring large numbers**.

**Key Generation:**
1. Generate two large primes: `p` and `q` (each ~keysize/2 bits)
2. Compute the modulus: `n = p * q`
3. Compute Euler's totient: `φ(n) = (p-1) * (q-1)`
4. Choose public exponent `e` such that `gcd(e, φ(n)) = 1` (usually 65537)
5. Compute private exponent `d` such that `e * d ≡ 1 (mod φ(n))`

**Encryption:**  
For a message block `M`, compute: `C = M^e mod n`

**Decryption:**  
For ciphertext `C`, compute: `M = C^d mod n`

**Why This Works:**
Euler's Theorem states: if `gcd(a, n) = 1`, then `a^φ(n) ≡ 1 (mod n)`

Since `e * d ≡ 1 (mod φ(n))`, we have `e * d = 1 + k * φ(n)` for some `k`.

Therefore:
```
(M^e)^d = M^(ed) = M^(1 + k*φ(n)) = M * (M^φ(n))^k ≡ M * 1^k ≡ M (mod n)
```

This proves decryption correctly recovers the original message.

---

### The Algorithms

#### Euclidean Algorithm (GCD)

Computes the greatest common divisor efficiently using the property:
```
gcd(a, b) = gcd(b, a mod b)
```

**How it works:**
- Repeatedly replace `(a, b)` with `(b, a mod b)` until `b = 0`
- When `b = 0`, `a` contains the GCD
- Time complexity: `O(log(min(a, b)))` - extremely fast!

#### Miller-Rabin Primality Test

A probabilistic test that determines if a number is likely prime.

**How it works:**
1. Write `n-1 = 2^s * d` where `d` is odd
2. For `k` iterations (here `k=5`):
   - Pick random base `a` in `[2, n-2]`
   - Compute `x = a^d mod n`
   - If `x = 1` or `x = n-1`, continue (might be prime)
   - Square `x` up to `s-1` times, checking for `x = n-1`
   - If never found, return `False` (definitely composite)
3. Return `True` (likely prime)

**Why it works:**
If `n` is prime, then by Fermat's Little Theorem: `a^(n-1) ≡ 1 (mod n)`

Since `n-1 = 2^s * d`, we check the sequence `a^d, a^(2d), a^(4d), ..., a^(2^s * d)`.

For prime `n`, at least one of these must be `±1 mod n`. If none are, `n` is composite.

**Error rate:** With 5 iterations, false positive rate ≤ `(1/4)^5 = 1/1024 ≈ 0.098%`

#### Modular Exponentiation (Square-and-Multiply)

Efficiently computes `M^e mod n` using binary representation of `e`.

**How it works:**
1. Write `e` in binary: `e = e_k * 2^k + e_(k-1) * 2^(k-1) + ... + e_0`
2. Start with `result = 1`
3. For each bit of `e` (most significant to least):
   - Square: `result = result^2 mod n`
   - If bit is 1, multiply: `result = result * M mod n`

**Time complexity:** `O(log e)` multiplications instead of `O(e)` - huge improvement!

**Example:** Compute `5^13 mod 7`
- `13` in binary: `1101`
- `result = 1`
- Bit 1: `result = 1^2 * 5 = 5 mod 7`
- Bit 1: `result = 5^2 * 5 = 6 mod 7`
- Bit 0: `result = 6^2 = 1 mod 7`
- Bit 1: `result = 1^2 * 5 = 5 mod 7`
- Result: `5^13 ≡ 5 mod 7`

#### PKCS#1 v1.5 Padding

Prevents attacks on "textbook RSA" by adding structure to messages.

**Format:** `00 || 02 || PS || 00 || message`

Where `PS` is a padding string of non-zero random bytes (at least 8 bytes).

**Why padding is needed:**
- **Deterministic encryption:** Without padding, same plaintext → same ciphertext
- **Small message attacks:** If `M < n^(1/e)`, then `M^e < n`, so attacker can compute `M = C^(1/e)` directly
- **Malleability:** Allows attackers to modify ciphertexts predictably

---

### Details

- **Block cipher mode:** RSA encrypts fixed-size blocks. Images are split into blocks based on key size (with or without padding)
- **Visual representation:** Encrypted data appears as random noise when visualized as an image
- **Real-time visualization:** Watch data transform through each stage: plaintext → padded → encrypted → decrypted → restored

---

### Takeaways

- **RSA security** relies on the difficulty of factoring `n = p * q`. If you can factor `n`, you can compute `φ(n)` and break the encryption.
- **Modular arithmetic** makes RSA work: operations wrap around the modulus `n`, creating a one-way function.
- **Padding is essential:** "Textbook RSA" (encrypting directly) is vulnerable; padding schemes like PKCS#1 v1.5 add necessary security.
- **Efficient algorithms matter:** Square-and-multiply makes encryption/decryption practical even for large exponents like 65537.

---

## 2. Webcam-Based Prime Generator (`webcam_prime_gen.py`)

**Concept:**  
Generate cryptographically secure prime numbers using **true randomness** extracted from your webcam. This demonstrates how physical entropy sources (like Cloudflare's lava lamps) can provide true random numbers for cryptography.

---

### True Random vs Pseudorandom

**Pseudorandom Number Generators (PRNGs):**
- Deterministic algorithms that produce sequences that *look* random
- Given the same seed, produce the same sequence
- Fast but predictable if you know the algorithm and seed

**True Random Number Generators (TRNGs):**
- Use physical phenomena (quantum noise, thermal noise, sensor variations)
- Each number is genuinely unpredictable
- Essential for cryptographic keys - if keys are predictable, encryption is broken

**The Problem:**  
Most programming languages only provide PRNGs. For cryptography, we need true randomness.

**The Solution:**  
Extract entropy from physical sources (webcam sensor noise, lighting variations, movement).

---

### How It Works

#### Entropy Extraction

**Algorithm:**
1. Capture a frame from webcam (numpy array of pixel values)
2. Convert frame to raw bytes
3. Compute SHA-256 hash of the bytes
4. Return hash digest as entropy bytes

**Why SHA-256?**
- **Uniform distribution:** Raw pixel data may have biases (e.g., more dark pixels in low light). Hashing ensures uniform distribution.
- **Compression:** A frame might be 640×480×3 = 921,600 bytes, but we only need a few bytes. SHA-256 compresses to 32 bytes while preserving entropy.
- **Avalanche effect:** Small changes in input cause large, unpredictable changes in output, amplifying entropy from tiny variations.

**Entropy Sources:**
- Quantum noise in the image sensor
- Thermal noise in electronic components
- Variations in lighting, movement, and environment
- Timing variations in frame capture

Even if the scene appears static, microscopic sensor variations provide sufficient entropy.

#### Direct Entropy Usage (No PRNG!)

**Key Innovation:**  
Instead of seeding a PRNG with entropy (which defeats the purpose), we use entropy bytes **directly** to construct candidate numbers.

**Algorithm:**
1. Extract entropy bytes from webcam frame (SHA-256 hash)
2. Combine with attempt counter and timestamp bytes (adds more entropy)
3. Take enough bytes to cover the target bit size
4. Convert bytes directly to integer (true random, not PRNG!)
5. Mask to exactly `keysize` bits
6. Set highest bit (ensure exactly `keysize` bits)
7. Set lowest bit (ensure odd - primes > 2 are always odd)
8. Test for primality using Miller-Rabin

**Why this matters:**
- Each candidate is generated from **true randomness**, not a deterministic PRNG sequence
- Even if an attacker knows the algorithm, they can't predict the next candidate
- This is how real-world cryptographic systems work (like Cloudflare's lava lamps)

---

### Generation Modes

#### Batch Mode (`generate_prime_from_webcam`)
- Accumulates entropy from multiple frames (every 10 frames)
- Combines entropy pool before generating candidate
- More entropy per candidate, but slower

#### Continuous Mode (`generate_prime_from_webcam_continuous`)
- Uses each frame immediately
- Combines frame entropy with attempt counter and timestamp
- Faster candidate generation, still uses true randomness

---

### Details

- **Like Cloudflare's lava lamps:** They use physical entropy (lava lamp patterns) to generate true random numbers. We use webcam sensor noise - same concept!
- **SHA-256 as entropy extractor:** Even if pixel data has patterns, the hash output is uniformly distributed
- **No PRNG dependency:** The entire process uses true randomness - no pseudorandom number generators involved
- **Bit manipulation:** Setting the highest bit ensures the number is exactly `keysize` bits; setting the lowest bit ensures it's odd (required for primes > 2)

---

### Takeaways

- **True randomness is essential** for cryptographic keys. PRNGs are predictable; TRNGs are not.
- **Physical entropy sources** (webcam sensors, lava lamps, radioactive decay) provide true randomness that algorithms cannot.
- **Hashing amplifies entropy:** Even small variations in physical sensors become uniform random bytes through SHA-256.
- **Direct entropy usage** is more secure than seeding PRNGs - each number comes directly from physical randomness.

---

## 3. RSA Brute Force Challenge (`cracking_demo.py`)

**Concept:**  
Attempt to break RSA encryption by factoring the public modulus using the simplest possible attack: **trial division**. This demonstrates why RSA with large keys is computationally secure.

---

### The Factorization Problem

**RSA Security Assumption:**  
Factoring large composite numbers is computationally infeasible.

Given the public modulus `n = p * q` (where `p` and `q` are large primes), an attacker who can factor `n` can:
1. Compute `φ(n) = (p-1) * (q-1)`
2. Compute the private exponent `d = e^(-1) mod φ(n)`
3. Decrypt any message encrypted with the public key

**The Challenge:**  
For large `n` (e.g., 2048 bits), finding `p` and `q` is believed to be computationally infeasible.

---

### Trial Division Algorithm

**The Simplest Factorization Method:**

**How it works:**
1. Start with `checker = 3` (first odd number > 1)
2. For each odd number `checker`:
   - Test if `n mod checker == 0`
   - If yes, `checker` is a factor! Compute `q = n / checker` and we're done
   - If no, increment `checker` by 2 and continue
3. Stop when time limit reached or factor found

**Why only test odd numbers?**
Since `n = p * q` where `p` and `q` are large primes (both odd), `n` is odd.
An odd number cannot be divisible by an even number, so we skip all evens.
This doubles our speed: we test `3, 5, 7, 9, ...` instead of `2, 3, 4, 5, ...`

**Why only test up to √n?**
If `n = p * q` and `p ≤ q`, then:
```
p * q = n
p^2 ≤ p * q = n  (multiplying both sides by p, since p ≤ q)
p ≤ √n
```

Therefore, the smaller factor `p` must be ≤ √n.
If we test all numbers up to √n and find no factor, then `n` must be prime.
Since we know `n = p * q` is composite, we're guaranteed to find a factor before √n.

**Time Complexity:** `O(√n) = O(2^(key_bits/2))` - **exponential!**

---

### The Exponential Explosion

**Why RSA is Secure:**

For a `key_bits`-bit key, we have `n ≈ 2^key_bits`, so `√n ≈ 2^(key_bits/2)`.

**Example calculations:**
- **96 bits:** `√n ≈ 2^48`, so we test ~`2^47` numbers
- **2048 bits:** `√n ≈ 2^1024`, so we test ~`2^1023` numbers

**Time estimates:**
If we test at rate `R` numbers/second, and the smaller factor is `p`:
- Expected time = `p / (2R)` seconds (we test half the numbers up to `p`)

**For 2048-bit key with R = 1,000,000 tests/second:**
- `p ≈ 2^1024`
- Time ≈ `2^1023 / 1,000,000` seconds ≈ `10^300` years
- This is far longer than the age of the universe (~`10^10` years)!

---

### Statistics and Estimates

The program tracks:
- **Numbers checked:** Total divisibility tests performed
- **Speed:** Numbers tested per second
- **Percentage searched:** `(last_checked / √n) * 100%`
- **Estimated time to complete:** `(remaining_numbers / speed)` seconds

**For large keys, the percentage is tiny:**
- After testing 1 million numbers/second for 1 year: ~`3.15 * 10^13` numbers
- For 2048-bit key: `√n ≈ 2^1024`
- Percentage ≈ `3.15*10^13 / 2^1024 ≈ 10^-295%` - essentially zero!

---

### Details

- **Exponential growth:** Doubling the key size doesn't double the difficulty - it squares it! This is why 2048-bit keys are secure even as computers get faster.
- **Why quantum computers matter:** Shor's algorithm can factor in polynomial time on a quantum computer, which would break RSA. But we're not there yet!
- **Better algorithms exist:** Trial division is the worst-case scenario. Real attackers use:
  - Pollard's rho algorithm
  - Quadratic sieve
  - General number field sieve (GNFS)
  
  But even these are exponential for large keys.

---

### Takeaways

- **Exponential security:** RSA security grows exponentially with key size. A 2048-bit key isn't twice as secure as a 1024-bit key - it's `2^1024` times more secure!
- **Computational infeasibility:** For sufficiently large keys, factoring is not just hard - it's computationally infeasible with current technology, even with the world's fastest computers.
- **Why key size matters:** Small keys (like 96 bits for demos) can be factored quickly. Real-world keys (2048+ bits) would take longer than the universe has existed to factor.
- **The factorization problem** is the foundation of RSA security. If someone finds a fast factoring algorithm (or builds a large quantum computer), RSA becomes insecure.

---

## Running the Project

### RSA Image Encryption Visualizer
```bash
python rsa_demo.py
```

### Webcam Prime Generator
```bash
# Generate a 128-bit prime (default)
python webcam_prime_gen.py

```

### RSA Brute Force Challenge
```bash
python cracking_demo.py
```

Edit the constants at the bottom of `cracking_demo.py` to change key size and duration:
```python
KEY_SIZE = 96   # Key size in bits (96 for demo, 2048 for real-world)
DURATION = 60   # How long to run the attack (seconds)
```

---

## Project Structure

```
rsa-algo/
├── rsa_demo.py          # RSA encryption GUI application
├── webcam_prime_gen.py  # Webcam-based true random prime generator
├── cracking_demo.py     # Brute force factorization demonstration
└── README.md            # This file
```

---