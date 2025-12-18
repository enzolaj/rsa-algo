import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from PIL import Image, ImageTk
import random
import threading
import time
import os

# --- RSA & Padding Logic ---

def gcd(a, b):
    """
    Computes the Greatest Common Divisor (GCD) of two integers using the
    Euclidean Algorithm.
    
    Algorithm Steps:
    1. While b ≠ 0:
       - Replace (a, b) with (b, a mod b)
    2. When b = 0, return a (which is the GCD)
    
    Args:
        a: First integer
        b: Second integer
    
    Returns:
        The greatest common divisor of a and b
    """
    while b != 0:
        # Repeatedly replace (a, b) with (b, a mod b) until b becomes 0
        # When b = 0, a contains the GCD
        a, b = b, a % b
    return a

def is_prime(num):
    """
    Determines if a number is prime using the Miller-Rabin primality test.
    
    Algorithm Steps:
    1. Write n-1 = 2^s * d (where d is odd)
    2. For k iterations (here k=5):
       a. Pick a random base a in [2, n-2]
       b. Compute x = a^d mod n
       c. If x = 1 or x = n-1, continue to next iteration
       d. For r = 0 to s-2:
          - Square x: x = x^2 mod n
          - If x = n-1, break
       e. If we never found x = n-1, return False (composite)
    3. Return True (likely prime)
    
    Args:
        num: The number to test for primality
    
    Returns:
        True if num is likely prime, False if num is definitely composite
    """
    # Handle trivial cases
    if num == 2: return True  # 2 is the only even prime
    if num < 2 or num % 2 == 0: return False  # Numbers < 2 or even (except 2) are composite
    
    # Step 1: Factor out powers of 2 from num-1
    # We want to write: num - 1 = 2^s * d, where d is odd
    d = num - 1  # Start with num-1
    s = 0        # Count how many times we divide by 2
    while d % 2 == 0:
        d //= 2  # Divide d by 2
        s += 1   # Increment the power of 2
    # After this loop: num - 1 = 2^s * d, where d is odd
    
    # Step 2: Perform k=5 iterations of the Miller-Rabin test
    for _ in range(5):
        # Pick a random base a in the range [2, num-2]
        # We exclude 1 and num-1 because they don't provide useful information
        a = random.randrange(2, num - 1)
        
        # Compute x = a^d mod num
        # This is the first value in our sequence: a^d, a^(2d), a^(4d), ..., a^(2^(s-1)*d)
        x = pow(a, d, num)
        
        # Check condition 1: If x ≡ 1 (mod num), then num might be prime
        # Check condition 2 (preliminary): If x ≡ -1 (mod num), then num might be prime
        # (We check -1 as num-1 since we're working modulo num)
        if x == 1 or x == num - 1:
            continue  # This iteration suggests num might be prime, try another base
        
        # Step 3: Check the sequence a^(2d), a^(4d), ..., a^(2^(s-1)*d)
        # We've already computed a^d, so we square it s-1 times
        for _ in range(s - 1):
            x = pow(x, 2, num)  # Square x: x = x^2 mod num
            # If we find x ≡ -1 (mod num), then condition 2 is satisfied
            if x == num - 1:
                break  # This iteration suggests num might be prime
        else:
            # If we never found x ≡ -1, and x ≠ 1 initially, then num is definitely composite
            # The 'else' clause executes if the for loop completes without breaking
            return False
    
    # If all k iterations passed (didn't prove compositeness), num is likely prime
    return True

def generate_large_prime(size):
    """
    Generates a large prime number of 'size' bits.
    
    Algorithm Steps:
    1. Generate a random number with 'size' bits
    2. Set the highest bit to ensure exactly 'size' bits: num |= (1 << (size - 1))
    3. Set the lowest bit to ensure odd: num |= 1
    4. Test if prime using is_prime()
    5. If prime, return it; otherwise, repeat from step 1
    
    Args:
        size: Target bit length for the prime number
    
    Returns:
        A prime number of exactly 'size' bits
    """
    while True:
        # Generate a random number with 'size' bits
        num = random.getrandbits(size)
        
        # Ensure the number is exactly 'size' bits and odd:
        # - Set the highest bit (bit size-1) to ensure it's exactly 'size' bits
        # - Set the lowest bit (bit 0) to ensure it's odd
        # Bitwise OR: num |= mask sets all bits in num that are set in mask
        num |= (1 << (size - 1)) | 1  # (1 << (size-1)) sets high bit, | 1 sets low bit
        
        # Test if this candidate is prime using Miller-Rabin
        if is_prime(num):
            return num
        # If not prime, loop continues and generates a new candidate

def generate_keypair(keysize):
    """
    Generates a public/private key pair using standard RSA math.
    
    Key Generation Steps:
    ---------------------
    1. Generate two large distinct primes p and q (each approximately keysize/2 bits)
    2. Compute n = p * q (the modulus, public part of both keys)
    3. Compute φ(n) = (p-1)*(q-1) (Euler's totient function)
    4. Choose public exponent e such that 1 < e < φ(n) and gcd(e, φ(n)) = 1
    5. Compute private exponent d such that e * d ≡ 1 (mod φ(n))
    
    
    Args:
        keysize: Target bit length for the RSA modulus n (e.g., 256, 512, 1024)
                Each prime p and q will be approximately keysize/2 bits.
    
    Returns:
        Tuple of ((e, n), (d, n)) where:
        - (e, n) is the public key
        - (d, n) is the private key
    """
    # ============================================================
    # RSA KEY GENERATION MAIN ALGORITHM
    # ============================================================
    
    # Step 1: Generate two large distinct primes
    # Each prime is approximately keysize/2 bits, so their product n = p * q
    # will be approximately keysize bits
    p = generate_large_prime(keysize // 2)
    q = generate_large_prime(keysize // 2)
    
    # Ensure p and q are distinct (extremely unlikely to be equal, but good practice)
    while p == q:
        q = generate_large_prime(keysize // 2)
    
    # Step 2: Compute the RSA modulus n = p * q
    # This is the public modulus used in both public and private keys
    # The security of RSA relies on the difficulty of factoring n to recover p and q
    n = p * q
    
    # Step 3: Compute Euler's totient function φ(n) = (p-1)(q-1)
    # Euler's totient function counts the numbers in [1, n-1] that are coprime to n
    # For n = p * q where p and q are prime: φ(n) = φ(p) * φ(q) = (p-1)*(q-1)
    # This is because:
    # - φ(p) = p-1 (all numbers 1 to p-1 are coprime to prime p)
    # - φ(q) = q-1 (all numbers 1 to q-1 are coprime to prime q)
    # - Since p and q are distinct primes, φ(pq) = φ(p) * φ(q) = (p-1)*(q-1)
    phi = (p - 1) * (q - 1)
    
    # Step 4: Choose the public exponent e
    # Common choices: 3, 17, 65537 (2^16 + 1)
    # We use 65537 because:
    # - It's prime, so gcd(e, φ(n)) = 1 is likely
    # - It has only two 1-bits in binary (10000000000000001), making modular
    #   exponentiation efficient using square-and-multiply
    # - It's large enough to avoid some attacks (unlike e=3)
    e = 65537
    
    # Check if gcd(e, φ(n)) = 1 (required for e to have a modular inverse)
    # If gcd(e, φ(n)) ≠ 1, then e and φ(n) share a common factor, meaning
    # there's no integer d such that e * d ≡ 1 (mod φ(n))
    g = gcd(e, phi)
    
    # If e and φ(n) are not coprime, choose a new random e
    # This is extremely rare when e = 65537, but we handle it for correctness
    while g != 1:
        # Choose a random e in [1, φ(n)-1] that is coprime to φ(n)
        e = random.randrange(1, phi)
        g = gcd(e, phi)
    
    # Step 5: Compute the private exponent d such that e * d ≡ 1 (mod φ(n))
    # This is the modular multiplicative inverse of e modulo φ(n)
    # 
    # Modular Inverse:
    # ----------------
    # The modular inverse d of e modulo φ(n) satisfies: e * d ≡ 1 (mod φ(n))
    # This means: e * d = 1 + k * φ(n) for some integer k
    # 
    # We can compute d using the Extended Euclidean Algorithm, but Python's
    # pow(e, -1, phi) does this efficiently using the same algorithm.
    # 
    # Extended Euclidean Algorithm:
    # -----------------------------
    # While computing gcd(e, φ(n)), we can find integers x, y such that:
    # e * x + φ(n) * y = gcd(e, φ(n)) = 1
    # 
    # Taking this modulo φ(n): e * x ≡ 1 (mod φ(n))
    # So x is the modular inverse of e modulo φ(n), i.e., d = x
    # 
    # The pow(e, -1, phi) function computes this efficiently.
    d = pow(e, -1, phi)
    
    # Return the key pair:
    # - Public key: (e, n) - can be shared publicly, used for encryption
    # - Private key: (d, n) - must be kept secret, used for decryption
    return ((e, n), (d, n))

def pkcs1_v1_5_pad(message, target_length):
    """
    Applies PKCS#1 v1.5 padding to a message for RSA encryption.
    
    Padding Format: 00 || 02 || PS || 00 || message
    Where PS is a padding string of non-zero random bytes.
    
    Algorithm Steps:
    1. Check message length ≤ target_length - 11 (need at least 8 bytes for PS)
    2. Calculate padding length: pad_len = target_length - len(message) - 3
    3. Generate pad_len non-zero random bytes for PS
    4. Construct: 0x00 + 0x02 + PS + 0x00 + message
    
    Args:
        message: The plaintext message to pad (bytes)
        target_length: The desired total length after padding (typically key_size // 8)
    
    Returns:
        Padded message as bytes
    
    Raises:
        ValueError: If message is too long to fit with required padding
    """
    # Check that the message is not too long
    # We need at least 11 bytes for padding: 1 (0x00) + 1 (0x02) + 8 (min PS) + 1 (0x00 separator)
    if len(message) > target_length - 11:
        raise ValueError("Message too long for RSA key size with padding")
    
    # Calculate the length of the padding string PS
    # Total structure: [0x00] [0x02] [PS] [0x00] [message]
    # So: target_length = 1 + 1 + len(PS) + 1 + len(message)
    # Therefore: len(PS) = target_length - len(message) - 3
    pad_len = target_length - len(message) - 3
    
    # Generate the padding string PS
    # PS must consist of at least 8 non-zero random bytes
    ps = bytearray()
    while len(ps) < pad_len:
        # Generate a random byte
        b = os.urandom(1)
        # PKCS#1 v1.5 requires all padding bytes to be non-zero
        # This ensures the padding is unpredictable and prevents certain attacks
        if b != b'\x00':
            ps.extend(b)
    
    # Construct the padded message according to the format:
    # 00 || 02 || PS || 00 || D
    return b'\x00\x02' + bytes(ps) + b'\x00' + message

def pkcs1_v1_5_unpad(padded_message):
    """
    Removes PKCS#1 v1.5 padding from a decrypted message.
    
    Algorithm Steps:
    1. Check minimum length (at least 11 bytes)
    2. Verify format starts with 0x00 0x02
    3. Find first 0x00 byte after 0x02 (separator)
    4. Extract everything after separator as original message
    
    Args:
        padded_message: The decrypted padded message (bytes)
    
    Returns:
        The original unpadded message (bytes), or empty bytes if parsing fails
    """
    try:
        # Padded format: 00 || 02 || PS || 00 || D
        # Minimum valid length: 1 + 1 + 8 + 1 + 1 = 12 bytes
        # But we check for 11 to be slightly more lenient
        if len(padded_message) < 11:
            return b""
        
        # Check if it starts with the expected format: 00 02
        # 0x00 ensures the number is less than the modulus
        # 0x02 indicates this is encryption padding (vs 0x01 for signature padding)
        if padded_message[0] == 0x00 and padded_message[1] == 0x02:
            # Find the 00 separator byte that marks the end of the padding string PS
            # The separator appears after: [0x00] [0x02] [PS...]
            # We search from index 2 onwards (after the 0x00 0x02 header)
            for i in range(2, len(padded_message)):
                if padded_message[i] == 0x00:
                    # Found the separator! Everything after this is the original message
                    return padded_message[i+1:]
        
        # Fallback: search for first 00 byte after position 2
        # This handles cases where the format might be slightly malformed
        sep_idx = padded_message.find(b'\x00', 2)
        if sep_idx != -1:
            return padded_message[sep_idx+1:]
        
        # If we can't find a valid separator, return empty bytes
        return b""
    except Exception as e:
        print(f"Unpad error: {e}")
        return b""

# --- Application GUI ---

class RSAImageApp:
    def __init__(self, root):
        self.root = root
        self.root.title("RSA Image Encryption Pipeline Visualizer")
        self.root.geometry("1700x950")
        self.root.configure(bg="#0a0e27")

        self.public_key = None
        self.private_key = None
        self.original_image = None
        self.encrypted_ints = []
        self.block_size = 0
        self.key_size_bits = 256
        self.use_padding_var = tk.BooleanVar(value=True)
        
        self.setup_ui()

    def setup_ui(self):
        # Styling
        style = ttk.Style()
        style.theme_use('clam')
        style.configure("TFrame", background="#0a0e27")
        style.configure("TLabel", background="#0a0e27", foreground="#e2e8f0", font=("Segoe UI", 10))
        style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"), padding=8)
        style.configure("TCheckbutton", background="#1a1f3a", foreground="#e2e8f0", font=("Segoe UI", 10))
        
        # --- HEADER ---
        header_frame = tk.Frame(self.root, bg="#0a0e27")
        header_frame.pack(fill="x", pady=15)
        
        title = tk.Label(
            header_frame, 
            text="RSA Encryption Pipeline Visualizer",
            font=("Segoe UI", 26, "bold"), 
            bg="#0a0e27", 
            fg="#60a5fa"
        )
        title.pack()
        
        subtitle = tk.Label(
            header_frame, 
            text="Watch data flow through the complete encryption/decryption process",
            font=("Segoe UI", 11), 
            bg="#0a0e27", 
            fg="#94a3b8"
        )
        subtitle.pack(pady=5)

        # --- CONTROLS ---
        controls_frame = tk.Frame(self.root, bg="#1a1f3a", bd=0, highlightthickness=1, highlightbackground="#2d3548")
        controls_frame.pack(fill="x", padx=20, pady=10, ipady=10)
        
        # 1. Key Generation Section
        key_frame = tk.Frame(controls_frame, bg="#1a1f3a")
        key_frame.pack(side="left", padx=15)
        
        tk.Label(
            key_frame, 
            text="Setup", 
            font=("Segoe UI", 12, "bold"), 
            bg="#1a1f3a", 
            fg="#fbbf24"
        ).pack(anchor="w", pady=(0, 5))
        
        kf_inner = tk.Frame(key_frame, bg="#1a1f3a")
        kf_inner.pack(anchor="w")
        
        tk.Label(kf_inner, text="Key Size:", bg="#1a1f3a", fg="#cbd5e1", font=("Segoe UI", 9)).pack(side="left", padx=(0, 5))
        self.keysize_var = tk.StringVar(value="256")
        key_combo = ttk.Combobox(kf_inner, textvariable=self.keysize_var, values=["128", "256", "512", "1024"], width=7, state="readonly")
        key_combo.pack(side="left", padx=5)
        
        self.btn_gen = tk.Button(
            kf_inner, 
            text="Generate Keys", 
            command=self.run_keygen,
            bg="#3b82f6",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=15,
            pady=6,
            cursor="hand2"
        )
        self.btn_gen.pack(side="left", padx=10)

        # 2. Actions Section
        img_frame = tk.Frame(controls_frame, bg="#1a1f3a")
        img_frame.pack(side="left", padx=15)
        
        tk.Label(
            img_frame, 
            text="Actions", 
            font=("Segoe UI", 12, "bold"), 
            bg="#1a1f3a", 
            fg="#60a5fa"
        ).pack(anchor="w", pady=(0, 5))
        
        if_inner = tk.Frame(img_frame, bg="#1a1f3a")
        if_inner.pack(anchor="w")
        
        self.btn_load = tk.Button(
            if_inner, 
            text="📁 Load Image", 
            command=self.load_image,
            bg="#6366f1",
            fg="white",
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=6,
            relief="flat",
            cursor="hand2"
        )
        self.btn_load.pack(side="left", padx=5)
        
        self.chk_padding = ttk.Checkbutton(
            if_inner, 
            text="Use PKCS#1 Padding", 
            variable=self.use_padding_var,
            command=self.update_block_size_info
        )
        self.chk_padding.pack(side="left", padx=15)
        
        self.btn_encrypt = tk.Button(
            if_inner, 
            text="Encrypt", 
            command=self.run_encrypt,
            bg="#ef4444",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            padx=15,
            pady=6,
            relief="flat",
            state="disabled",
            cursor="hand2"
        )
        self.btn_encrypt.pack(side="left", padx=5)
        
        self.btn_decrypt = tk.Button(
            if_inner, 
            text="Decrypt", 
            command=self.run_decrypt,
            bg="#10b981",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            padx=15,
            pady=6,
            relief="flat",
            state="disabled",
            cursor="hand2"
        )
        self.btn_decrypt.pack(side="left", padx=5)

        # 3. Key Display Section
        key_display_frame = tk.Frame(controls_frame, bg="#1a1f3a")
        key_display_frame.pack(side="left", padx=20, fill="y")

        tk.Label(
            key_display_frame, 
            text="Key Details", 
            font=("Segoe UI", 12, "bold"), 
            bg="#1a1f3a", 
            fg="#a78bfa"
        ).pack(anchor="w", pady=(0, 5))

        k_grid = tk.Frame(key_display_frame, bg="#1a1f3a")
        k_grid.pack(anchor="w")

        # Row 0: Public Key
        tk.Label(k_grid, text="Public (e, n):", bg="#1a1f3a", fg="#94a3b8", font=("Consolas", 9)).grid(row=0, column=0, sticky="w")
        self.txt_pub_key = tk.Entry(k_grid, bg="#0f172a", fg="#e2e8f0", font=("Consolas", 9), width=25, relief="flat", readonlybackground="#0f172a")
        self.txt_pub_key.grid(row=0, column=1, padx=5, pady=2)
        
        # Row 1: Private Key
        tk.Label(k_grid, text="Private (d):", bg="#1a1f3a", fg="#94a3b8", font=("Consolas", 9)).grid(row=1, column=0, sticky="w")
        self.txt_priv_key = tk.Entry(k_grid, bg="#0f172a", fg="#e2e8f0", font=("Consolas", 9), width=25, relief="flat", readonlybackground="#0f172a")
        self.txt_priv_key.grid(row=1, column=1, padx=5, pady=2)

        # 4. Status
        status_frame = tk.Frame(controls_frame, bg="#1a1f3a")
        status_frame.pack(side="right", padx=15)
        
        tk.Label(status_frame, text="Status:", bg="#1a1f3a", fg="#94a3b8", font=("Segoe UI", 9)).pack(anchor="w")
        self.status_var = tk.StringVar(value="Ready to begin...")
        tk.Label(
            status_frame, 
            textvariable=self.status_var,
            bg="#1a1f3a", 
            fg="#fbbf24",
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w")

        # --- PIPELINE VISUALIZATION ---
        pipeline_container = tk.Frame(self.root, bg="#0a0e27")
        pipeline_container.pack(fill="both", expand=True, padx=20, pady=10)
        
        # Create 5-column grid
        for i in range(5):
            pipeline_container.columnconfigure(i, weight=1)
        pipeline_container.rowconfigure(0, weight=1)

        # Column definitions with icons and colors
        columns = [
            ("Input\nPlaintext", "#3b82f6", True),
            ("Padded\nData", "#f59e0b", False),
            ("Encrypted\nCiphertext", "#ef4444", True),
            ("Decrypted\n(Padded)", "#f59e0b", False),
            ("Output\nRestored", "#10b981", True)
        ]
        
        self.txt_plain = self.create_column(pipeline_container, *columns[0], 0, 0)
        self.lbl_orig = self.txt_plain['img_lbl']
        
        self.txt_padded = self.create_column(pipeline_container, *columns[1], 0, 1)
        
        self.txt_cipher = self.create_column(pipeline_container, *columns[2], 0, 2)
        self.lbl_enc = self.txt_cipher['img_lbl']
        
        self.txt_dec_padded = self.create_column(pipeline_container, *columns[3], 0, 3)
        
        self.txt_final = self.create_column(pipeline_container, *columns[4], 0, 4)
        self.lbl_dec = self.txt_final['img_lbl']
        
        # Progress Bar
        progress_frame = tk.Frame(self.root, bg="#0a0e27")
        progress_frame.pack(fill="x", padx=20, pady=(0, 10))
        
        self.progress = ttk.Progressbar(progress_frame, mode='determinate', length=400)
        self.progress.pack(fill="x")

    def create_column(self, parent, title, color, show_image, r, c):
        """Create a styled column for the pipeline"""
        frame = tk.Frame(
            parent, 
            bg="#131829",
            bd=0,
            highlightthickness=2,
            highlightbackground=color
        )
        frame.grid(row=r, column=c, sticky="nsew", padx=5, pady=5)
        
        # Title
        title_label = tk.Label(
            frame,
            text=title,
            bg="#131829",
            fg=color,
            font=("Segoe UI", 11, "bold"),
            justify="center"
        )
        title_label.pack(pady=10)
        
        # Image display area
        lbl_img = None
        if show_image:
            img_container = tk.Frame(
                frame,
                bg="#0a0e27",
                height=120,
                bd=2,
                relief="sunken",
                highlightthickness=1,
                highlightbackground=color
            )
            img_container.pack(fill="x", padx=10, pady=5)
            img_container.pack_propagate(False)
            
            lbl_img = tk.Label(
                img_container,
                bg="#0a0e27",
                text="No Image",
                fg="#64748b",
                font=("Segoe UI", 9)
            )
            lbl_img.pack(expand=True, fill="both")
        else:
            # Spacer for non-image columns
            tk.Frame(frame, bg="#131829", height=130).pack()

        # Data label
        tk.Label(
            frame,
            text="Data Values",
            bg="#131829",
            fg="#94a3b8",
            font=("Segoe UI", 9, "bold")
        ).pack(anchor="w", padx=10, pady=(5, 2))
        
        # Text area with scrollbar
        txt_frame = tk.Frame(frame, bg="#0a0e27")
        txt_frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        
        scrollbar = tk.Scrollbar(txt_frame)
        scrollbar.pack(side="right", fill="y")
        
        # Added x-scrollbar for long hex strings
        x_scrollbar = tk.Scrollbar(txt_frame, orient="horizontal")
        x_scrollbar.pack(side="bottom", fill="x")
        
        txt_box = tk.Text(
            txt_frame,
            height=12,
            bg="#000000",
            fg=color,
            font=("Consolas", 8),
            bd=0,
            yscrollcommand=scrollbar.set,
            xscrollcommand=x_scrollbar.set,
            wrap="none" # Changed to none so long hex strings don't wrap messily
        )
        txt_box.pack(side="left", fill="both", expand=True)
        
        scrollbar.config(command=txt_box.yview)
        x_scrollbar.config(command=txt_box.xview)
        
        txt_box.insert("1.0", "Waiting for data...")
        txt_box.config(state="disabled")
        
        return {'frame': frame, 'img_lbl': lbl_img, 'txt_box': txt_box['txt_box'] if isinstance(txt_box, dict) else txt_box}

    def set_text(self, text_widget, content):
        text_widget.config(state="normal")
        text_widget.delete("1.0", tk.END)
        text_widget.insert("1.0", content)
        text_widget.config(state="disabled")

    def update_block_size_info(self):
        if not self.public_key: return
        key_byte_len = self.key_size_bits // 8
        if self.use_padding_var.get():
            self.block_size = key_byte_len - 11
            msg = f"✓ Padding enabled | Block size: {self.block_size} bytes"
        else:
            self.block_size = key_byte_len - 1
            msg = f"⚠ No padding | Block size: {self.block_size} bytes"
        if self.block_size < 1: self.block_size = 1
        self.status_var.set(msg)
        if self.original_image: self.show_plaintext_data()

    def run_keygen(self):
        try: size = int(self.keysize_var.get())
        except: size = 256
        if size < 128 and self.use_padding_var.get():
            messagebox.showwarning("Warning", "Key size should be at least 128 bits for padding.")
            return
        self.key_size_bits = size
        self.status_var.set("⚙️ Generating RSA keys...")
        self.btn_gen.config(state="disabled")
        self.root.update()
        
        def task():
            start = time.time()
            self.public_key, self.private_key = generate_keypair(size)
            elapsed = time.time() - start
            self.root.after(0, lambda: self.finish_keygen(elapsed))
        threading.Thread(target=task, daemon=True).start()

    def finish_keygen(self, elapsed):
        self.update_block_size_info()
        self.status_var.set(f"✓ Keys generated in {elapsed:.2f}s")
        self.btn_gen.config(state="normal")
        if self.original_image: self.btn_encrypt.config(state="normal")

        # --- UPDATE KEY DISPLAY ---
        e, n = self.public_key
        d, _ = self.private_key
        
        def update_entry(entry_widget, text):
            entry_widget.config(state="normal")
            entry_widget.delete(0, tk.END)
            entry_widget.insert(0, text)
            entry_widget.config(state="readonly")

        pub_text = f"e={e}, n={hex(n)}"
        priv_text = f"d={hex(d)}"
        
        update_entry(self.txt_pub_key, pub_text)
        update_entry(self.txt_priv_key, priv_text)

    def load_image(self):
        path = filedialog.askopenfilename(filetypes=[("Images", "*.png;*.jpg;*.jpeg;*.bmp")])
        if not path: return
        
        img = Image.open(path).convert("RGB")
        img.thumbnail((64, 64))
        self.original_image = img
        
        # Display
        display_img = img.copy().resize((110, 110), Image.Resampling.NEAREST)
        tk_img = ImageTk.PhotoImage(display_img)
        self.lbl_orig.config(image=tk_img, text="")
        self.lbl_orig.image = tk_img
        
        if self.block_size > 0: self.show_plaintext_data()
        self.btn_encrypt.config(state="normal" if self.public_key else "disabled")
        self.status_var.set(f"✓ Image loaded: {img.size[0]}x{img.size[1]} pixels")
        
        # Clear other columns
        self.lbl_enc.config(image="", text="Awaiting encryption...", fg="#64748b")
        self.lbl_dec.config(image="", text="Awaiting decryption...", fg="#64748b")
        
        for t in [self.txt_padded['txt_box'], self.txt_cipher['txt_box'], 
                  self.txt_dec_padded['txt_box'], self.txt_final['txt_box']]:
            self.set_text(t, "Waiting for operation...")

    def show_plaintext_data(self):
        if not self.original_image: return
        img_data = self.original_image.tobytes()
        blocks = []
        for i in range(0, len(img_data), self.block_size):
            chunk = img_data[i:i + self.block_size]
            val = int.from_bytes(chunk, 'big')
            blocks.append(val)
        
        # SHOW ALL DATA
        display_text = "\n".join([f"Block {i}: {b}" for i, b in enumerate(blocks)])
        self.set_text(self.txt_plain['txt_box'], display_text)

    def run_encrypt(self):
        """
        Encrypts the loaded image using RSA encryption.
        
        Algorithm Steps:
        1. Split image data into blocks of size block_size bytes
        2. For each block:
           a. Apply PKCS#1 v1.5 padding if enabled
           b. Convert block to integer M
           c. Compute ciphertext: C = M^e mod n
           d. Store ciphertext
        3. Display encrypted results
        """
        if not self.original_image or not self.public_key: return
        self.btn_encrypt.config(state="disabled")
        self.btn_decrypt.config(state="disabled")
        self.status_var.set("🔒 Encrypting image data...")
        
        def task():
            # Extract public key components
            # e: public exponent (typically 65537)
            # n: public modulus (product of two primes p and q)
            e, n = self.public_key
            
            # Convert the image to raw bytes
            # RGB images have 3 bytes per pixel (Red, Green, Blue)
            img_data = self.original_image.tobytes()
            
            # Calculate the byte length of the RSA modulus
            # This determines how many bytes we can encrypt in one block
            key_byte_len = self.key_size_bits // 8
            
            # Initialize lists to store encryption results
            self.encrypted_ints = []  # Will store ciphertext integers
            padded_vals = []          # Will store padded plaintext integers (for display)
            
            # Split image data into blocks
            # Each block will be encrypted separately
            # block_size is calculated based on key size and padding mode
            chunks = [img_data[i:i + self.block_size] for i in range(0, len(img_data), self.block_size)]
            total = len(chunks)
            
            # Encrypt each block
            for idx, chunk in enumerate(chunks):
                # Apply PKCS#1 v1.5 padding if enabled
                # Padding ensures security and prevents certain attacks
                if self.use_padding_var.get():
                    # Apply PKCS#1 v1.5 padding: 00 || 02 || PS || 00 || chunk
                    padded_msg = pkcs1_v1_5_pad(chunk, key_byte_len)
                    # Convert padded message to integer for RSA encryption
                    # 'big' endian means most significant byte first
                    m_int = int.from_bytes(padded_msg, 'big')
                else:
                    # No padding: directly convert chunk to integer
                    # This is less secure but useful for demonstration
                    m_int = int.from_bytes(chunk, 'big')
                
                # Store the padded/plaintext integer for display
                padded_vals.append(m_int)
                
                # ============================================================
                # RSA ENCRYPTION: C = M^e mod n
                # ============================================================
                # This is the core RSA encryption operation
                # pow(m_int, e, n) efficiently computes m_int^e mod n
                # using the square-and-multiply algorithm
                # 
                # Mathematical guarantee: Since we ensure m_int < n (via padding
                # or block size restrictions), the encryption is well-defined
                c = pow(m_int, e, n)
                
                # Store the ciphertext integer
                self.encrypted_ints.append(c)
                
                # Update progress bar periodically (every 10 blocks)
                if idx % 10 == 0:
                    progress = (idx / total) * 100
                    self.root.after(0, lambda p=progress: self.progress.configure(value=p))
            
            # Signal that encryption is complete
            self.root.after(0, lambda: self.finish_encrypt(padded_vals))
        
        # Run encryption in a separate thread to avoid blocking the GUI
        threading.Thread(target=task, daemon=True).start()

    def finish_encrypt(self, padded_vals):
        self.progress.configure(value=100)
        self.status_var.set("✓ Encryption complete")
        self.btn_encrypt.config(state="normal")
        self.btn_decrypt.config(state="normal")
        
        # Display ALL padded values
        display_padded = "\n".join([f"Block {i}: {v}" for i, v in enumerate(padded_vals)])
        self.set_text(self.txt_padded['txt_box'], display_padded)
        
        # Display ALL ciphertext (full Hex string, no truncation)
        display_cipher = "\n".join([f"C{i}: {hex(c)[2:].upper()}" for i, c in enumerate(self.encrypted_ints)])
        self.set_text(self.txt_cipher['txt_box'], display_cipher)
        
        # Visualize encrypted noise
        self.visualize_cipher()

    def visualize_cipher(self):
        """Create visual representation of encrypted data"""
        cipher_bytes = bytearray()
        for c in self.encrypted_ints:
            b_len = (c.bit_length() + 7) // 8
            c_bytes = c.to_bytes(b_len, 'big')
            # Take last few bytes for visualization
            take = min(3, len(c_bytes))
            cipher_bytes.extend(c_bytes[-take:])
        
        # Create square image
        import math
        pixel_count = len(cipher_bytes) // 3
        side = int(math.sqrt(pixel_count))
        
        if side > 0:
            try:
                needed = side * side * 3
                if len(cipher_bytes) < needed:
                    cipher_bytes.extend(b'\x00' * (needed - len(cipher_bytes)))
                
                viz = Image.frombytes("RGB", (side, side), bytes(cipher_bytes[:needed]))
                tk_viz = ImageTk.PhotoImage(viz.resize((110, 110), Image.Resampling.NEAREST))
                self.lbl_enc.config(image=tk_viz, text="")
                self.lbl_enc.image = tk_viz
            except Exception as e:
                print(f"Viz error: {e}")

    def run_decrypt(self):
        """
        Decrypts the encrypted image data using RSA decryption.
        
        Algorithm Steps:
        1. For each ciphertext block C:
           a. Compute M = C^d mod n (RSA decryption)
           b. Convert M to bytes
           c. Remove PKCS#1 v1.5 padding if used
           d. Append plaintext bytes to result
        2. Reconstruct original image from decrypted bytes
        """
        if not self.encrypted_ints: return
        self.btn_decrypt.config(state="disabled")
        self.btn_encrypt.config(state="disabled")
        self.status_var.set("🔓 Decrypting data...")
        
        def task():
            # Extract private key components
            # d: private exponent (modular inverse of e modulo φ(n))
            # n: modulus (same as in public key)
            d, n = self.private_key
            
            # Calculate the byte length of the RSA modulus
            # This is needed to convert decrypted integers back to bytes
            key_byte_len = self.key_size_bits // 8
            
            # Initialize lists to store decryption results
            decrypted_padded = []  # Decrypted integers (still with padding)
            final_data = bytearray()  # Final plaintext bytes (after unpadding)
            final_ints = []  # Final plaintext integers (for display)
            
            total = len(self.encrypted_ints)
            
            # Decrypt each ciphertext block
            for idx, c in enumerate(self.encrypted_ints):
                # ============================================================
                # RSA DECRYPTION: M = C^d mod n
                # ============================================================
                # This is the core RSA decryption operation
                # pow(c, d, n) efficiently computes c^d mod n
                # using the square-and-multiply algorithm
                # 
                # Mathematical guarantee: Since C was computed as M^e mod n,
                # and e * d ≡ 1 (mod φ(n)), we have:
                # C^d ≡ (M^e)^d ≡ M^(ed) ≡ M^(1 + k*φ(n)) ≡ M (mod n)
                # 
                # This recovers the original message M (or padded message if
                # PKCS#1 v1.5 padding was used)
                m_raw = pow(c, d, n)
                
                # Store the decrypted integer (still padded if padding was used)
                decrypted_padded.append(m_raw)
                
                # Convert the decrypted integer to bytes
                # We use key_byte_len to ensure we get the full length
                # (important for PKCS#1 v1.5 unpadding, which expects a fixed length)
                m_bytes = m_raw.to_bytes(key_byte_len, 'big')
                
                # Remove PKCS#1 v1.5 padding if it was used during encryption
                if self.use_padding_var.get():
                    # Parse the structure: 00 || 02 || PS || 00 || message
                    # and extract just the message portion
                    clean = pkcs1_v1_5_unpad(m_bytes)
                    
                    # Append the unpadded plaintext bytes
                    final_data.extend(clean)
                    
                    # Convert back to integer for display (if bytes are not empty)
                    final_ints.append(int.from_bytes(clean, 'big') if clean else 0)
                else:
                    # No padding was used - directly use the decrypted bytes
                    # Calculate the actual byte length of m_raw
                    # (bit_length() gives the number of bits, we convert to bytes)
                    # Formula: bytes = ceil(bits / 8) = (bits + 7) // 8
                    b_len = (m_raw.bit_length() + 7) // 8
                    
                    # Convert to bytes (use at least 1 byte, even if m_raw = 0)
                    chunk_bytes = m_raw.to_bytes(max(1, b_len), 'big')
                    
                    # If this is not the last block and the chunk is shorter than
                    # block_size, pad with leading zeros to maintain block alignment
                    # This handles cases where the original chunk was smaller than block_size
                    if idx < total - 1 and len(chunk_bytes) < self.block_size:
                        # Add leading zeros to pad to block_size
                        chunk_bytes = (b'\x00' * (self.block_size - len(chunk_bytes))) + chunk_bytes
                    
                    # Append the plaintext bytes
                    final_data.extend(chunk_bytes)
                    
                    # Store the integer for display
                    final_ints.append(m_raw)
                
                # Update progress bar periodically (every 10 blocks)
                if idx % 10 == 0:
                    progress = (idx / total) * 100
                    self.root.after(0, lambda p=progress: self.progress.configure(value=p))
            
            # Signal that decryption is complete
            self.root.after(0, lambda: self.finish_decrypt(decrypted_padded, final_ints, bytes(final_data)))
        
        # Run decryption in a separate thread to avoid blocking the GUI
        threading.Thread(target=task, daemon=True).start()

    def finish_decrypt(self, padded_ints, final_ints, final_bytes):
        self.progress.configure(value=0)
        self.status_var.set("✓ Decryption complete - Image restored!")
        self.btn_decrypt.config(state="normal")
        self.btn_encrypt.config(state="normal")
        
        # Display ALL decrypted padded data
        display_dec_pad = "\n".join([f"Block {i}: {v}" for i, v in enumerate(padded_ints)])
        self.set_text(self.txt_dec_padded['txt_box'], display_dec_pad)
        
        # Display ALL final clean data
        display_final = "\n".join([f"Block {i}: {v}" for i, v in enumerate(final_ints)])
        self.set_text(self.txt_final['txt_box'], display_final)
        
        # Reconstruct image
        try:
            w, h = self.original_image.size
            needed = w * h * 3
            
            # Ensure we have enough bytes
            if len(final_bytes) < needed:
                final_bytes += b'\x00' * (needed - len(final_bytes))
            
            restored = Image.frombytes("RGB", (w, h), final_bytes[:needed])
            tk_res = ImageTk.PhotoImage(restored.resize((110, 110), Image.Resampling.NEAREST))
            self.lbl_dec.config(image=tk_res, text="")
            self.lbl_dec.image = tk_res
        except Exception as e:
            print(f"Image restore error: {e}")
            self.lbl_dec.config(text=f"Error: {str(e)}", fg="#ef4444")

if __name__ == "__main__":
    root = tk.Tk()
    app = RSAImageApp(root)
    root.mainloop()