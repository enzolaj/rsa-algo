import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from PIL import Image, ImageTk
import random
import threading
import time

# --- RSA Logic ---

def generate_keypair(keysize):
    """
    Generates a public/private key pair using standard RSA math.
    """
    def gcd(a, b):
        while b != 0:
            a, b = b, a % b
        return a

    def is_prime(num):
        if num == 2: return True
        if num < 2 or num % 2 == 0: return False
        # Miller-Rabin primality test for speed
        d = num - 1
        s = 0
        while d % 2 == 0:
            d //= 2
            s += 1
        
        for _ in range(5): # 5 iterations is usually enough for demo
            a = random.randrange(2, num - 1)
            x = pow(a, d, num)
            if x == 1 or x == num - 1:
                continue
            for _ in range(s - 1):
                x = pow(x, 2, num)
                if x == num - 1:
                    break
            else:
                return False
        return True

    def generate_large_prime(size):
        while True:
            # Generate random odd number of 'size' bits
            num = random.getrandbits(size)
            # Ensure high bit is 1 so it's actually 'size' bits
            num |= (1 << (size - 1)) | 1 
            if is_prime(num):
                return num

    # 1. Generate primes p and q
    p = generate_large_prime(keysize // 2)
    q = generate_large_prime(keysize // 2)
    
    # 2. Compute n and phi
    n = p * q
    phi = (p - 1) * (q - 1)

    # 3. Choose public exponent e
    e = 65537
    g = gcd(e, phi)
    while g != 1:
        e = random.randrange(1, phi)
        g = gcd(e, phi)

    # 4. Compute private exponent d
    d = pow(e, -1, phi)
    
    return ((e, n), (d, n))

# --- Application GUI ---

class RSAImageApp:
    def __init__(self, root):
        self.root = root
        self.root.title("RSA Image Encryption Visualizer")
        self.root.geometry("1200x850")
        self.root.configure(bg="#0f172a") # Dark background like website

        self.public_key = None
        self.private_key = None
        self.original_image = None
        self.encrypted_ints = []
        self.block_size = 0
        
        self.setup_ui()

    def setup_ui(self):
        # Styles
        style = ttk.Style()
        style.theme_use('clam')
        style.configure("TFrame", background="#0f172a")
        style.configure("TLabel", background="#0f172a", foreground="#e2e8f0", font=("Helvetica", 10))
        style.configure("TButton", font=("Helvetica", 10, "bold"), background="#3b82f6", foreground="white", borderwidth=0)
        style.map("TButton", background=[('active', '#2563eb')])
        
        # --- HEADER ---
        header_frame = ttk.Frame(self.root)
        header_frame.pack(fill="x", pady=20)
        
        title = tk.Label(header_frame, text="RSA Encryption Lab", font=("Helvetica", 24, "bold"), bg="#0f172a", fg="#60a5fa")
        title.pack()
        subtitle = tk.Label(header_frame, text="Visualizing C = M^e mod N", font=("Helvetica", 12), bg="#0f172a", fg="#94a3b8")
        subtitle.pack()

        # --- CONTROLS SECTION (Top) ---
        controls_frame = tk.Frame(self.root, bg="#1e293b", bd=1, relief="solid")
        controls_frame.pack(fill="x", padx=20, pady=10, ipady=10)
        
        # Key Gen Controls
        key_frame = tk.Frame(controls_frame, bg="#1e293b")
        key_frame.pack(side="left", padx=20)
        
        tk.Label(key_frame, text="1. Key Generation", font=("Helvetica", 14, "bold"), bg="#1e293b", fg="#facc15").pack(anchor="w")
        
        kf_inner = tk.Frame(key_frame, bg="#1e293b")
        kf_inner.pack(anchor="w", pady=5)
        
        tk.Label(kf_inner, text="Size (bits):", bg="#1e293b", fg="#cbd5e1").pack(side="left")
        self.keysize_var = tk.StringVar(value="128")
        keysize_combo = ttk.Combobox(kf_inner, textvariable=self.keysize_var, values=["64", "128", "256", "512", "1024"], width=6)
        keysize_combo.pack(side="left", padx=5)
        
        self.btn_gen = tk.Button(kf_inner, text="Generate Keys", command=self.run_keygen, bg="#2563eb", fg="white", font=("Arial", 10, "bold"), relief="flat", padx=10)
        self.btn_gen.pack(side="left", padx=10)

        # Image Controls
        img_frame = tk.Frame(controls_frame, bg="#1e293b")
        img_frame.pack(side="left", padx=20)
        
        tk.Label(img_frame, text="2. Image Actions", font=("Helvetica", 14, "bold"), bg="#1e293b", fg="#60a5fa").pack(anchor="w")
        
        if_inner = tk.Frame(img_frame, bg="#1e293b")
        if_inner.pack(anchor="w", pady=5)
        
        self.btn_load = tk.Button(if_inner, text="Load Image", command=self.load_image, bg="#475569", fg="white", font=("Arial", 10), padx=10, relief="flat")
        self.btn_load.pack(side="left", padx=5)
        
        self.btn_encrypt = tk.Button(if_inner, text="Encrypt", command=self.run_encrypt, bg="#dc2626", fg="white", font=("Arial", 10, "bold"), padx=10, relief="flat", state="disabled")
        self.btn_encrypt.pack(side="left", padx=5)
        
        self.btn_decrypt = tk.Button(if_inner, text="Decrypt", command=self.run_decrypt, bg="#16a34a", fg="white", font=("Arial", 10, "bold"), padx=10, relief="flat", state="disabled")
        self.btn_decrypt.pack(side="left", padx=5)

        # Status Bar
        self.status_var = tk.StringVar(value="Ready. Load an image and generate keys to start.")
        status_lbl = tk.Label(controls_frame, textvariable=self.status_var, bg="#1e293b", fg="#94a3b8", font=("Courier", 10))
        status_lbl.pack(side="right", padx=20)

        # --- KEY DISPLAY SECTION ---
        # A specific area to show N, E, D
        key_display_frame = tk.Frame(self.root, bg="#0f172a")
        key_display_frame.pack(fill="x", padx=20, pady=5)
        
        # Grid layout for keys
        key_display_frame.columnconfigure(0, weight=2)
        key_display_frame.columnconfigure(1, weight=1)
        key_display_frame.columnconfigure(2, weight=1)

        # Helper to make labeled text boxes
        def create_key_box(parent, title, color, row, col):
            f = tk.Frame(parent, bg="#1e293b", bd=1, relief="solid")
            f.grid(row=row, column=col, sticky="ew", padx=5, pady=5)
            tk.Label(f, text=title, bg="#1e293b", fg=color, font=("Arial", 9, "bold")).pack(anchor="w", padx=5, pady=2)
            txt = tk.Text(f, height=3, bg="#020617", fg="#cbd5e1", font=("Courier", 8), bd=0, highlightthickness=0)
            txt.pack(fill="x", padx=5, pady=5)
            txt.config(state="disabled")
            return txt

        self.txt_n = create_key_box(key_display_frame, "Public Modulus (N)", "#4ade80", 0, 0)
        self.txt_e = create_key_box(key_display_frame, "Public Exponent (E)", "#4ade80", 0, 1)
        self.txt_d = create_key_box(key_display_frame, "Private Exponent (D) - SECRET", "#f87171", 0, 2)


        # --- MAIN PIPELINE (3 Columns) ---
        pipeline_frame = tk.Frame(self.root, bg="#0f172a")
        pipeline_frame.pack(fill="both", expand=True, padx=20, pady=10)
        
        pipeline_frame.columnconfigure(0, weight=1)
        pipeline_frame.columnconfigure(1, weight=1)
        pipeline_frame.columnconfigure(2, weight=1)

        # Column 1: Plaintext
        self.col1 = self.create_step_column(pipeline_frame, "1. Conversion (Plaintext)", "#60a5fa", 0, 0)
        self.lbl_orig = self.col1['img_lbl']
        self.txt_plain = self.col1['txt_box']

        # Column 2: Ciphertext
        self.col2 = self.create_step_column(pipeline_frame, "2. Encryption (Ciphertext)", "#f87171", 0, 1)
        self.lbl_enc = self.col2['img_lbl']
        self.txt_cipher = self.col2['txt_box']

        # Column 3: Decrypted
        self.col3 = self.create_step_column(pipeline_frame, "3. Decryption (Restored)", "#4ade80", 0, 2)
        self.lbl_dec = self.col3['img_lbl']
        self.txt_dec = self.col3['txt_box']
        
        # Progress Bar at bottom
        self.progress = ttk.Progressbar(self.root, mode='determinate')
        self.progress.pack(fill="x", side="bottom")

    def create_step_column(self, parent, title, color, r, c):
        frame = tk.Frame(parent, bg="#1e293b", bd=1, relief="solid")
        frame.grid(row=r, column=c, sticky="nsew", padx=5, pady=5)
        
        # Title
        tk.Label(frame, text=title, bg="#1e293b", fg=color, font=("Helvetica", 12, "bold")).pack(pady=10)
        
        # Image Area
        img_container = tk.Frame(frame, bg="#020617", width=150, height=150, bd=1, relief="sunken")
        img_container.pack(pady=5)
        img_container.pack_propagate(False) # Force size
        
        lbl_img = tk.Label(img_container, bg="#020617", text="[No Image]")
        lbl_img.pack(expand=True, fill="both")

        # Text Data Title
        tk.Label(frame, text="Numerical Data (Blocks)", bg="#1e293b", fg="#94a3b8", font=("Arial", 8)).pack(anchor="w", padx=10, pady=(10,0))

        # Scrollable Text Area
        txt_frame = tk.Frame(frame, bg="#020617")
        txt_frame.pack(fill="both", expand=True, padx=10, pady=5)
        
        scrollbar = tk.Scrollbar(txt_frame)
        scrollbar.pack(side="right", fill="y")
        
        txt_box = tk.Text(txt_frame, height=10, bg="#000000", fg=color, font=("Courier", 8), bd=0, yscrollcommand=scrollbar.set)
        txt_box.pack(side="left", fill="both", expand=True)
        scrollbar.config(command=txt_box.yview)
        txt_box.insert("1.0", "[Waiting for data...]")
        txt_box.config(state="disabled")

        return {'frame': frame, 'img_lbl': lbl_img, 'txt_box': txt_box}

    # --- FUNCTIONALITY ---

    def set_text(self, text_widget, content):
        text_widget.config(state="normal")
        text_widget.delete("1.0", tk.END)
        text_widget.insert("1.0", content)
        text_widget.config(state="disabled")

    def run_keygen(self):
        try:
            size = int(self.keysize_var.get())
        except:
            size = 128
        
        self.status_var.set("Generating primes... please wait.")
        self.btn_gen.config(state="disabled")
        self.root.update()

        def task():
            start = time.time()
            self.public_key, self.private_key = generate_keypair(size)
            elapsed = time.time() - start
            
            # Calculate safe block size
            self.block_size = (size // 8) - 1
            if self.block_size < 1: self.block_size = 1
            
            self.root.after(0, lambda: self.finish_keygen(size, elapsed))

        threading.Thread(target=task).start()

    def finish_keygen(self, size, elapsed):
        e, n = self.public_key
        d, _ = self.private_key
        
        self.set_text(self.txt_n, str(n))
        self.set_text(self.txt_e, str(e))
        self.set_text(self.txt_d, str(d))
        
        self.status_var.set(f"Keys generated ({size}-bit) in {elapsed:.2f}s. Block size: {self.block_size} bytes.")
        self.btn_gen.config(state="normal")
        
        if self.original_image:
            self.btn_encrypt.config(state="normal")

    def load_image(self):
        path = filedialog.askopenfilename(filetypes=[("Images", "*.png;*.jpg;*.jpeg;*.bmp")])
        if not path: return

        # Open and resize
        img = Image.open(path).convert("RGB")
        img.thumbnail((64, 64)) # Keep small for speed
        self.original_image = img
        
        # Display Original
        display_img = img.copy().resize((140, 140), Image.Resampling.NEAREST)
        tk_img = ImageTk.PhotoImage(display_img)
        self.lbl_orig.config(image=tk_img, text="")
        self.lbl_orig.image = tk_img
        
        # Display Plaintext Data instantly if we have block size
        if self.block_size > 0:
            self.show_plaintext_data()
        
        self.status_var.set("Image loaded.")
        if self.public_key:
            self.btn_encrypt.config(state="normal")
        
        # Reset others
        self.lbl_enc.config(image="", text="[Waiting]")
        self.lbl_dec.config(image="", text="[Waiting]")
        self.set_text(self.txt_cipher, "[Waiting...]")
        self.set_text(self.txt_dec, "[Waiting...]")

    def show_plaintext_data(self):
        # Convert image to initial big ints
        img_data = self.original_image.tobytes()
        blocks = []
        for i in range(0, len(img_data), self.block_size):
            chunk = img_data[i:i + self.block_size]
            val = int.from_bytes(chunk, 'big')
            blocks.append(val)
        
        # Show in text box
        text_content = "\n".join([str(b) for b in blocks])
        self.set_text(self.txt_plain, text_content)

    def run_encrypt(self):
        if not self.original_image or not self.public_key: return
        self.btn_encrypt.config(state="disabled")
        self.status_var.set("Encrypting... This may take a moment.")
        
        def task():
            e, n = self.public_key
            img_data = self.original_image.tobytes()
            
            # Chunking
            blocks = []
            for i in range(0, len(img_data), self.block_size):
                chunk = img_data[i:i + self.block_size]
                val = int.from_bytes(chunk, 'big')
                blocks.append(val)
            
            # Encrypt
            self.encrypted_ints = []
            total = len(blocks)
            for idx, m in enumerate(blocks):
                c = pow(m, e, n)
                self.encrypted_ints.append(c)
                if idx % 10 == 0:
                    self.root.after(0, lambda p=(idx/total)*100: self.progress.configure(value=p))
            
            self.root.after(0, self.finish_encrypt)

        threading.Thread(target=task).start()

    def finish_encrypt(self):
        self.progress.configure(value=100)
        self.status_var.set("Encryption complete.")
        self.btn_decrypt.config(state="normal")
        self.btn_load.config(state="normal")
        
        # Show Numerical Data
        text_content = "\n".join([hex(c)[2:].upper() for c in self.encrypted_ints])
        self.set_text(self.txt_cipher, text_content)

        # Generate Noise Image
        cipher_bytes = b""
        for c in self.encrypted_ints:
            # Visualize logic: take lowest bytes
            b_len = (c.bit_length() + 7) // 8
            full_bytes = c.to_bytes(b_len, 'big')
            # Just take enough to fill the block size for visuals
            cipher_bytes += full_bytes[-self.block_size:] if b_len >= self.block_size else full_bytes.rjust(self.block_size, b'\x00')

        import math
        pixel_count = len(cipher_bytes) // 3
        side = int(math.sqrt(pixel_count))
        if side > 0:
            viz_img = Image.frombytes("RGB", (side, side), cipher_bytes[:side*side*3])
            display_img = viz_img.resize((140, 140), Image.Resampling.NEAREST)
            tk_img = ImageTk.PhotoImage(display_img)
            self.lbl_enc.config(image=tk_img, text="")
            self.lbl_enc.image = tk_img

    def run_decrypt(self):
        self.btn_decrypt.config(state="disabled")
        self.status_var.set("Decrypting...")
        
        def task():
            d, n = self.private_key
            decrypted_bytes = bytearray()
            decrypted_ints = []
            total = len(self.encrypted_ints)

            for idx, c in enumerate(self.encrypted_ints):
                m = pow(c, d, n)
                decrypted_ints.append(m)
                
                # Restoration logic
                b_len = (m.bit_length() + 7) // 8
                b_data = m.to_bytes(b_len, 'big')
                
                # Padding logic for all but last block
                if idx < total - 1:
                    padding = self.block_size - len(b_data)
                    if padding > 0:
                        b_data = (b'\x00' * padding) + b_data
                
                decrypted_bytes.extend(b_data)
                
                if idx % 10 == 0:
                    self.root.after(0, lambda p=(idx/total)*100: self.progress.configure(value=p))

            self.root.after(0, lambda: self.finish_decrypt(decrypted_bytes, decrypted_ints))

        threading.Thread(target=task).start()

    def finish_decrypt(self, data, ints):
        self.progress.configure(value=0)
        self.status_var.set("Decryption complete. Image restored.")
        
        # Show Numerical Data
        text_content = "\n".join([str(i) for i in ints])
        self.set_text(self.txt_dec, text_content)

        # Rebuild Image
        try:
            w, h = self.original_image.size
            needed_bytes = w * h * 3
            final_data = bytes(data)[:needed_bytes]
            restored_img = Image.frombytes("RGB", (w, h), final_data)
            
            display_img = restored_img.resize((140, 140), Image.Resampling.NEAREST)
            tk_img = ImageTk.PhotoImage(display_img)
            self.lbl_dec.config(image=tk_img, text="")
            self.lbl_dec.image = tk_img
        except Exception as e:
            print("Restoration visual error:", e)

if __name__ == "__main__":
    root = tk.Tk()
    app = RSAImageApp(root)
    root.mainloop()