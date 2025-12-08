import time
import math
import random
import sys

# Increase string conversion limit for huge numbers (Python 3.11+)
try:
    sys.set_int_max_str_digits(10000)
except AttributeError:
    pass

class RSABruteForceChallenge:
    def __init__(self, key_bits=96):
        print(f"--- INITIALIZING CHALLENGE (Key Size: {key_bits} bits) ---")
        print("Generating target RSA modulus (N)...")
        self.p = self._get_prime(key_bits // 2)
        self.q = self._get_prime(key_bits // 2)
        self.n = self.p * self.q
        
        # In trial division, we only need to search up to sqrt(n)
        # because factors come in pairs.
        self.search_limit = math.isqrt(self.n)
        
        print(f"Target N: {self.n}")
        print(f"Target N (Hex): {hex(self.n)}")
        print(f"Search Space (approx sqrt(N)): ~{self.search_limit:,}")
        print("-" * 50)
        print("STARTING BRUTE FORCE ATTACK (Trial Division)...")
        print("Press Ctrl+C to stop early.")
        print("-" * 50)

    def _is_prime_miller_rabin(self, n, k=5):
        if n == 2 or n == 3: return True
        if n % 2 == 0: return False
        r, s = 0, n - 1
        while s % 2 == 0:
            r += 1
            s //= 2
        for _ in range(k):
            a = random.randrange(2, n - 1)
            x = pow(a, s, n)
            if x == 1 or x == n - 1:
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    def _get_prime(self, bits):
        while True:
            # Generate random odd number
            n = random.getrandbits(bits)
            n |= (1 << (bits - 1)) | 1
            if self._is_prime_miller_rabin(n):
                return n

    def run(self, duration_seconds=60):
        start_time = time.time()
        # Start checking from 3 (odd numbers only)
        # We skip evens because N is a product of two large primes (odd)
        checker = 3 
        count = 0
        
        try:
            while True:
                current_time = time.time()
                elapsed = current_time - start_time
                
                if elapsed >= duration_seconds:
                    break

                # The actual "Brute Force" check
                # In a real attack, we check: Is N divisible by checker?
                if self.n % checker == 0:
                    print(f"\n!!! SUCCESS !!! FACTOR FOUND: {checker}")
                    print(f"Private keys broken in {elapsed:.2f} seconds.")
                    return

                # Check next odd number
                checker += 2
                count += 1
                
                # Update stats every 100,000 checks to avoid slowing down with IO
                if count % 100000 == 0:
                    # Check if we need to print status update (every 1 second approx)
                    # We do a rough estimate or just let the loop spin
                    pass

        except KeyboardInterrupt:
            print("\nStopped by user.")
            elapsed = time.time() - start_time

        # Final Report matching your requested format
        self._print_results(elapsed, count, checker)

    def _format_time(self, seconds):
        """Converts seconds into a human-readable string (years, days, etc.)"""
        if seconds == float('inf'):
            return "Forever"
        
        units = [
            ("years", 31536000),
            ("days", 86400),
            ("hours", 3600),
            ("minutes", 60),
            ("seconds", 1)
        ]
        
        parts = []
        for name, duration in units:
            value = seconds // duration
            if value > 0:
                parts.append(f"{int(value)} {name}")
                seconds %= duration
        
        if not parts:
            return "< 1 second"
            
        # Return top 2 units for readability (e.g., "5 years, 20 days")
        return ", ".join(parts[:2])

    def _print_results(self, elapsed, count, last_checked):
        # Calculate percentage (High precision)
        try:
            pct = (last_checked / self.search_limit) * 100
        except OverflowError:
            pct = 0.0

        # Calculate Speed and Estimates
        speed = count / elapsed if elapsed > 0 else 0
        remaining_numbers = self.search_limit - last_checked
        estimated_seconds = remaining_numbers / speed if speed > 0 else float('inf')
        time_str = self._format_time(estimated_seconds)

        print("\n" + "="*30)
        print("--- CHALLENGE RESULTS ---")
        print(f"Time Elapsed: {elapsed:.2f} seconds")
        print(f"Total Numbers Checked: {count:,}")
        print(f"Speed: {int(speed):,} numbers/second")
        print(f"Last Number Checked:   {last_checked:,}")
        print(f"Total Space to Search: ~{self.search_limit:,}")
        print(f"Percentage of Space Searched: {pct:.10f}%")
        print("-" * 30)
        print(f"Estimated Time to Crack: {time_str}")
        print("="*30)

if __name__ == "__main__":
    # Settings
    # 32 bits = Instant crack
    # 60 bits = Your previous example (~28% in 60s depending on speed)
    # 96 bits = ~0.00% searched (Safe-ish for demo)
    # 2048 bits = Standard Military Grade (Universe heat death timeframe)
    
    KEY_SIZE = 2048 
    DURATION = 10 # Run for 10 seconds (change to 60 for full minute)
    
    sim = RSABruteForceChallenge(key_bits=KEY_SIZE)
    sim.run(duration_seconds=DURATION)