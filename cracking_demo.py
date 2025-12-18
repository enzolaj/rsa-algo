import time
import math
import random
import sys

# Import shared RSA functions from rsa_demo
from rsa_demo import is_prime, generate_large_prime

# Increase string conversion limit for huge numbers (Python 3.11+)
try:
    sys.set_int_max_str_digits(10000)
except AttributeError:
    pass

class RSABruteForceChallenge:
    """
    Demonstrates the computational infeasibility of brute force factorization
    attacks on RSA by attempting trial division.
    
    This class illustrates why RSA with large key sizes is secure by showing
    how long it would take to factor the modulus using the simplest possible
    attack method: trial division.
    """
    
    def __init__(self, key_bits=96):
        """
        Initializes the RSA brute force challenge by generating an RSA key pair
        and setting up the factorization attack.
        
        
        Trial Division Algorithm:
        -------------------------
        Trial division is the simplest factorization algorithm:
        1. Test if n is divisible by 2, 3, 5, 7, 9, 11, ...
        2. If n mod d = 0, then d is a factor
        3. Once we find one factor p, we can compute q = n / p
        
        Optimization: We only need to test up to √n because:
        - If n = p * q and p ≤ q, then p ≤ √n
        - If we haven't found a factor by √n, then n must be prime
        - For RSA, we know n is composite, so we'll find a factor before √n
        
        Time Complexity: O(√n) in the worst case
        For n ≈ 2^key_bits, this is O(2^(key_bits/2)), which is exponential.
        
        Args:
            key_bits: The bit length of the RSA modulus to generate and attack
        """
        print(f"--- INITIALIZING CHALLENGE (Key Size: {key_bits} bits) ---")
        print("Generating target RSA modulus (N)...")
        
        # Generate two large primes, each approximately key_bits/2 bits
        # Their product n = p * q will be approximately key_bits bits
        self.p = generate_large_prime(key_bits // 2)
        self.q = generate_large_prime(key_bits // 2)
        
        # Compute the RSA modulus n = p * q
        # This is the public modulus that an attacker would see
        self.n = self.p * self.q
        
        # In trial division, we only need to search up to sqrt(n)
        # because factors come in pairs.
        # 
        # Why this works:
        # ---------------
        # If n = p * q and p ≤ q, then:
        #   p * q = n
        #   p^2 ≤ p * q = n  (multiplying both sides by p, since p ≤ q)
        #   p ≤ √n
        # 
        # Therefore, the smaller factor p must be ≤ √n.
        # If we test all numbers up to √n and find no factor, then n must be prime.
        # Since we know n = p * q is composite, we're guaranteed to find a factor
        # before reaching √n (actually, we'll find it much sooner if p << q).
        # 
        # math.isqrt(n) computes the integer square root: the largest integer ≤ √n
        self.search_limit = math.isqrt(self.n)
        
        print(f"Target N: {self.n}")
        print(f"Target N (Hex): {hex(self.n)}")
        print(f"Search Space (approx sqrt(N)): ~{self.search_limit:,}")
        print("-" * 50)
        print("STARTING BRUTE FORCE ATTACK (Trial Division)...")
        print("Press Ctrl+C to stop early.")
        print("-" * 50)


    def run(self, duration_seconds=60):
        """
        Performs a brute force factorization attack using trial division.
        
        Algorithm Steps:
        1. Start with checker = 3 (first odd number > 1)
        2. For each odd number checker:
           a. Test if n mod checker == 0
           b. If yes, factor found - return
           c. If no, increment checker by 2 and continue
        3. Stop when time limit is reached or factor is found
        
        Args:
            duration_seconds: How long to run the attack before giving up
        """
        start_time = time.time()
        
        # Start checking from 3 (odd numbers only)
        # We skip evens because N is a product of two large primes (both odd),
        # so N is odd and cannot be divisible by any even number.
        # 
        # We also skip 1 (trivial) and 2 (even, and N is odd).
        checker = 3 
        count = 0
        
        try:
            while True:
                current_time = time.time()
                elapsed = current_time - start_time
                
                # Stop if we've exceeded the time limit
                if elapsed >= duration_seconds:
                    break

                # ============================================================
                # THE ACTUAL BRUTE FORCE CHECK
                # ============================================================
                # Test if checker divides n evenly
                # If n mod checker == 0, then checker is a factor of n
                # 
                # Mathematical property: If n = p * q and checker divides n,
                # then either:
                #   - checker = p (and the other factor is q = n / checker), OR
                #   - checker = q (and the other factor is p = n / checker)
                # 
                # Once we find one factor, we can immediately compute the other
                # and break the RSA encryption!
                if self.n % checker == 0:
                    print(f"\n!!! SUCCESS !!! FACTOR FOUND: {checker}")
                    print(f"Other factor: {self.n // checker}")
                    print(f"Private keys broken in {elapsed:.2f} seconds.")
                    return

                # Move to the next odd number
                # We increment by 2 to skip even numbers (which can't divide odd n)
                checker += 2
                count += 1
                
                # Update stats every 100,000 checks to avoid slowing down with IO
                # The modulo operation is fast, but we don't want to print too often
                if count % 100000 == 0:
                    # We could print progress here, but we keep it minimal
                    # to maximize the number of divisibility tests per second
                    pass

        except KeyboardInterrupt:
            print("\nStopped by user.")
            elapsed = time.time() - start_time

        # Generate final report showing how far we got and estimated time to complete
        self._print_results(elapsed, count, checker)

    def _format_time(self, seconds):
        """
        Converts a time duration in seconds into a human-readable string.
        
        Algorithm Steps:
        1. If seconds is infinity, return "Forever"
        2. For each time unit (years, days, hours, minutes, seconds):
           a. Calculate how many of this unit fit
           b. Add to result if > 0
           c. Update remaining seconds
        3. Return top 2 units for readability
        
        Args:
            seconds: Time duration in seconds (can be float('inf'))
        
        Returns:
            Human-readable string like "5 years, 20 days" or "Forever"
        """
        # Handle infinite time (when speed is 0 or search space is infinite)
        if seconds == float('inf'):
            return "Forever"
        
        # Define time units in descending order (largest to smallest)
        # Each tuple: (unit_name, seconds_per_unit)
        units = [
            ("years", 31536000),    # 365.25 days * 24 * 60 * 60 (accounting for leap years)
            ("days", 86400),        # 24 * 60 * 60
            ("hours", 3600),        # 60 * 60
            ("minutes", 60),        # 60
            ("seconds", 1)          # 1
        ]
        
        parts = []
        remaining = seconds
        
        # Greedily extract the largest units that fit
        for name, duration in units:
            value = remaining // duration  # How many of this unit fit?
            if value > 0:
                parts.append(f"{int(value)} {name}")
                remaining = remaining % duration  # What's left after removing this unit?
        
        # If the time was less than 1 second, return a special message
        if not parts:
            return "< 1 second"
            
        # Return top 2 units for readability (e.g., "5 years, 20 days")
        # This prevents overly long strings for very large durations
        return ", ".join(parts[:2])

    def _print_results(self, elapsed, count, last_checked):
        """
        Prints a report of the brute force attack results.
        
        Algorithm Steps:
        1. Calculate percentage searched: (last_checked / search_limit) * 100
        2. Calculate speed: count / elapsed
        3. Calculate estimated time: (remaining_numbers / speed)
        4. Format and print results
        
        Args:
            elapsed: Time spent testing (seconds)
            count: Total number of divisibility tests performed
            last_checked: The last number that was tested as a potential factor
        """
        # Calculate percentage of search space covered
        # This shows what fraction of possible factors we've tested
        try:
            # pct = (numbers_tested / total_to_test) * 100%
            # For large keys, this will be an extremely small number
            pct = (last_checked / self.search_limit) * 100
        except OverflowError:
            # If numbers are too large for float precision, set to 0
            pct = 0.0

        # Calculate testing speed (numbers per second)
        # This measures computational throughput
        speed = count / elapsed if elapsed > 0 else 0

        # Calculate estimated time to complete factorization
        # This assumes we need to test all remaining numbers (worst case)
        remaining_numbers = self.search_limit - last_checked
        estimated_seconds = remaining_numbers / speed if speed > 0 else float('inf')
        time_str = self._format_time(estimated_seconds)

        # Print formatted results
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