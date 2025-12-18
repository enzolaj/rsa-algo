import cv2
import hashlib
import time

# Import shared RSA functions from rsa_demo
from rsa_demo import is_prime

def extract_entropy_from_frame(frame):
    """
    Extracts entropy from a webcam frame by hashing pixel data.
    
    Algorithm Steps:
    1. Convert frame to raw bytes
    2. Compute SHA-256 hash of the bytes
    3. Return the hash digest as bytes (true random entropy)
    
    Args:
        frame: A webcam frame (numpy array from OpenCV)
    
    Returns:
        SHA-256 hash digest as bytes (32 bytes of entropy)
    """
    # Convert frame (numpy array) to raw bytes
    # This includes all pixel values (RGB channels) in row-major order
    frame_bytes = frame.tobytes()
    
    # Hash the frame data using SHA-256
    # SHA-256 produces a 256-bit (32-byte) hash that appears uniformly random
    # even if the input has patterns or biases
    hash_obj = hashlib.sha256(frame_bytes)
    
    # Return the raw hash bytes (true entropy, not a PRNG seed)
    return hash_obj.digest()

def generate_candidate_from_entropy(entropy_bytes, keysize):
    """
    Generates a candidate prime number directly from entropy bytes (true random).
    
    This uses the entropy bytes directly to construct the candidate number,
    avoiding any pseudorandom number generators.
    
    Algorithm Steps:
    1. Take enough entropy bytes to cover 'keysize' bits
    2. Convert bytes to integer
    3. Mask to exactly 'keysize' bits
    4. Set highest bit (ensure exactly 'keysize' bits)
    5. Set lowest bit (ensure odd)
    
    Args:
        entropy_bytes: True random entropy bytes (from webcam or other source)
        keysize: Target bit length for the candidate
    
    Returns:
        A candidate number of exactly 'keysize' bits (may or may not be prime)
    """
    # Calculate how many bytes we need: ceil(keysize / 8)
    bytes_needed = (keysize + 7) // 8
    
    # If we don't have enough entropy, hash what we have to extend it
    # This maintains true randomness (hash of true random is still true random)
    if len(entropy_bytes) < bytes_needed:
        # Keep hashing until we have enough bytes
        extended = bytearray(entropy_bytes)
        while len(extended) < bytes_needed:
            hash_obj = hashlib.sha256(extended)
            extended.extend(hash_obj.digest())
        entropy_bytes = bytes(extended[:bytes_needed])
    else:
        # Use first 'bytes_needed' bytes
        entropy_bytes = entropy_bytes[:bytes_needed]
    
    # Convert entropy bytes directly to integer (true random, not PRNG)
    num = int.from_bytes(entropy_bytes, 'big')
    
    # Mask to exactly 'keysize' bits: num & ((1 << keysize) - 1)
    num = num & ((1 << keysize) - 1)
    
    # Set highest bit to ensure exactly 'keysize' bits
    num |= (1 << (keysize - 1))
    
    # Set lowest bit to ensure odd (primes > 2 are always odd)
    num |= 1
    
    return num

def generate_prime_from_webcam(keysize, max_attempts=1000, verbose=True):
    """
    Generates a large prime number of 'keysize' bits using webcam input for TRUE randomness.
    
    This uses entropy directly from webcam frames (like Cloudflare's lava lamps) - no PRNG!
    
    Algorithm Steps:
    1. Capture frames from webcam
    2. Extract entropy bytes from each frame using SHA-256
    3. Accumulate entropy bytes in pool
    4. Every 10 frames:
       a. Combine entropy pool bytes
       b. Generate candidate directly from entropy bytes (no PRNG)
       c. Test for primality
       d. If prime found, return it; otherwise continue
    5. Repeat until prime found or max_attempts reached
    
    Args:
        keysize: Target bit length for the prime number
        max_attempts: Maximum number of frames to capture (safety limit)
        verbose: If True, print progress messages
    
    Returns:
        A prime number of exactly 'keysize' bits, or None if generation failed
    """
    # Initialize webcam (camera index 0, typically the default camera)
    cap = cv2.VideoCapture(0)
    
    if not cap.isOpened():
        print("Error: Could not open webcam")
        return None
    
    if verbose:
        print(f"Generating {keysize}-bit prime from webcam input (TRUE RANDOM)...")
        print("Capturing frames for entropy...")
        print("Move around or wave your hand to add more entropy!")
    
    # Collect entropy bytes from multiple frames
    # Each frame contributes true randomness to the entropy pool
    entropy_pool = bytearray()
    frame_count = 0
    attempt = 0
    
    try:
        while frame_count < max_attempts:
            # Capture a frame from the webcam
            ret, frame = cap.read()
            if not ret:
                break  # Failed to capture frame
            
            # Extract entropy bytes from this frame using SHA-256 hashing
            # This produces true random entropy (not a PRNG seed!)
            entropy_bytes = extract_entropy_from_frame(frame)
            entropy_pool.extend(entropy_bytes)
            frame_count += 1
            
            # Try generating a prime candidate every 10 frames
            # This balances between using enough entropy and not waiting too long
            if frame_count % 10 == 0:
                attempt += 1
                
                # Print progress periodically
                if verbose and attempt % 5 == 0:
                    print(f"  Attempt {attempt}: Testing candidate from true entropy...")
                
                # Generate candidate directly from entropy bytes (TRUE RANDOM, no PRNG!)
                candidate = generate_candidate_from_entropy(bytes(entropy_pool), keysize)
                
                # Test if candidate is prime using Miller-Rabin
                if is_prime(candidate):
                    if verbose:
                        print(f"  ✓ Prime found after {frame_count} frames!")
                        print(f"  Prime: {candidate}")
                        print(f"  Bit length: {candidate.bit_length()}")
                    cap.release()
                    return candidate
                
                # Clear entropy pool for next attempt (use fresh entropy)
                entropy_pool.clear()
    
    finally:
        # Always release the webcam, even if an error occurs
        cap.release()
    
    if verbose:
        print(f"  ✗ Failed to find prime after {frame_count} frames ({attempt} attempts)")
    return None

def generate_prime_from_webcam_continuous(keysize, callback=None):
    """
    Continuously captures frames and generates a prime using real-time TRUE randomness.
    
    This uses entropy directly from each webcam frame - no PRNG! Like Cloudflare's lava lamps.
    
    Algorithm Steps:
    1. For each frame:
       a. Extract entropy bytes from frame using SHA-256
       b. Combine with attempt counter and timestamp bytes (adds more entropy)
       c. Generate candidate directly from combined entropy bytes (no PRNG!)
       d. Test for primality
       e. If prime found, return it; otherwise continue with next frame
    2. Repeat until prime found or max_attempts reached
    
    Args:
        keysize: Target bit length for the prime number
        callback: Optional function(attempt, candidate) called periodically (every 100 attempts)
    
    Returns:
        A prime number of exactly 'keysize' bits, or None if generation failed
    """
    # Initialize webcam
    cap = cv2.VideoCapture(0)
    
    if not cap.isOpened():
        print("Error: Could not open webcam")
        return None
    
    print(f"Generating {keysize}-bit prime from webcam (continuous mode, TRUE RANDOM)...")
    print("Move around or wave your hand to add entropy!")
    
    attempt = 0
    max_attempts = 10000  # Safety limit to prevent infinite loops
    
    try:
        while attempt < max_attempts:
            # Capture a frame from the webcam
            ret, frame = cap.read()
            if not ret:
                break  # Failed to capture frame
            
            attempt += 1
            
            # Extract entropy bytes from current frame (TRUE RANDOM from sensor)
            frame_entropy = extract_entropy_from_frame(frame)
            
            # Combine multiple entropy sources:
            # 1. Frame entropy (primary - true randomness from sensor)
            # 2. Attempt counter (ensures different candidates even with same frame)
            # 3. Current time in microseconds (adds temporal randomness)
            # All combined as bytes, not as a PRNG seed!
            attempt_bytes = attempt.to_bytes(8, 'big')
            time_bytes = int(time.time() * 1000000).to_bytes(8, 'big')
            combined_entropy = frame_entropy + attempt_bytes + time_bytes
            
            # Generate candidate directly from entropy bytes (TRUE RANDOM, no PRNG!)
            candidate = generate_candidate_from_entropy(combined_entropy, keysize)
            
            # Call progress callback periodically
            if callback and attempt % 100 == 0:
                callback(attempt, candidate)
            
            # Test if candidate is prime using Miller-Rabin
            if is_prime(candidate):
                print(f"\n✓ Prime found after {attempt} attempts!")
                print(f"  Prime: {candidate}")
                print(f"  Bit length: {candidate.bit_length()}")
                cap.release()
                return candidate
            
            # Small delay to allow webcam to capture a new frame
            # This ensures each iteration uses a different frame (more entropy)
            # 0.01 seconds = 10ms, allowing ~100 frames/second maximum
            time.sleep(0.01)
    
    finally:
        # Always release the webcam, even if an error occurs
        cap.release()
    
    print(f"\n✗ Failed to find prime after {attempt} attempts")
    return None

if __name__ == "__main__":
    import sys
    
    # Default keysize
    keysize = 128
    if len(sys.argv) > 1:
        try:
            keysize = int(sys.argv[1])
        except ValueError:
            print("Usage: python webcam_prime_gen.py [keysize]")
            print("Example: python webcam_prime_gen.py 256")
            sys.exit(1)
    
    print("=" * 60)
    print("Webcam-Based Prime Number Generator")
    print("=" * 60)
    print()
    
    # Progress callback
    def progress_callback(attempt, candidate):
        print(f"\rAttempts: {attempt} | Testing: {candidate.bit_length()} bits", end="", flush=True)
    
    # Generate prime using continuous mode
    prime = generate_prime_from_webcam_continuous(keysize, callback=progress_callback)
    
    if prime:
        print(f"\n\nSuccess! Generated {keysize}-bit prime:")
        print(f"{prime}")
    else:
        print("\nFailed to generate prime. Try again or increase max attempts.")

