"""
RC4 Stream Cipher implementation with step-by-step solutions.
RC4 (Rivest Cipher 4) is a stream cipher algorithm.
"""

from utils.formatting_utils import print_section_header, print_step_header


def ksa(key, verbose=False):
    """Key Scheduling Algorithm (KSA) for RC4.
    
    Args:
        key: List of key bytes or string
        verbose: Whether to print step-by-step details
    
    Returns:
        Permuted state array S
    """
    if isinstance(key, str):
        key = [ord(c) for c in key]
    
    s_len = 256
    S = list(range(s_len))
    T = []
    
    # Initialize T with key repetition
    key_len = len(key)
    for i in range(s_len):
        T.append(key[i % key_len])
    
    if verbose:
        print_step_header(1, "Key Scheduling Algorithm (KSA)")
        print(f"  Key length: {key_len} bytes")
        print(f"  Key (first 16 bytes): {[hex(k) for k in key[:16]]}")
    
    # Initial permutation of S
    j = 0
    for i in range(s_len):
        j = (j + S[i] + T[i]) % s_len
        S[i], S[j] = S[j], S[i]  # Swap
        
        if verbose and i < 10:
            print(f"  i={i:3d}, j={j:3d}, S[{i}]↔S[{j}]")
    
    if verbose:
        print(f"  ... (continuing for all 256 iterations)")
        print(f"  Final S[0:16] = {S[:16]}")
    
    return S


def prga(S, length, verbose=False):
    """Pseudo-Random Generation Algorithm (PRGA) for RC4.
    
    Args:
        S: State array from KSA
        length: Number of keystream bytes to generate
        verbose: Whether to print step-by-step details
    
    Returns:
        List of keystream bytes
    """
    if verbose:
        print_step_header(2, "Pseudo-Random Generation Algorithm (PRGA)")
    
    i = 0
    j = 0
    keystream = []
    
    for k in range(length):
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]  # Swap
        
        t = (S[i] + S[j]) % 256
        keystream_byte = S[t]
        keystream.append(keystream_byte)
        
        if verbose and k < 5:
            print(f"  k={k}, i={i}, j={j}, t={t}, keystream[{k}]={hex(keystream_byte)}")
    
    if verbose:
        print(f"  ... (generated {length} keystream bytes)")
        print(f"  Keystream (first 16 bytes): {[hex(b) for b in keystream[:16]]}")
    
    return keystream


def rc4_encrypt(plaintext, key, verbose=False):
    """Encrypt plaintext using RC4 stream cipher.
    
    Args:
        plaintext: String or list of bytes to encrypt
        key: Encryption key (string or list of bytes)
        verbose: Whether to print step-by-step details
    
    Returns:
        List of ciphertext bytes
    """
    if verbose:
        print_section_header("RC4 Encryption")
        print(f"  Plaintext: {plaintext if isinstance(plaintext, str) else 'Bytes'}")
        print(f"  Key: {key if isinstance(key, str) else 'Bytes'}")
    
    # Convert plaintext to bytes
    if isinstance(plaintext, str):
        plaintext_bytes = [ord(c) for c in plaintext]
    else:
        plaintext_bytes = list(plaintext)
    
    # Generate keystream
    S = ksa(key, verbose)
    keystream = prga(S.copy(), len(plaintext_bytes), verbose)
    
    # XOR plaintext with keystream
    if verbose:
        print_step_header(3, "XOR Plaintext with Keystream")
        print("  Plaintext bytes (first 8):", [hex(b) for b in plaintext_bytes[:8]])
        print("  Keystream bytes (first 8):", [hex(k) for k in keystream[:8]])
    
    ciphertext = [p ^ k for p, k in zip(plaintext_bytes, keystream)]
    
    if verbose:
        print("  Ciphertext bytes (first 8):", [hex(c) for c in ciphertext[:8]])
    
    return ciphertext


def rc4_decrypt(ciphertext, key, verbose=False):
    """Decrypt ciphertext using RC4 stream cipher.
    
    Note: RC4 encryption and decryption are identical (XOR is symmetric).
    
    Args:
        ciphertext: List of ciphertext bytes
        key: Decryption key (string or list of bytes)
        verbose: Whether to print step-by-step details
    
    Returns:
        List of plaintext bytes
    """
    if verbose:
        print_section_header("RC4 Decryption")
        print(f"  Ciphertext: {len(ciphertext)} bytes")
        print(f"  Key: {key if isinstance(key, str) else 'Bytes'}")
    
    # RC4 decryption is the same as encryption (XOR is symmetric)
    return rc4_encrypt(ciphertext, key, verbose)


def test_rc4():
    """Test RC4 encryption and decryption."""
    print("=" * 70)
    print("RC4 TEST SUITE")
    print("=" * 70)
    
    # Test 1: Simple text
    print("\nTest 1: Simple Text Encryption/Decryption")
    plaintext1 = "Hello World"
    key1 = "SecretKey"
    
    ciphertext1 = rc4_encrypt(plaintext1, key1, verbose=False)
    decrypted_bytes1 = rc4_decrypt(ciphertext1, key1, verbose=False)
    decrypted1 = ''.join([chr(b) for b in decrypted_bytes1])
    
    test1_pass = plaintext1 == decrypted1
    print(f"  Round-trip: {'✓ PASS' if test1_pass else '✗ FAIL'}")
    print(f"    Original:  '{plaintext1}'")
    print(f"    Decrypted: '{decrypted1}'")
    
    # Test 2: Different key
    print("\nTest 2: Different Key")
    plaintext2 = "Test Message"
    key2 = "DifferentKey"
    
    ciphertext2 = rc4_encrypt(plaintext2, key2, verbose=False)
    decrypted_bytes2 = rc4_decrypt(ciphertext2, key2, verbose=False)
    decrypted2 = ''.join([chr(b) for b in decrypted_bytes2])
    
    test2_pass = plaintext2 == decrypted2
    print(f"  Round-trip: {'✓ PASS' if test2_pass else '✗ FAIL'}")
    
    # Test 3: Empty string
    print("\nTest 3: Empty String")
    plaintext3 = ""
    key3 = "Key"
    
    ciphertext3 = rc4_encrypt(plaintext3, key3, verbose=False)
    decrypted_bytes3 = rc4_decrypt(ciphertext3, key3, verbose=False)
    decrypted3 = ''.join([chr(b) for b in decrypted_bytes3])
    
    test3_pass = plaintext3 == decrypted3
    print(f"  Round-trip: {'✓ PASS' if test3_pass else '✗ FAIL'}")
    
    print("\n" + "=" * 70)
    all_pass = test1_pass and test2_pass and test3_pass
    print(f"OVERALL: {'✓ ALL TESTS PASSED' if all_pass else '✗ SOME TESTS FAILED'}")
    print("=" * 70)
    return all_pass


def handle_rc4(mode):
    """CLI handler for RC4 stream cipher."""
    if mode == "e":
        plaintext = input("Enter plaintext: ")
        key = input("Enter key: ")
        verbose = input("Show step-by-step details? (y/n): ").lower() == "y"
        
        ciphertext = rc4_encrypt(plaintext, key, verbose)
        print_section_header("Result")
        print(f"Ciphertext (hex): {' '.join([hex(b)[2:].zfill(2).upper() for b in ciphertext])}")
        print(f"Ciphertext (bytes): {ciphertext}")
        
    else:  # Decrypt
        ciphertext_hex = input("Enter ciphertext (hex, space-separated): ").strip()
        try:
            ciphertext = [int(b, 16) for b in ciphertext_hex.split()]
        except ValueError:
            print("[Error] Invalid hex input. Please enter space-separated hex bytes.")
            return
        
        key = input("Enter key: ")
        verbose = input("Show step-by-step details? (y/n): ").lower() == "y"
        
        plaintext_bytes = rc4_decrypt(ciphertext, key, verbose)
        plaintext = ''.join([chr(b) for b in plaintext_bytes])
        
        print_section_header("Result")
        print(f"Plaintext: {plaintext}")


if __name__ == "__main__":
    test_rc4()

