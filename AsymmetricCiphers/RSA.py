"""
RSA (Rivest-Shamir-Adleman) asymmetric encryption with step-by-step solutions.
Educational implementation for understanding RSA key generation and encryption/decryption.
"""

from typing import Tuple
from utils.formatting_utils import print_section_header, print_step_header
from utils.math_tools import extended_euclidean


def egcd(a: int, b: int) -> Tuple[int, int, int]:
    """Extended Euclidean Algorithm.
    
    Returns a tuple (g, x, y) such that a*x + b*y = g = gcd(a, b).
    """
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = egcd(b, a % b)
    return (g, y1, x1 - (a // b) * y1)


def modinv(a: int, m: int) -> int:
    """Modular inverse: find x such that (a * x) % m == 1.
    
    Raises ValueError if the inverse does not exist.
    """
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError(f"modular inverse does not exist for {a} modulo {m}")
    return x % m


def generate_rsa_keys(p: int, q: int, e: int = None, verbose: bool = True):
    """Generate RSA keypair with step-by-step output.
    
    Args:
        p: First prime number
        q: Second prime number
        e: Public exponent (if None, will try common values)
        verbose: Whether to print step-by-step details
    
    Returns:
        Tuple of (public_key, private_key) where each is (exponent, n)
    """
    if verbose:
        print_section_header("RSA KEY GENERATION")
        print_step_header(1, "Input Primes")
        print(f"  p = {p}")
        print(f"  q = {q}")
    
    if p == q:
        raise ValueError("p and q must be distinct primes")
    
    # Step 2: Compute n
    n = p * q
    if verbose:
        print_step_header(2, "Compute n")
        print(f"  n = p × q = {p} × {q} = {n}")
    
    # Step 3: Compute phi(n)
    phi = (p - 1) * (q - 1)
    if verbose:
        print_step_header(3, "Compute Euler's Totient φ(n)")
        print(f"  φ(n) = (p-1) × (q-1) = ({p}-1) × ({q}-1) = {p-1} × {q-1} = {phi}")
    
    # Step 4: Choose public exponent e
    if e is None:
        # Try common values
        common_e = [65537, 17, 3]
        e = None
        for candidate in common_e:
            if candidate < phi:
                g, _, _ = egcd(candidate, phi)
                if g == 1:
                    e = candidate
                    break
        if e is None:
            # Find smallest valid e
            e = 3
            while e < phi:
                g, _, _ = egcd(e, phi)
                if g == 1:
                    break
                e += 2
    
    if verbose:
        print_step_header(4, "Choose Public Exponent e")
        print(f"  e must satisfy: 1 < e < φ(n) and gcd(e, φ(n)) = 1")
        g, _, _ = egcd(e, phi)
        if g != 1:
            raise ValueError(f"e = {e} is not coprime to φ(n) = {phi}")
        print(f"  Selected e = {e}")
        print(f"  Verification: gcd({e}, {phi}) = {g} ✓")
    
    if e <= 1 or e >= phi:
        raise ValueError("e must satisfy 1 < e < phi(n)")
    
    # Step 5: Compute private exponent d
    if verbose:
        print_step_header(5, "Compute Private Exponent d")
        print(f"  d = e^(-1) mod φ(n)")
        print(f"  We need: e × d ≡ 1 (mod φ(n))")
    
    d = modinv(e, phi)
    
    if verbose:
        print(f"  Using Extended Euclidean Algorithm:")
        # Show the calculation
        verification = (e * d) % phi
        print(f"  d = {d}")
        print(f"  Verification: {e} × {d} = {e*d} ≡ {verification} (mod {phi}) ✓")
        print_step_header(6, "Key Summary")
        print(f"  Public Key  (e, n) = ({e}, {n})")
        print(f"  Private Key (d, n) = ({d}, {n})")
    
    return (e, n), (d, n)


def rsa_encrypt(public_key: Tuple[int, int], message: int, verbose: bool = True) -> int:
    """Encrypt a message using RSA public key.
    
    Args:
        public_key: Tuple (e, n)
        message: Integer message to encrypt (must be < n)
        verbose: Whether to print step-by-step details
    
    Returns:
        Encrypted ciphertext
    """
    e, n = public_key
    
    if verbose:
        print_section_header("RSA ENCRYPTION")
        print_step_header(1, "Input")
        print(f"  Message M = {message}")
        print(f"  Public Key (e, n) = ({e}, {n})")
    
    if not (0 <= message < n):
        raise ValueError(f"message must be an integer in range 0 <= M < n (n = {n})")
    
    if verbose:
        print_step_header(2, "Encryption Formula")
        print(f"  C = M^e mod n")
        print(f"  C = {message}^{e} mod {n}")
    
    ciphertext = pow(message, e, n)
    
    if verbose:
        print_step_header(3, "Result")
        print(f"  Ciphertext C = {ciphertext}")
    
    return ciphertext


def rsa_decrypt(private_key: Tuple[int, int], ciphertext: int, verbose: bool = True) -> int:
    """Decrypt a ciphertext using RSA private key.
    
    Args:
        private_key: Tuple (d, n)
        ciphertext: Encrypted message
        verbose: Whether to print step-by-step details
    
    Returns:
        Decrypted message
    """
    d, n = private_key
    
    if verbose:
        print_section_header("RSA DECRYPTION")
        print_step_header(1, "Input")
        print(f"  Ciphertext C = {ciphertext}")
        print(f"  Private Key (d, n) = ({d}, {n})")
    
    if verbose:
        print_step_header(2, "Decryption Formula")
        print(f"  M = C^d mod n")
        print(f"  M = {ciphertext}^{d} mod {n}")
    
    message = pow(ciphertext, d, n)
    
    if verbose:
        print_step_header(3, "Result")
        print(f"  Decrypted Message M = {message}")
    
    return message


def rsa_sign(private_key: Tuple[int, int], message_hash: int, verbose: bool = True) -> int:
    """Sign a message hash using RSA private key.
    
    Args:
        private_key: Tuple (d, n)
        message_hash: Integer hash of the message (must be < n)
        verbose: Whether to print step-by-step details
    
    Returns:
        Digital signature
    """
    d, n = private_key
    
    if verbose:
        print_section_header("RSA DIGITAL SIGNATURE")
        print_step_header(1, "Input")
        print(f"  Message Hash H = {message_hash}")
        print(f"  Private Key (d, n) = ({d}, {n})")
    
    if not (0 <= message_hash < n):
        raise ValueError(f"message hash must be an integer in range 0 <= H < n (n = {n})")
    
    if verbose:
        print_step_header(2, "Signing Formula")
        print(f"  S = H^d mod n")
        print(f"  S = {message_hash}^{d} mod {n}")
    
    signature = pow(message_hash, d, n)
    
    if verbose:
        print_step_header(3, "Result")
        print(f"  Signature S = {signature}")
    
    return signature


def rsa_verify(public_key: Tuple[int, int], signature: int, message_hash: int, verbose: bool = True) -> bool:
    """Verify a digital signature using RSA public key.
    
    Args:
        public_key: Tuple (e, n)
        signature: Digital signature to verify
        message_hash: Expected hash of the message
        verbose: Whether to print step-by-step details
    
    Returns:
        True if signature is valid, False otherwise
    """
    e, n = public_key
    
    if verbose:
        print_section_header("RSA SIGNATURE VERIFICATION")
        print_step_header(1, "Input")
        print(f"  Signature S = {signature}")
        print(f"  Expected Hash H = {message_hash}")
        print(f"  Public Key (e, n) = ({e}, {n})")
    
    if verbose:
        print_step_header(2, "Verification Formula")
        print(f"  H' = S^e mod n")
        print(f"  H' = {signature}^{e} mod {n}")
    
    recovered_hash = pow(signature, e, n)
    
    is_valid = recovered_hash == message_hash
    
    if verbose:
        print_step_header(3, "Result")
        print(f"  Recovered Hash H' = {recovered_hash}")
        print(f"  Expected Hash  H  = {message_hash}")
        print(f"  Match: {'YES' if is_valid else 'NO'}")
    
    return is_valid


def handle_rsa():
    """CLI handler for RSA operations."""
    print("RSA Cryptographic Operations")
    print("1. Generate Key Pair")
    print("2. Encrypt Message")
    print("3. Decrypt Message")
    print("4. Sign Message (Hash)")
    print("5. Verify Signature")
    print("6. Full Demo (Key Gen + Encrypt/Decrypt + Sign/Verify)")
    
    choice = input("\nEnter choice (1-6): ").strip()
    
    if choice == "1":
        try:
            p = int(input("Enter prime p: "))
            q = int(input("Enter prime q: "))
            e_input = input("Enter public exponent e (or press Enter for auto): ").strip()
            e = int(e_input) if e_input else None
            verbose = input("Show step-by-step details? (y/n): ").lower() == "y"
            
            public, private = generate_rsa_keys(p, q, e, verbose)
            print_section_header("Generated Keys")
            print(f"Public Key  (e, n): {public}")
            print(f"Private Key (d, n): {private}")
            
        except (ValueError, TypeError) as e:
            print(f"\n[Error] {e}")
    
    elif choice == "2":
        try:
            e = int(input("Enter public exponent e: "))
            n = int(input("Enter modulus n: "))
            message = int(input("Enter message (integer): "))
            verbose = input("Show step-by-step details? (y/n): ").lower() == "y"
            
            ciphertext = rsa_encrypt((e, n), message, verbose)
            print_section_header("Encryption Result")
            print(f"Ciphertext: {ciphertext}")
            
        except (ValueError, TypeError) as e:
            print(f"\n[Error] {e}")
    
    elif choice == "3":
        try:
            d = int(input("Enter private exponent d: "))
            n = int(input("Enter modulus n: "))
            ciphertext = int(input("Enter ciphertext (integer): "))
            verbose = input("Show step-by-step details? (y/n): ").lower() == "y"
            
            message = rsa_decrypt((d, n), ciphertext, verbose)
            print_section_header("Decryption Result")
            print(f"Decrypted Message: {message}")
            
        except (ValueError, TypeError) as e:
            print(f"\n[Error] {e}")

    elif choice == "4":
        try:
            d = int(input("Enter private exponent d: "))
            n = int(input("Enter modulus n: "))
            message_hash = int(input("Enter message hash (integer): "))
            verbose = input("Show step-by-step details? (y/n): ").lower() == "y"
            
            signature = rsa_sign((d, n), message_hash, verbose)
            print_section_header("Signature Result")
            print(f"Signature: {signature}")
            
        except (ValueError, TypeError) as e:
            print(f"\n[Error] {e}")

    elif choice == "5":
        try:
            e = int(input("Enter public exponent e: "))
            n = int(input("Enter modulus n: "))
            signature = int(input("Enter signature (integer): "))
            message_hash = int(input("Enter expected message hash (integer): "))
            verbose = input("Show step-by-step details? (y/n): ").lower() == "y"
            
            is_valid = rsa_verify((e, n), signature, message_hash, verbose)
            print_section_header("Verification Result")
            print(f"Signature Valid: {is_valid}")
            
        except (ValueError, TypeError) as e:
            print(f"\n[Error] {e}")
    
    elif choice == "6":
        try:
            p = int(input("Enter prime p (e.g., 17): "))
            q = int(input("Enter prime q (e.g., 11): "))
            e_input = input("Enter public exponent e (or press Enter for auto): ").strip()
            e = int(e_input) if e_input else None
            message = int(input("Enter message to encrypt/sign (integer < n): "))
            
            verbose = input("Show step-by-step details? (y/n): ").lower() == "y"
            
            # Generate keys
            public, private = generate_rsa_keys(p, q, e, verbose)
            
            # Encrypt
            ciphertext = rsa_encrypt(public, message, verbose)
            
            # Decrypt
            decrypted = rsa_decrypt(private, ciphertext, verbose)
            
            # Sign (using message as hash for simplicity)
            signature = rsa_sign(private, message, verbose)
            
            # Verify
            is_valid = rsa_verify(public, signature, message, verbose)
            
            print_section_header("Final Verification")
            print(f"Original Message:  {message}")
            print(f"Ciphertext:        {ciphertext}")
            print(f"Decrypted Message: {decrypted}")
            print(f"Signature:         {signature}")
            print(f"Signature Valid:   {is_valid}")
            
            if message == decrypted and is_valid:
                print("✓ All operations successful!")
            else:
                print("✗ Error: Verification failed!")
                
        except (ValueError, TypeError) as e:
            print(f"\n[Error] {e}")
    
    else:
        print("[Error] Invalid choice.")


def test_rsa():
    """Test RSA encryption and decryption."""
    print("=" * 70)
    print("RSA TEST SUITE")
    print("=" * 70)
    
    # Test 1: Known example
    print("\nTest 1: Known Example (p=17, q=11, e=7, M=88)")
    p, q, e = 17, 11, 7
    public, private = generate_rsa_keys(p, q, e, verbose=False)
    
    M = 88
    C = rsa_encrypt(public, M, verbose=False)
    M2 = rsa_decrypt(private, C, verbose=False)
    
    test1_pass = M == M2
    print(f"  Round-trip: {'✓ PASS' if test1_pass else '✗ FAIL'}")
    print(f"    Original:  {M}")
    print(f"    Decrypted: {M2}")
    print(f"    Expected C: 11, Got: {C}")
    
    # Test 2: Different message
    print("\nTest 2: Different Message")
    M3 = 42
    C3 = rsa_encrypt(public, M3, verbose=False)
    M4 = rsa_decrypt(private, C3, verbose=False)
    
    test2_pass = M3 == M4
    print(f"  Round-trip: {'✓ PASS' if test2_pass else '✗ FAIL'}")
    
    # Test 3: Auto-select e
    print("\nTest 3: Auto-select Public Exponent")
    p2, q2 = 19, 23
    public2, private2 = generate_rsa_keys(p2, q2, None, verbose=False)
    
    M5 = 100
    C5 = rsa_encrypt(public2, M5, verbose=False)
    M6 = rsa_decrypt(private2, C5, verbose=False)
    
    test3_pass = M5 == M6
    print(f"  Round-trip: {'✓ PASS' if test3_pass else '✗ FAIL'}")
    
    print("\n" + "=" * 70)
    all_pass = test1_pass and test2_pass and test3_pass
    print(f"OVERALL: {'✓ ALL TESTS PASSED' if all_pass else '✗ SOME TESTS FAILED'}")
    print("=" * 70)
    return all_pass


if __name__ == "__main__":
    test_rsa()

