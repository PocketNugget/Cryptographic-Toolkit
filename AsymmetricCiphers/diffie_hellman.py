"""
Diffie-Hellman Key Exchange implementation with step-by-step solutions.
Establishes a shared secret between two parties over an insecure channel.
"""

from utils.formatting_utils import print_section_header, print_step_header


def diffie_hellman_key_exchange(p, g, a, b, verbose=True):
    """Perform Diffie-Hellman key exchange between Alice and Bob.
    
    Args:
        p: Prime modulus
        g: Generator/base
        a: Alice's private key (secret)
        b: Bob's private key (secret)
        verbose: Whether to print step-by-step details
    
    Returns:
        Tuple of (shared_secret, alice_public, bob_public)
    """
    if verbose:
        print_section_header("Diffie-Hellman Key Exchange")
        print_step_header(1, "Public Parameters")
        print(f"  Prime modulus p = {p}")
        print(f"  Generator/base g = {g}")
        print(f"  Note: These parameters are public and can be shared openly.")
    
    # Alice's side
    if verbose:
        print_step_header(2, "Alice's Side")
        print(f"  Alice chooses private key a = {a} (secret)")
    
    A = pow(g, a, p)  # Alice's public key
    
    if verbose:
        print(f"  Alice computes public key A = g^a mod p")
        print(f"  A = {g}^{a} mod {p} = {A}")
        print(f"  Alice sends A = {A} to Bob")
    
    # Bob's side
    if verbose:
        print_step_header(3, "Bob's Side")
        print(f"  Bob chooses private key b = {b} (secret)")
    
    B = pow(g, b, p)  # Bob's public key
    
    if verbose:
        print(f"  Bob computes public key B = g^b mod p")
        print(f"  B = {g}^{b} mod {p} = {B}")
        print(f"  Bob sends B = {B} to Alice")
    
    # Shared secret computation
    if verbose:
        print_step_header(4, "Shared Secret Computation")
    
    # Alice computes shared secret
    shared_secret_alice = pow(B, a, p)
    if verbose:
        print(f"  Alice computes: S = B^a mod p")
        print(f"  S = {B}^{a} mod {p} = {shared_secret_alice}")
    
    # Bob computes shared secret
    shared_secret_bob = pow(A, b, p)
    if verbose:
        print(f"  Bob computes: S = A^b mod p")
        print(f"  S = {A}^{b} mod {p} = {shared_secret_bob}")
    
    # Verify they match
    if shared_secret_alice == shared_secret_bob:
        if verbose:
            print_step_header(5, "Verification")
            print(f"  ✓ Shared secrets match!")
            print(f"  Shared Secret S = {shared_secret_alice}")
            print(f"  Note: S = g^(ab) mod p = {g}^({a}×{b}) mod {p} = {shared_secret_alice}")
    else:
        if verbose:
            print(f"  ✗ Error: Shared secrets do not match!")
    
    return shared_secret_alice, A, B


def handle_diffie_hellman():
    """CLI handler for Diffie-Hellman key exchange."""
    print("Diffie-Hellman Key Exchange")
    print("1. Perform Key Exchange (with your own values)")
    print("2. Example: Small numbers (p=23, g=5)")
    print("3. Example: Medium numbers (p=353, g=3)")
    
    choice = input("\nEnter choice (1-3): ").strip()
    
    if choice == "1":
        try:
            p = int(input("Enter prime modulus p: "))
            g = int(input("Enter generator/base g: "))
            a = int(input("Enter Alice's private key a: "))
            b = int(input("Enter Bob's private key b: "))
            verbose = input("Show step-by-step details? (y/n): ").lower() == "y"
            
            shared_secret, A, B = diffie_hellman_key_exchange(p, g, a, b, verbose)
            
            print_section_header("Summary")
            print(f"Public Parameters: p={p}, g={g}")
            print(f"Alice's Public Key: A = {A}")
            print(f"Bob's Public Key:   B = {B}")
            print(f"Shared Secret:      S = {shared_secret}")
            
        except (ValueError, TypeError) as e:
            print(f"\n[Error] {e}")
    
    elif choice == "2":
        # Example from documentation: p=23, g=5, a=6, b=15
        print_section_header("Example: Small Numbers")
        p, g, a, b = 23, 5, 6, 15
        print(f"Parameters: p={p}, g={g}")
        print(f"Alice's private key: a={a}")
        print(f"Bob's private key: b={b}")
        print()
        
        shared_secret, A, B = diffie_hellman_key_exchange(p, g, a, b, verbose=True)
        
        print_section_header("Expected Results")
        print(f"Alice's public key A should be: 8 (5^6 mod 23 = 8)")
        print(f"Bob's public key B should be: 19 (5^15 mod 23 = 19)")
        print(f"Shared secret S should be: 2")
        print(f"\nActual Results:")
        print(f"A = {A}, B = {B}, S = {shared_secret}")
        
    elif choice == "3":
        # Example from documentation: p=353, g=3, a=97, b=233
        print_section_header("Example: Medium Numbers")
        p, g, a, b = 353, 3, 97, 233
        print(f"Parameters: p={p}, g={g}")
        print(f"Alice's private key: a={a}")
        print(f"Bob's private key: b={b}")
        print()
        
        shared_secret, A, B = diffie_hellman_key_exchange(p, g, a, b, verbose=True)
        
        print_section_header("Results")
        print(f"Alice's public key A = {A}")
        print(f"Bob's public key B = {B}")
        print(f"Shared secret S = {shared_secret}")
        
    else:
        print("[Error] Invalid choice.")


def test_diffie_hellman():
    """Test Diffie-Hellman key exchange."""
    print("=" * 70)
    print("DIFFIE-HELLMAN TEST SUITE")
    print("=" * 70)
    
    # Test 1: Known example from documentation
    print("\nTest 1: Known Example (p=23, g=5, a=6, b=15)")
    p, g, a, b = 23, 5, 6, 15
    shared_secret, A, B = diffie_hellman_key_exchange(p, g, a, b, verbose=False)
    
    expected_A = 8  # 5^6 mod 23 = 8
    expected_B = 19  # 5^15 mod 23 = 19
    expected_S = 2   # 8^15 mod 23 = 19^6 mod 23 = 2
    
    test1_pass = (A == expected_A) and (B == expected_B) and (shared_secret == expected_S)
    print(f"  Alice's public key: {'✓ PASS' if A == expected_A else '✗ FAIL'} (Expected: {expected_A}, Got: {A})")
    print(f"  Bob's public key:   {'✓ PASS' if B == expected_B else '✗ FAIL'} (Expected: {expected_B}, Got: {B})")
    print(f"  Shared secret:      {'✓ PASS' if shared_secret == expected_S else '✗ FAIL'} (Expected: {expected_S}, Got: {shared_secret})")
    
    # Test 2: Different values
    print("\nTest 2: Different Values (p=353, g=3, a=97, b=233)")
    p2, g2, a2, b2 = 353, 3, 97, 233
    shared_secret2, A2, B2 = diffie_hellman_key_exchange(p2, g2, a2, b2, verbose=False)
    
    # Verify shared secret matches from both sides
    S_alice = pow(B2, a2, p2)
    S_bob = pow(A2, b2, p2)
    test2_pass = (S_alice == shared_secret2) and (S_bob == shared_secret2) and (S_alice == S_bob)
    print(f"  Shared secret match: {'✓ PASS' if test2_pass else '✗ FAIL'}")
    print(f"    Alice computes: {S_alice}")
    print(f"    Bob computes:   {S_bob}")
    
    print("\n" + "=" * 70)
    all_pass = test1_pass and test2_pass
    print(f"OVERALL: {'✓ ALL TESTS PASSED' if all_pass else '✗ SOME TESTS FAILED'}")
    print("=" * 70)
    return all_pass


if __name__ == "__main__":
    test_diffie_hellman()

