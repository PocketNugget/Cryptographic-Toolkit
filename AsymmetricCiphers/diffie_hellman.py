"""
Diffie-Hellman Key Exchange implementation with step-by-step solutions.
Also includes tools for solving common DH-related homework problems.
"""
import math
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


# ============================================================================
# HOMEWORK SOLVER FUNCTIONS
# ============================================================================

def find_primitive_roots(p):
    """
    Finds all primitive roots of a prime p using a two-stage method:
    1. Find the first primitive root (g) by checking its order.
    2. Find all other roots by calculating g^k mod p where gcd(k, p-1) = 1.
    """
    if p < 2:
        return []
    
    phi = p - 1  # For a prime p, phi(p) = p-1
    roots = []
    first_root = None
    
    print(f"\n--- Finding Primitive Roots of {p} ---")
    print(f"A primitive root 'g' must have order {phi} (i.e., g^{phi} mod {p} = 1")
    print(f"and no smaller power g^i mod {p} = 1 for 1 <= i < {phi}).")
    
    print(f"\nPart 1: Finding the *first* primitive root (g)...")
    
    for g in range(2, p):
        print(f"\n  Checking g = {g}...")
        powers = {}
        is_primitive = True
        
        for i in range(1, p): #+ math.floor(p/2)):
            current_power = pow(g, i, p) # Use pow() for efficiency
            
            # Check for early identity (order is less than phi)
            if current_power == 1 and i < phi:
                print(f"    {g}^{i} mod {p} = 1. (Repeated identity '1' too early).")
                print(f"    g = {g} is NOT a primitive root (its order is {i}).")
                is_primitive = False
                break
                
            # Check for repeated power (technically covered by above, but good check)
            if current_power in powers.values():
                print(f"    {g}^{i} mod {p} = {current_power}. This is a repeat.")
                print(f"    g = {g} is NOT a primitive root.")
                is_primitive = False
                break
            
            powers[i] = current_power
            if p < 20: # Only print all powers for small primes
                print(f"    {g}^{i} mod {p} = {current_power}")

        # Final check
        if is_primitive and len(powers) == phi and powers.get(phi) == 1:
            print(f"    > SUCCESS: {g} generated all {phi} unique elements.")
            print(f"    > {g} IS a primitive root.")
            first_root = g
            roots.append(g)
            break # Found the first one, stop this loop
        elif is_primitive and p >= 20:
             print(f"    ... (checked all powers) ...")
             print(f"    > FAILED: Did not generate all elements (generated {len(powers)}).")
             print(f"    > {g} is NOT a primitive root.")
            
    if first_root is None:
        print("\n  > No primitive roots found.")
        return []

    print(f"\nPart 2: Finding other roots using g = {first_root} and GCD")
    print(f"Other roots are g^k mod p, where gcd(k, phi({p})) = 1")
    print(f"We check k from 2 to {phi-1} (since k=1 gives {first_root} itself).")

    for k in range(2, phi):
        d = math.gcd(k, phi)
        if d == 1:
            new_root = pow(first_root, k, p)
            print(f"  > Checking k = {k}:")
            print(f"    gcd({k}, {phi}) = {d}.  This is 1!")
            print(f"    New root = {first_root}^{k} mod {p} = {new_root}")
            roots.append(new_root)
        elif k % 10 == 0 or phi < 20: # Only show some skips for large phi
            print(f"  > Checking k = {k}:")
            print(f"    gcd({k}, {phi}) = {d}.  This is NOT 1. Skipping.")
            
    print(f"\n  > All primitive roots found.")
    final_roots = sorted(list(set(roots))) # Use set to remove duplicates (if any), then sort
    return final_roots

def solve_dlp(g, h, p):
    """
    Solves the Discrete Logarithm Problem (g^x mod p = h)
    by brute force. Finds the smallest positive integer x.
    
    Args:
        g: Generator
        h: Public key (the result)
        p: Prime modulus
    """
    print(f"\n--- Solving Discrete Log (DLP) ---")
    print(f"Finding 'x' such that: {g}^x mod {p} = {h}")
    print(f"We will check powers of {g} one by one.")
    
    current_power = 1
    for i in range(1, p):
        current_power = (current_power * g) % p
        print(f"  Trying x = {i}:")
        print(f"    {g}^{i} mod {p} = {current_power}")
        
        if current_power == h:
            print(f"  > SUCCESS: Found match.")
            print(f"  > The private key x is {i}.")
            return i
            
    print(f"  > FAILED: No solution found for x in the range 1 to {p-1}.")
    return None

def calculate_shared_secret(other_public_key, self_private_key, p):
    """
    Calculates the shared secret.
    S = (Y_B)^x_A mod p
    """
    print(f"\n--- Calculating Shared Secret ---")
    print(f"Calculating S = (Y_other)^{self_private_key} mod p")
    print(f"S = {other_public_key}^{self_private_key} mod {p}")
    
    # Verbose modular exponentiation
    print(f"\n  Solving {other_public_key}^{self_private_key} mod {p} by repeated multiplication:")
    
    base = other_public_key % p # Start with base mod p
    exp = self_private_key
    
    if exp == 0:
        result = 1
        print("    Exponent is 0, result is 1.")
    elif exp > 20: # Cap at 20 steps for readability
        print(f"    Exponent {exp} is large. Using efficient pow() function.")
        result = pow(other_public_key, exp, p)
        print(f"    pow({other_public_key}, {exp}, {p}) = {result}")
    else:
        result = 1
        print(f"    S = 1 (start)")
        for i in range(1, exp + 1):
            old_result = result
            result = (result * base) % p
            print(f"    S = ({old_result} * {base}) mod {p} = {result}   (step {i}, exp={i})")

    print(f"\n  > Final Shared Secret = {result}")
    return result

def solve_specific_problem():
    """
    Runs the solution for the specific problem (p=11, g=2, Y_A=5, Y_B=9)
    """
    p = 11
    g = 2
    y_a = 5
    y_b = 9
    
    print("\n" + "=" * 40)
    print(f"Solving for Problem: p={p}, g={g}, Y_A={y_a}, Y_B={y_b}")
    print("=" * 40)

    roots = find_primitive_roots(p)
    print(f"\nPart (a) Result: The primitive roots of {p} are: {roots}")
    
    x_a = solve_dlp(g, y_a, p)
    if x_a:
        print(f"\nPart (b) Result: Alice's Private Key (X_A) is: {x_a}")
        
        secret = calculate_shared_secret(y_b, x_a, p)
        print(f"\nPart (c) Result: The Shared Secret (K_AB) is: {secret}")
    else:
        print("\nCould not solve Part (b), aborting.")
    print("=" * 40)

def handle_homework_solvers():
    """Interactive menu for solving DH problems."""
    try:
        p = int(input("\nEnter Prime Modulus (p): ").strip())
        g = int(input("Enter Generator (g): ").strip())
    except ValueError:
        print("[Error] Invalid input. Please enter numbers.")
        return

    while True:
        print("\n" + "-" * 30)
        print(f"Current Parameters: p={p}, g={g}")
        print("What would you like to solve?")
        print("1. Find Primitive Roots (for prime p)")
        print("2. Solve Discrete Log (Find x)")
        print("3. Calculate Shared Secret")
        print("0. Back to DH Menu")
        
        choice = input("Enter choice: ").strip().lower()
        
        if choice == '1':
            roots = find_primitive_roots(p)
            print(f"\nResult: The primitive roots of {p} are: {roots}")
            
        elif choice == '2':
            try:
                h = int(input("Enter Public Key (e.g., Y_A): ").strip())
                x_a = solve_dlp(g, h, p)
                if x_a:
                    print(f"\nResult: The Private Key (x) is: {x_a}")
            except ValueError:
                print("[Error] Invalid public key.")
                
        elif choice == '3':
            try:
                other_key = int(input("Enter OTHER party's Public Key (e.g., Y_B): ").strip())
                self_key = int(input("Enter YOUR Private Key (e.g., X_A): ").strip())
                secret = calculate_shared_secret(other_key, self_key, p)
                print(f"\nResult: The Shared Secret is: {secret}")
            except ValueError:
                 print("[Error] Invalid key. Please enter numbers.")
        
        elif choice == '0':
            break
        else:
            print("Invalid choice. Please try again.")


def handle_diffie_hellman():
    """CLI handler for Diffie-Hellman key exchange."""
    while True:
        print_section_header("Diffie-Hellman Menu")
        print("--- Key Exchange ---")
        print("1. Perform Key Exchange (with your own values)")
        print("2. Example: Small numbers (p=23, g=5)")
        print("3. Example: Medium numbers (p=353, g=3)")
        print("\n--- Homework Solvers ---")
        print("4. General Problem Solver (Find Roots, Solve DLP)")
        print("5. Solve Specific Problem (p=11, g=2, ...)")
        print("\n0. Back to Main Menu")
        
        choice = input("\nEnter choice: ").strip()
        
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
        
        elif choice == "4":
            handle_homework_solvers()
            
        elif choice == "5":
            solve_specific_problem()

        elif choice == "0":
            break
            
        else:
            print("[Error] Invalid choice.")
        
        input("\nPress Enter to continue...")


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
    # You can now choose to test or run the handler
    # test_diffie_hellman()
    handle_diffie_hellman()