"""
Product Ciphers - Combining multiple ciphers for enhanced security.
A simple example of combining substitution ciphers.
"""

from utils.formatting_utils import print_section_header, print_step_header


def product_cipher_encrypt(plaintext, keyword):
    """Encrypt using product cipher (addition mod 26)."""
    print_section_header("Product Cipher Encryption")
    
    # Step 1: Write plaintext in int values A=0, B=1,...,Z=25
    plaintext = plaintext.replace(" ", "").upper()
    plain_nums = [ord(c) - ord('A') for c in plaintext if c.isalpha()]
    print_step_header(1, "Convert Plaintext to Numbers")
    print(f"  Plaintext: {plaintext}")
    print(f"  Numeric values: {plain_nums}")
    
    # Write keyword in int values A=0, B=1,...,Z=25
    keyword = keyword.replace(" ", "").upper()
    key_nums = [ord(c) - ord('A') for c in keyword if c.isalpha()]
    print_step_header(2, "Convert Keyword to Numbers")
    print(f"  Keyword: {keyword}")
    print(f"  Numeric values: {key_nums}")
    
    # Extend keyword to match plaintext length
    if len(key_nums) < len(plain_nums):
        key_nums = (key_nums * ((len(plain_nums) // len(key_nums)) + 1))[:len(plain_nums)]
    
    # Add values
    print_step_header(3, "Add Plaintext and Keyword Values")
    added = [(p + k) for p, k in zip(plain_nums, key_nums)]
    print("  Plaintext nums:  ", end="")
    for num in plain_nums:
        print(f"{num:3d}", end="")
    print()
    print("  Keyword nums:    ", end="")
    for num in key_nums[:len(plain_nums)]:
        print(f"{num:3d}", end="")
    print()
    print("  Added values:    ", end="")
    for num in added:
        print(f"{num:3d}", end="")
    print()
    
    # Apply mod 26
    print_step_header(4, "Apply Modulo 26")
    modded = [x % 26 for x in added]
    print("  Mod 26 values:   ", end="")
    for num in modded:
        print(f"{num:3d}", end="")
    print()
    
    # Convert back to letters
    final_ciphertext = ''.join(chr(n + ord('A')) for n in modded)
    
    print_section_header("Result")
    print(f"  Ciphertext: {final_ciphertext}")
    
    return final_ciphertext


def product_cipher_decrypt(ciphertext, keyword):
    """Decrypt using product cipher (subtraction mod 26)."""
    print_section_header("Product Cipher Decryption")
    
    # Step 1: Write ciphertext in int values A=0, B=1,...,Z=25
    ciphertext = ciphertext.replace(" ", "").upper()
    cipher_nums = [ord(c) - ord('A') for c in ciphertext if c.isalpha()]
    print_step_header(1, "Convert Ciphertext to Numbers")
    print(f"  Ciphertext: {ciphertext}")
    print(f"  Numeric values: {cipher_nums}")
    
    # Write keyword in int values A=0, B=1,...,Z=25
    keyword = keyword.replace(" ", "").upper()
    key_nums = [ord(c) - ord('A') for c in keyword if c.isalpha()]
    print_step_header(2, "Convert Keyword to Numbers")
    print(f"  Keyword: {keyword}")
    print(f"  Numeric values: {key_nums}")
    
    # Extend keyword to match ciphertext length
    if len(key_nums) < len(cipher_nums):
        key_nums = (key_nums * ((len(cipher_nums) // len(key_nums)) + 1))[:len(cipher_nums)]
    
    # Subtract values
    print_step_header(3, "Subtract Keyword from Ciphertext Values")
    subtracted = [(c - k) for c, k in zip(cipher_nums, key_nums)]
    print("  Cipher nums:     ", end="")
    for num in cipher_nums:
        print(f"{num:3d}", end="")
    print()
    print("  Keyword nums:    ", end="")
    for num in key_nums[:len(cipher_nums)]:
        print(f"{num:3d}", end="")
    print()
    print("  Subtracted vals: ", end="")
    for num in subtracted:
        print(f"{num:3d}", end="")
    print()
    
    # Apply mod 26
    print_step_header(4, "Apply Modulo 26")
    modded = [(x % 26) for x in subtracted]
    print("  Mod 26 values:   ", end="")
    for num in modded:
        print(f"{num:3d}", end="")
    print()
    
    # Convert back to letters
    final_plaintext = ''.join(chr(n + ord('A')) for n in modded)
    
    print_section_header("Result")
    print(f"  Plaintext: {final_plaintext}")
    
    return final_plaintext


def test_product_cipher():
    """Test Product Cipher encryption and decryption."""
    print("=" * 70)
    print("PRODUCT CIPHER TEST SUITE")
    print("=" * 70)
    
    # Test 1: Simple case
    print("\nTest 1: Simple Encryption/Decryption")
    plaintext1 = "HELLO"
    keyword1 = "WORLD"
    
    ciphertext1 = product_cipher_encrypt(plaintext1, keyword1)
    decrypted1 = product_cipher_decrypt(ciphertext1, keyword1)
    
    test1_pass = plaintext1 == decrypted1
    print(f"\n  Round-trip: {'✓ PASS' if test1_pass else '✗ FAIL'}")
    print(f"    Original:  '{plaintext1}'")
    print(f"    Decrypted: '{decrypted1}'")
    
    # Test 2: Longer text
    print("\nTest 2: Longer Text")
    plaintext2 = "CRYPTOGRAPHY"
    keyword2 = "SECRET"
    
    ciphertext2 = product_cipher_encrypt(plaintext2, keyword2)
    decrypted2 = product_cipher_decrypt(ciphertext2, keyword2)
    
    test2_pass = plaintext2 == decrypted2
    print(f"\n  Round-trip: {'✓ PASS' if test2_pass else '✗ FAIL'}")
    
    # Test 3: Known example from code
    print("\nTest 3: Known Example")
    plaintext3 = "HOWAREYOU"
    keyword3 = "NCBTZQARX"
    
    ciphertext3 = product_cipher_encrypt(plaintext3, keyword3)
    decrypted3 = product_cipher_decrypt(ciphertext3, keyword3)
    
    test3_pass = plaintext3 == decrypted3
    print(f"\n  Round-trip: {'✓ PASS' if test3_pass else '✗ FAIL'}")
    
    print("\n" + "=" * 70)
    all_pass = test1_pass and test2_pass and test3_pass
    print(f"OVERALL: {'✓ ALL TESTS PASSED' if all_pass else '✗ SOME TESTS FAILED'}")
    print("=" * 70)
    return all_pass


def handle_product_cipher(mode):
    """CLI handler for product cipher."""
    if mode == "e":
        plaintext = input("Enter plaintext: ")
        keyword = input("Enter keyword: ")
        product_cipher_encrypt(plaintext, keyword)
    else:
        ciphertext = input("Enter ciphertext: ")
        keyword = input("Enter keyword: ")
        product_cipher_decrypt(ciphertext, keyword)


if __name__ == "__main__":
    test_product_cipher()

