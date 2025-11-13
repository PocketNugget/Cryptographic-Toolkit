"""
Main entry point for the Cryptographic Toolkit.
Provides a menu-driven interface to access all cryptographic solvers.
"""

import sys
from utils.formatting_utils import print_section_header, clear_screen
from utils.math_tools import gcd, extended_euclidean, poly_gcd
from SymmetricCiphers.classical_ciphers import (
    caesar_cipher,
    monoalphabetic_substitution,
    handle_playfair_cipher,
    vigenere_cipher,
    rail_fence_cipher,
    row_transposition_cipher,
)
from SymmetricCiphers.DES import handle_des, handle_3des, self_test_des
from SymmetricCiphers.AES import handle_aes
from SymmetricCiphers.product_ciphers import handle_product_cipher
from SymmetricCiphers.stream_cipher import handle_rc4
from SymmetricCiphers.block_modes import handle_block_modes
from AsymmetricCiphers.RSA import handle_rsa
from AsymmetricCiphers.diffie_hellman import handle_diffie_hellman
from Cryptanalysis.frequency_analysis import handle_frequency_analysis


def handle_math_tools():
    """Handler for mathematical tools submenu."""
    while True:
        print_section_header("Mathematical Tools")
        print("1. Euclidean GCD Algorithm")
        print("2. Extended Euclidean Algorithm (Multiplicative Inverse)")
        print("3. Polynomial GCD over GF(2)")
        print("0. Back to Main Menu")
        choice = input("> ")

        if choice == "1":
            try:
                a = int(input("Enter first integer (a): "))
                b = int(input("Enter second integer (b): "))
                print(f"Result: GCD({a}, {b}) = {gcd(a, b)}")
            except ValueError:
                print("[Error] Invalid input.")
        elif choice == "2":
            try:
                m = int(input("Enter modulus (m): "))
                b = int(input("Enter number to find inverse for (b): "))
                print(
                    f"Result: The multiplicative inverse of {b} mod {m} is {extended_euclidean(m, b)}"
                )
            except (ValueError, TypeError) as e:
                print(f"[Error] {e}")
        elif choice == "3":
            try:
                f_hex = input("Enter first polynomial in hex: ")
                g_hex = input("Enter second polynomial in hex: ")
                f_int = int(f_hex, 16)
                g_int = int(g_hex, 16)
                result = poly_gcd(f_int, g_int)
                print(f"Result: GCD is {hex(result)} ({bin(result)})")
            except ValueError:
                print("[Error] Invalid hex input.")
        elif choice == "0":
            break
        else:
            print("[Error] Invalid choice.")
        input("\nPress Enter to continue...")
        clear_screen()


def main_menu():
    """Main menu for the toolkit."""
    menu_map = {
        "1": ("Caesar Cipher", lambda: caesar_cipher("e")),
        "2": ("Caesar Cipher (Decrypt)", lambda: caesar_cipher("d")),
        "3": ("Monoalphabetic Cipher", lambda: monoalphabetic_substitution("e")),
        "4": (
            "Monoalphabetic Cipher (Decrypt)",
            lambda: monoalphabetic_substitution("d"),
        ),
        "5": ("Playfair Cipher", lambda: handle_playfair_cipher("e")),
        "6": ("Playfair Cipher (Decrypt)", lambda: handle_playfair_cipher("d")),
        "7": ("Vigenère Cipher", lambda: vigenere_cipher("e")),
        "8": ("Vigenère Cipher (Decrypt)", lambda: vigenere_cipher("d")),
        "9": ("Rail Fence Cipher", lambda: rail_fence_cipher("e")),
        "10": ("Rail Fence Cipher (Decrypt)", lambda: rail_fence_cipher("d")),
        "11": ("Row Transposition Cipher", lambda: row_transposition_cipher("e")),
        "12": (
            "Row Transposition Cipher (Decrypt)",
            lambda: row_transposition_cipher("d"),
        ),
        "13": ("DES", handle_des),
        "14": ("3DES", handle_3des),
        "15": ("AES", handle_aes),
        "16": ("Block Cipher Modes", handle_block_modes),
        "17": ("Product Cipher", lambda: handle_product_cipher("e")),
        "18": ("Product Cipher (Decrypt)", lambda: handle_product_cipher("d")),
        "19": ("RC4 Stream Cipher", lambda: handle_rc4("e")),
        "20": ("RC4 Stream Cipher (Decrypt)", lambda: handle_rc4("d")),
        "21": ("RSA", handle_rsa),
        "22": ("Diffie-Hellman Key Exchange", handle_diffie_hellman),
        "23": ("Mathematical Tools", handle_math_tools),
        "24": ("Frequency Analysis Attack", handle_frequency_analysis),
        "0": ("Exit", sys.exit),
    }

    while True:
        clear_screen()
        print_section_header("Cryptographic Toolkit")
        print("--- Substitution Ciphers ---")
        print(" 1. Encrypt with Caesar Cipher")
        print(" 2. Decrypt with Caesar Cipher")
        print(" 3. Encrypt with Monoalphabetic Cipher")
        print(" 4. Decrypt with Monoalphabetic Cipher")
        print(" 5. Encrypt with Playfair Cipher")
        print(" 6. Decrypt with Playfair Cipher")
        print(" 7. Encrypt with Vigenère Cipher")
        print(" 8. Decrypt with Vigenère Cipher")
        print("\n--- Transposition Ciphers ---")
        print(" 9. Encrypt with Rail Fence Cipher")
        print("10. Decrypt with Rail Fence Cipher")
        print("11. Encrypt with Row Transposition Cipher")
        print("12. Decrypt with Row Transposition Cipher")
        print("\n--- Block Ciphers ---")
        print("13. DES (Encrypt/Decrypt)")
        print("14. 3DES (Encrypt/Decrypt)")
        print("15. AES (Encrypt/Decrypt)")
        print("16. Block Cipher Modes (ECB, CBC, CFB, OFB, CTR)")
        print("17. Product Cipher")
        print("18. Product Cipher (Decrypt)")
        print("\n--- Stream Ciphers ---")
        print("19. RC4 Stream Cipher (Encrypt)")
        print("20. RC4 Stream Cipher (Decrypt)")
        print("\n--- Asymmetric Ciphers ---")
        print("21. RSA (Key Generation, Encrypt, Decrypt)")
        print("22. Diffie-Hellman Key Exchange")
        print("\n--- Tools ---")
        print("23. Mathematical Tools")
        print("24. Frequency Analysis Attack")
        print("\n 0. Exit")

        choice = input("\nEnter your choice: ")

        if choice in menu_map:
            clear_screen()
            print_section_header(menu_map[choice][0])
            menu_map[choice][1]()
            input("\nPress Enter to return to the main menu...")
        else:
            print("\n[Error] Invalid choice. Please try again.")
            input("Press Enter to continue...")


if __name__ == "__main__":
    try:
        self_test_des()
        input("\nPress Enter to start the toolkit...")
        main_menu()
    except KeyboardInterrupt:
        print("\nExiting program. Goodbye!")
        sys.exit(0)

