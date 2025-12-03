"""
Main entry point for the Cryptographic Toolkit.
Provides a menu-driven interface to access all cryptographic solvers.
"""

import sys
from utils.formatting_utils import print_section_header, clear_screen, Colors, print_error
from utils.math_tools import gcd, extended_euclidean, poly_gcd, modular_exponentiation
from SymmetricCiphers.classical_ciphers import (
    caesar_cipher,
    monoalphabetic_substitution,
    handle_playfair_cipher,
    vigenere_cipher,
    rail_fence_cipher,
    row_transposition_cipher,
)
from SymmetricCiphers.DES import handle_des, handle_3des
from SymmetricCiphers.AES import handle_aes
from SymmetricCiphers.product_ciphers import handle_product_cipher
from SymmetricCiphers.stream_cipher import handle_rc4
from SymmetricCiphers.block_modes import handle_block_modes
from AsymmetricCiphers.RSA import handle_rsa
from AsymmetricCiphers.diffie_hellman import handle_diffie_hellman
from AsymmetricCiphers.ecdh import handle_ecdh
from MessageAuthentication.sha512 import handle_sha512
from Cryptanalysis.frequency_analysis import handle_frequency_analysis
from utils.radix64 import handle_radix64


def handle_math_tools():
    """Handler for mathematical tools submenu."""
    while True:
        print_section_header("Mathematical Tools")
        print(f"{Colors.BOLD}1.{Colors.ENDC} Euclidean GCD Algorithm")
        print(f"{Colors.BOLD}2.{Colors.ENDC} Extended Euclidean Algorithm (Multiplicative Inverse)")
        print(f"{Colors.BOLD}3.{Colors.ENDC} Polynomial GCD over GF(2)")
        print(f"{Colors.BOLD}4.{Colors.ENDC} Modular Exponentiation (a^b mod m)")
        print(f"{Colors.BOLD}0.{Colors.ENDC} Back to Main Menu")
        choice = input(f"\n{Colors.GREEN}> {Colors.ENDC}")

        if choice == "1":
            try:
                a = int(input("Enter first integer (a): "))
                b = int(input("Enter second integer (b): "))
                print(f"Result: GCD({a}, {b}) = {gcd(a, b)}")
            except ValueError:
                print_error("Invalid input.")
        elif choice == "2":
            try:
                m = int(input("Enter modulus (m): "))
                b = int(input("Enter number to find inverse for (b): "))
                print(
                    f"Result: The multiplicative inverse of {b} mod {m} is {extended_euclidean(m, b)}"
                )
            except (ValueError, TypeError) as e:
                print_error(f"{e}")
        elif choice == "3":
            try:
                f_hex = input("Enter first polynomial in hex: ")
                g_hex = input("Enter second polynomial in hex: ")
                f_int = int(f_hex, 16)
                g_int = int(g_hex, 16)
                result = poly_gcd(f_int, g_int)
                print(f"Result: GCD is {hex(result)} ({bin(result)})")
            except ValueError:
                print_error("Invalid hex input.")
        elif choice == "4":
            try:
                base = int(input("Enter base (a): "))
                exponent = int(input("Enter exponent (b): "))
                modulus = int(input("Enter modulus (m): "))
                result = modular_exponentiation(base, exponent, modulus)
                print(f"Result: {base}^{exponent} mod {modulus} = {result}")
            except ValueError:
                print_error("Invalid input.")
        elif choice == "0":
            break
        else:
            print_error("Invalid choice.")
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
        "23": ("Elliptic Curve Diffie-Hellman (ECDH)", handle_ecdh),
        "24": ("SHA-512 Hash", handle_sha512),
        "25": ("Mathematical Tools", handle_math_tools),
        "26": ("Frequency Analysis Attack", handle_frequency_analysis),
        "27": ("Radix-64 (Base64) Encoding", handle_radix64),
        "0": ("Exit", sys.exit),
    }

    while True:
        clear_screen()
        print_section_header("Cryptographic Toolkit")
        
        print(f"{Colors.HEADER}--- Substitution Ciphers ---{Colors.ENDC}")
        print(f" {Colors.BOLD}1.{Colors.ENDC} Encrypt with Caesar Cipher")
        print(f" {Colors.BOLD}2.{Colors.ENDC} Decrypt with Caesar Cipher")
        print(f" {Colors.BOLD}3.{Colors.ENDC} Encrypt with Monoalphabetic Cipher")
        print(f" {Colors.BOLD}4.{Colors.ENDC} Decrypt with Monoalphabetic Cipher")
        print(f" {Colors.BOLD}5.{Colors.ENDC} Encrypt with Playfair Cipher")
        print(f" {Colors.BOLD}6.{Colors.ENDC} Decrypt with Playfair Cipher")
        print(f" {Colors.BOLD}7.{Colors.ENDC} Encrypt with Vigenère Cipher")
        print(f" {Colors.BOLD}8.{Colors.ENDC} Decrypt with Vigenère Cipher")
        
        print(f"\n{Colors.HEADER}--- Transposition Ciphers ---{Colors.ENDC}")
        print(f" {Colors.BOLD}9.{Colors.ENDC} Encrypt with Rail Fence Cipher")
        print(f"{Colors.BOLD}10.{Colors.ENDC} Decrypt with Rail Fence Cipher")
        print(f"{Colors.BOLD}11.{Colors.ENDC} Encrypt with Row Transposition Cipher")
        print(f"{Colors.BOLD}12.{Colors.ENDC} Decrypt with Row Transposition Cipher")
        
        print(f"\n{Colors.HEADER}--- Block Ciphers ---{Colors.ENDC}")
        print(f"{Colors.BOLD}13.{Colors.ENDC} DES (Encrypt/Decrypt)")
        print(f"{Colors.BOLD}14.{Colors.ENDC} 3DES (Encrypt/Decrypt)")
        print(f"{Colors.BOLD}15.{Colors.ENDC} AES (Encrypt/Decrypt)")
        print(f"{Colors.BOLD}16.{Colors.ENDC} Block Cipher Modes (ECB, CBC, CFB, OFB, CTR)")
        print(f"{Colors.BOLD}17.{Colors.ENDC} Product Cipher")
        print(f"{Colors.BOLD}18.{Colors.ENDC} Product Cipher (Decrypt)")
        
        print(f"\n{Colors.HEADER}--- Stream Ciphers ---{Colors.ENDC}")
        print(f"{Colors.BOLD}19.{Colors.ENDC} RC4 Stream Cipher (Encrypt)")
        print(f"{Colors.BOLD}20.{Colors.ENDC} RC4 Stream Cipher (Decrypt)")
        
        print(f"\n{Colors.HEADER}--- Asymmetric Ciphers ---{Colors.ENDC}")
        print(f"{Colors.BOLD}21.{Colors.ENDC} RSA (Key Generation, Encrypt, Decrypt, Sign, Verify)")
        print(f"{Colors.BOLD}22.{Colors.ENDC} Diffie-Hellman Key Exchange")
        print(f"{Colors.BOLD}23.{Colors.ENDC} Elliptic Curve Diffie-Hellman (ECDH)")
        
        print(f"\n{Colors.HEADER}--- Message Authentication ---{Colors.ENDC}")
        print(f"{Colors.BOLD}24.{Colors.ENDC} SHA-512 Hash")
        
        print(f"\n{Colors.HEADER}--- Tools ---{Colors.ENDC}")
        print(f"{Colors.BOLD}25.{Colors.ENDC} Mathematical Tools")
        print(f"{Colors.BOLD}26.{Colors.ENDC} Frequency Analysis Attack")
        print(f"{Colors.BOLD}27.{Colors.ENDC} Radix-64 (Base64) Encoding")
        
        print(f"\n {Colors.BOLD}0.{Colors.ENDC} Exit")

        choice = input(f"\n{Colors.GREEN}Enter your choice: {Colors.ENDC}")

        if choice in menu_map:
            clear_screen()
            print_section_header(menu_map[choice][0])
            menu_map[choice][1]()
            input("\nPress Enter to return to the main menu...")
        else:
            print_error("Invalid choice. Please try again.")
            input("Press Enter to continue...")


if __name__ == "__main__":
    try:
        main_menu()
    except KeyboardInterrupt:
        print("\nExiting program. Goodbye!")
        sys.exit(0)

