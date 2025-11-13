"""
AES Algorithm - Complete Practical Examples
==============================================

This file demonstrates practical usage of the AES implementation,
with detailed step-by-step examples.

See AES_Educational_Algorithm.py for theoretical details.
"""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../../')))

from SymmetricCiphers.AES import handle_aes

# ============================================================================
# EXAMPLE 1: Basic AES Encryption/Decryption
# ============================================================================

def example_1_basic_usage():
    """
    Basic example showing how to use the AES implementation.
    """
    print("=" * 80)
    print("EXAMPLE 1: BASIC AES ENCRYPTION/DECRYPTION")
    print("=" * 80)
    
    # The handle_aes() function provides an interactive interface
    print("\nTo encrypt a message with AES:")
    print("1. Run: python maincode.py")
    print("2. Select option 15 (AES)")
    print("3. Choose encryption mode (ECB, CBC, etc.)")
    print("4. Enter plaintext and key")
    print("5. System will display step-by-step encryption process")
    
    print("\nKey sizes supported:")
    print("  • AES-128: 128-bit key (16 bytes) → 10 rounds")
    print("  • AES-192: 192-bit key (24 bytes) → 12 rounds")
    print("  • AES-256: 256-bit key (32 bytes) → 14 rounds")
    
    print("\nExample key lengths:")
    print("  • 16 bytes (128 bits):  '0123456789ABCDEF'")
    print("  • 24 bytes (192 bits):  '0123456789ABCDEF01234567'")
    print("  • 32 bytes (256 bits):  '0123456789ABCDEF0123456789ABCDEF'")


# ============================================================================
# EXAMPLE 2: Understanding State Matrix
# ============================================================================

def example_2_state_matrix():
    """
    Explain how plaintext is arranged into the AES state matrix.
    """
    print("\n" + "=" * 80)
    print("EXAMPLE 2: AES STATE MATRIX (Column-Major Order)")
    print("=" * 80)
    
    plaintext = "Hello World!!!!"  # 16 characters = 16 bytes
    plaintext_bytes = plaintext.encode('utf-8')
    
    print(f"\nPlaintext: '{plaintext}'")
    print(f"Hex representation: {' '.join(f'{b:02X}' for b in plaintext_bytes)}")
    
    print("\nState Matrix Arrangement (Column-Major Order):")
    print("""
    Plaintext bytes indexed: P0, P1, P2, ..., P15
    
    P = [P0, P1, P2, P3, P4, P5, P6, P7, P8, P9, P10, P11, P12, P13, P14, P15]
    
    State Matrix (4x4):
    | P0  | P4  | P8  | P12 |
    | P1  | P5  | P9  | P13 |
    | P2  | P6  | P10 | P14 |
    | P3  | P7  | P11 | P15 |
    
    For 'Hello World!!!!'
    H(48) e(65) l(6C) l(6C) o(6F) ' '(20) W(57) o(6F) r(72) l(6C) d(64) !(21) !(21) !(21) !(21)
    
    As matrix:
    | 48 | 6F | 72 | 21 |   (H, o, r, !)
    | 65 | 20 | 6C | 21 |   (e, space, l, !)
    | 6C | 57 | 64 | 21 |   (l, W, d, !)
    | 6C | 6F | 21 | 21 |   (l, o, !, !)
    """)
    
    print("\nWhy Column-Major Order?")
    print("  • Makes column operations (MixColumns) more efficient")
    print("  • Natural alignment for state transformations")
    print("  • Specified in FIPS 197 standard")


# ============================================================================
# EXAMPLE 3: SubBytes Transformation
# ============================================================================

def example_3_subbytes():
    """
    Detailed example of the SubBytes transformation.
    """
    print("\n" + "=" * 80)
    print("EXAMPLE 3: SUBBYTES TRANSFORMATION (S-box Substitution)")
    print("=" * 80)
    
    # Standard AES S-box (first 32 values for demonstration)
    sbox_example = [
        0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
        0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    ]
    
    print("\nSubBytes replaces each byte with an S-box value.")
    print("The S-box is a 256-byte lookup table (16x16 matrix)")
    
    print("\nExample lookups:")
    test_values = [0x00, 0x01, 0x19, 0x53, 0xFF]
    for val in test_values:
        row = val >> 4      # High nibble (most significant 4 bits)
        col = val & 0x0F    # Low nibble (least significant 4 bits)
        # For demo, use example sbox
        if val < len(sbox_example):
            result = sbox_example[val]
            print(f"  0x{val:02X} → S-box[{row}][{col:X}] → 0x{result:02X}")
        else:
            print(f"  0x{val:02X} → S-box[{row}][{col:X}] → 0x{(val+1)&0xFF:02X} (example)")
    
    print("\nS-box Properties:")
    print("  • Each byte maps to unique byte (bijective)")
    print("  • Non-linear (no mathematical relationship)")
    print("  • Designed to resist differential/linear cryptanalysis")
    print("  • Created from GF(2^8) multiplicative inverse + affine transform")
    
    print("\nConstruction Details:")
    print("  Irreducible polynomial: m(x) = x^8 + x^4 + x^3 + x + 1 = 0x11B")
    print("  For each byte b:")
    print("    1. Compute multiplicative inverse in GF(2^8)")
    print("    2. Apply affine transformation (8x8 matrix multiplication in GF(2))")
    print("    3. XOR with constant 0x63 = [1,1,0,0,0,1,1,0]")


# ============================================================================
# EXAMPLE 4: ShiftRows Transformation
# ============================================================================

def example_4_shiftrows():
    """
    Detailed example of the ShiftRows transformation.
    """
    print("\n" + "=" * 80)
    print("EXAMPLE 4: SHIFTROWS TRANSFORMATION (Cyclic Row Shifts)")
    print("=" * 80)
    
    print("\nShiftRows shifts each row cyclically to the left:")
    print("  • Row 0: Shift 0 positions (no change)")
    print("  • Row 1: Shift 1 position left")
    print("  • Row 2: Shift 2 positions left")
    print("  • Row 3: Shift 3 positions left")
    
    print("\nExample:")
    print("""
    Before ShiftRows:
    | a0 b0 c0 d0 |
    | a1 b1 c1 d1 |
    | a2 b2 c2 d2 |
    | a3 b3 c3 d3 |
    
    After ShiftRows:
    | a0 b0 c0 d0 |    (row 0: no shift)
    | b1 c1 d1 a1 |    (row 1: shift left 1)
    | c2 d2 a2 b2 |    (row 2: shift left 2)
    | d3 a3 b3 c3 |    (row 3: shift left 3)
    """)
    
    print("\nPurpose:")
    print("  • Provides diffusion across columns")
    print("  • Ensures that each column affects all other columns")
    print("  • Combined with MixColumns for strong diffusion")
    print("  • Each output byte depends on 4 different input bytes")
    
    print("\nInverse Operation (for decryption):")
    print("  • Row 0: Shift 0 positions (no change)")
    print("  • Row 1: Shift 3 positions left (equivalent to 1 right)")
    print("  • Row 2: Shift 2 positions left (equivalent to 2 right)")
    print("  • Row 3: Shift 1 position left (equivalent to 3 right)")


# ============================================================================
# EXAMPLE 5: MixColumns Transformation
# ============================================================================

def example_5_mixcolumns():
    """
    Detailed example of the MixColumns transformation.
    """
    print("\n" + "=" * 80)
    print("EXAMPLE 5: MIXCOLUMNS TRANSFORMATION (Galois Field Mixing)")
    print("=" * 80)
    
    print("\nMixColumns uses matrix multiplication in GF(2^8).")
    print("Each column is treated as a polynomial in GF(2^8).")
    
    print("\nForward Transformation Matrix:")
    print("""
    | 0x02  0x03  0x01  0x01 |
    | 0x01  0x02  0x03  0x01 |
    | 0x01  0x01  0x02  0x03 |
    | 0x03  0x01  0x01  0x02 |
    """)
    
    print("\nExample Calculation for first column element:")
    print("""
    If input column = [d0, d1, d2, d3]:
    
    d0' = (0x02 ⊗ d0) ⊕ (0x03 ⊗ d1) ⊕ (0x01 ⊗ d2) ⊕ (0x01 ⊗ d3)
    
    Where:
    ⊗ = GF(2^8) multiplication
    ⊕ = XOR operation
    """)
    
    print("\nGalois Field Multiplication Rules:")
    print("  • 0x01 ⊗ x = x")
    print("  • 0x02 ⊗ x = x << 1 (with reduction if overflow)")
    print("  • 0x03 ⊗ x = (0x02 ⊗ x) ⊕ x")
    print("  • 0x09 ⊗ x = (0x08 ⊗ x) ⊕ x")
    print("  • Reduction: if high bit set, XOR with 0x1B")
    
    print("\nReduction Polynomial:")
    print("  m(x) = x^8 + x^4 + x^3 + x + 1 = 0x11B")
    
    print("\nInverse Transformation Matrix (for decryption):")
    print("""
    | 0x0E  0x0B  0x0D  0x09 |
    | 0x09  0x0E  0x0B  0x0D |
    | 0x0D  0x09  0x0E  0x0B |
    | 0x0B  0x0D  0x09  0x0E |
    
    Property: Forward × Inverse = Identity Matrix
    """)
    
    print("\nPurpose:")
    print("  • Diffusion within each column")
    print("  • Output byte depends on all 4 input bytes in column")
    print("  • Together with ShiftRows: full state mixing")
    print("  • Critical for security against linear/differential attacks")


# ============================================================================
# EXAMPLE 6: AddRoundKey Transformation
# ============================================================================

def example_6_addroundkey():
    """
    Detailed example of the AddRoundKey transformation.
    """
    print("\n" + "=" * 80)
    print("EXAMPLE 6: ADDROUNDKEY TRANSFORMATION (Key XOR)")
    print("=" * 80)
    
    print("\nAddRoundKey XORs the state with round key bytes.")
    
    print("\nExample:")
    state_byte = 0x87
    key_byte = 0xA5
    result = state_byte ^ key_byte
    
    print(f"  State byte:  0x{state_byte:02X} = {bin(state_byte)}")
    print(f"  Key byte:    0x{key_byte:02X} = {bin(key_byte)}")
    print(f"  Result:      0x{result:02X} = {bin(result)}")
    print(f"  Calculation: {state_byte:08b} ⊕ {key_byte:08b} = {result:08b}")
    
    print("\nRound Key Schedule:")
    print("  • AES-128: 128-bit key → 44 words (176 bytes)")
    print("              1 round key + 10 round keys (10 rounds)")
    print("              Initial + 9 main rounds + 1 final round")
    print("")
    print("  • AES-192: 192-bit key → 52 words (208 bytes)")
    print("              1 round key + 12 round keys (12 rounds)")
    print("")
    print("  • AES-256: 256-bit key → 60 words (240 bytes)")
    print("              1 round key + 14 round keys (14 rounds)")
    
    print("\nKey Schedule Properties:")
    print("  • Derived from original key using key expansion algorithm")
    print("  • Uses rotation, S-box substitution, and XOR operations")
    print("  • Each round key is unique")
    print("  • Provides key-dependent mixing at every round")
    
    print("\nAddRoundKey Properties:")
    print("  • Only step that uses the encryption key")
    print("  • XOR is reversible: A ⊕ B ⊕ B = A")
    print("  • Used in both encryption and decryption")
    print("  • Essential for making ciphertext key-dependent")


# ============================================================================
# EXAMPLE 7: Complete Round Structure
# ============================================================================

def example_7_round_structure():
    """
    Explain the complete round structure of AES.
    """
    print("\n" + "=" * 80)
    print("EXAMPLE 7: AES ROUND STRUCTURE")
    print("=" * 80)
    
    print("\nAES-128 Round Structure (10 rounds total):")
    print("""
    Initial Round:
    1. AddRoundKey (with round key k0)
    
    Main Rounds (9 rounds):
    For each round i = 1 to 9:
    1. SubBytes (S-box substitution)
    2. ShiftRows (row rotation)
    3. MixColumns (column mixing)
    4. AddRoundKey (with round key ki)
    
    Final Round (no MixColumns):
    1. SubBytes
    2. ShiftRows
    3. AddRoundKey (with round key k10)
    """)
    
    print("\nAES-192 Round Structure:")
    print("  Initial Round: 1 AddRoundKey")
    print("  Main Rounds: 11 rounds of (SB, SR, MC, ARK)")
    print("  Final Round: SB, SR, ARK")
    print("")
    
    print("AES-256 Round Structure:")
    print("  Initial Round: 1 AddRoundKey")
    print("  Main Rounds: 13 rounds of (SB, SR, MC, ARK)")
    print("  Final Round: SB, SR, ARK")
    
    print("\nWhy Different Round Counts?")
    print("  • Larger keys require more rounds for security")
    print("  • Each round adds diffusion/confusion")
    print("  • 10 rounds sufficient for 128-bit key")
    print("  • 12 rounds for 192-bit key")
    print("  • 14 rounds for 256-bit key")
    
    print("\nWhy No MixColumns in Final Round?")
    print("  • Would not affect output (only affects next input)")
    print("  • Saves computation without losing security")
    print("  • Makes decryption more efficient")


# ============================================================================
# EXAMPLE 8: Security Properties
# ============================================================================

def example_8_security():
    """
    Explain AES security properties.
    """
    print("\n" + "=" * 80)
    print("EXAMPLE 8: AES SECURITY PROPERTIES")
    print("=" * 80)
    
    print("\nConfusion (SubBytes):")
    print("  • Non-linear byte substitution via S-box")
    print("  • Each output bit depends on all input bits")
    print("  • Breaks statistical relationship between plaintext and ciphertext")
    print("  • Resists linear cryptanalysis")
    
    print("\nDiffusion (ShiftRows + MixColumns):")
    print("  • ShiftRows: spreads plaintext across columns")
    print("  • MixColumns: spreads plaintext across rows")
    print("  • One bit change affects entire state")
    print("  • Branch number = 5 (maximum diffusion)")
    print("  • After 2 rounds: all output bits depend on all input bits")
    
    print("\nKey Dependency (AddRoundKey):")
    print("  • Every round depends on encryption key")
    print("  • Round keys derived from original key")
    print("  • Each round key is unique and key-dependent")
    print("  • Makes brute force attacks necessary")
    
    print("\nResistance to Attacks:")
    print("  ✓ Linear cryptanalysis: Broken by non-linearity")
    print("  ✓ Differential cryptanalysis: Defeated by diffusion")
    print("  ✓ Related-key attacks: Multiple rounds prevent this")
    print("  ✓ Time/space: Efficient implementations in software/hardware")
    print("  ✓ Algebraic attacks: GF(2^8) operations add complexity")
    
    print("\nSecurity Levels:")
    print("  • AES-128: Provides ~128 bits of security (2^128 resistance)")
    print("  • AES-192: Provides ~192 bits of security (2^192 resistance)")
    print("  • AES-256: Provides ~256 bits of security (2^256 resistance)")
    
    print("\nSecond Preimage Resistance:")
    print("  • Impossible to find different plaintext → same ciphertext")
    print("  • Would require finding key without known plaintext-ciphertext pair")
    print("  • Computationally infeasible for all practical purposes")


# ============================================================================
# MAIN EXECUTION
# ============================================================================

def main():
    """Run all examples."""
    examples = [
        ("Basic Usage", example_1_basic_usage),
        ("State Matrix", example_2_state_matrix),
        ("SubBytes", example_3_subbytes),
        ("ShiftRows", example_4_shiftrows),
        ("MixColumns", example_5_mixcolumns),
        ("AddRoundKey", example_6_addroundkey),
        ("Round Structure", example_7_round_structure),
        ("Security Properties", example_8_security),
    ]
    
    print("\n" + "=" * 80)
    print("AES ALGORITHM - COMPLETE PRACTICAL EXAMPLES")
    print("=" * 80)
    print("\nAvailable examples:")
    for i, (name, _) in enumerate(examples, 1):
        print(f"  {i}. {name}")
    print(f"  0. Run all examples")
    print("  q. Quit")
    
    while True:
        choice = input("\nSelect an example (0-8, q): ").strip().lower()
        
        if choice == 'q':
            print("Exiting...")
            break
        elif choice == '0':
            for _, func in examples:
                func()
                input("\nPress Enter to continue...")
        else:
            try:
                idx = int(choice) - 1
                if 0 <= idx < len(examples):
                    examples[idx][1]()
                else:
                    print("Invalid choice. Please try again.")
            except ValueError:
                print("Invalid input. Please enter a number or 'q'.")


if __name__ == "__main__":
    main()
