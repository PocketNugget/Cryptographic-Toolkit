"""
DES (Data Encryption Standard) and 3DES implementations with step-by-step solutions.
"""

from utils.formatting_utils import (
    print_section_header,
    print_step_header,
    print_binary_data,
    format_binary_grouped,
    hex_string_to_binary_list,
    binary_to_hex,
)

# --- DES Constants (Corrected according to FIPS-46-3) ---

S1 = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
    [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
    [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
    [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
]
S2 = [
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
    [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
    [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
    [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
]
S3 = [
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
    [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
    [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
    [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
]
S4 = [
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
    [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
    [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
    [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
]
S5 = [
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
    [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
    [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
    [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
]
S6 = [
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
    [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
    [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
    [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
]
S7 = [
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
    [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
    [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
    [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
]
S8 = [
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
    [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
    [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
    [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
]
S_BOXES = [S1, S2, S3, S4, S5, S6, S7, S8]
IP_table = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
]
IP_inverse_table = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
]
E_table = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11,
    12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21,
    22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
]
P_table = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
]
PC1_table = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2,
    59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39,
    31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37,
    29, 21, 13, 5, 28, 20, 12, 4,
]
PC2_table = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4,
    26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40,
    51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
]
SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]


# --- DES Core Functions ---
def _permute(block, table):
    return [block[i - 1] for i in table]


def _feistel_function(R, K, verbose=False):
    """Internal Feistel function used by DES."""
    expanded_R = _permute(R, E_table)
    if verbose:
        print_binary_data("      Expanded R", expanded_R, show_hex=False)

    xor_result = [expanded_R[i] ^ K[i] for i in range(48)]
    if verbose:
        print_binary_data("      XOR result", xor_result, show_hex=False)

    sbox_output = []
    if verbose:
        print("\n      📦 S-BOX SUBSTITUTIONS:")
    for i in range(8):
        block = xor_result[i * 6 : (i + 1) * 6]
        row = (block[0] << 1) | block[5]
        col = (block[1] << 3) | (block[2] << 2) | (block[3] << 1) | block[4]
        sbox_value = S_BOXES[i][row][col]
        sbox_output.extend([(sbox_value >> j) & 1 for j in reversed(range(4))])
        if verbose:
            print(
                f"      S{i+1}: {format_binary_grouped(block, 6)} -> {sbox_value:2d} -> {format_binary_grouped([(sbox_value >> j) & 1 for j in reversed(range(4))], 4)}"
            )

    p_output = _permute(sbox_output, P_table)
    if verbose:
        print_binary_data("      After P", p_output, show_hex=False)
    return p_output


def _generate_des_subkeys(key_64bit):
    """Internal function to generate the 16 DES subkeys."""
    key_56bit = _permute(key_64bit, PC1_table)
    C, D = key_56bit[:28], key_56bit[28:]
    subkeys = []
    for shift in SHIFTS:
        C = C[shift:] + C[:shift]
        D = D[shift:] + D[:shift]
        subkeys.append(_permute(C + D, PC2_table))
    return subkeys


def des_process(block_64bit, key_64bit, mode="e", verbose=False):
    """Core DES process for encryption or decryption of a single 64-bit block."""
    subkeys = _generate_des_subkeys(key_64bit)
    if mode == "d":
        subkeys = subkeys[::-1]

    if verbose:
        print_section_header("KEY GENERATION")
        for i, sk in enumerate(subkeys):
            print_binary_data(f"Subkey K{i+1}", sk)

    permuted_block = _permute(block_64bit, IP_table)
    L, R = permuted_block[:32], permuted_block[32:]

    if verbose:
        print_section_header("ENCRYPTION/DECRYPTION PROCESS")
        print_step_header(0, "Initial State")
        print_binary_data("L0", L)
        print_binary_data("R0", R)

    for i in range(16):
        prev_L = L
        L = R
        if verbose:
            print_step_header(i + 1, f"Round {i+1}")
            print("      🔄 FEISTEL FUNCTION DETAILS")
            print_binary_data("      Input R", R, show_hex=False)
            print_binary_data("      Subkey K", subkeys[i], show_hex=False)
        f_output = _feistel_function(R, subkeys[i], verbose)
        R = [prev_L[j] ^ f_output[j] for j in range(32)]
        if verbose:
            print_binary_data(f"L{i+1}", L)
            print_binary_data(f"R{i+1}", R)

    final_block = _permute(R + L, IP_inverse_table)
    return final_block


# --- 3DES Functions ---
def tdes_process(block_64bit, key1, key2, key3=None, mode="e", verbose=False):
    """Core 3DES process for a single block."""
    if key3 is None:
        key3 = key1

    if mode == "e":
        print_step_header("3DES Stage 1", "Encrypting with Key 1")
        res1 = des_process(block_64bit, key1, "e", verbose)
        print_binary_data("Intermediate Result 1", res1)

        print_step_header("3DES Stage 2", "Decrypting with Key 2")
        res2 = des_process(res1, key2, "d", verbose)
        print_binary_data("Intermediate Result 2", res2)

        print_step_header("3DES Stage 3", "Encrypting with Key 3")
        final_res = des_process(res2, key3, "e", verbose)
    else:  # Decrypt
        print_step_header("3DES Stage 1", "Decrypting with Key 3")
        res1 = des_process(block_64bit, key3, "d", verbose)
        print_binary_data("Intermediate Result 1", res1)

        print_step_header("3DES Stage 2", "Encrypting with Key 2")
        res2 = des_process(res1, key2, "e", verbose)
        print_binary_data("Intermediate Result 2", res2)

        print_step_header("3DES Stage 3", "Decrypting with Key 1")
        final_res = des_process(res2, key1, "d", verbose)

    return final_res


# --- CLI Handlers ---
def get_block_cipher_input(prompt, key_prompt, key_count=1):
    """Helper to get user input for block ciphers."""
    text_hex = input(prompt + " (16 hex chars, e.g., 0123456789ABCDEF): ").strip()
    text_bin = hex_string_to_binary_list(text_hex, 64)
    if not text_bin or len(text_bin) != 64:
        print("\n[Error] Invalid input. Must be exactly 16 hexadecimal characters.")
        return None, None

    keys_bin = []
    for i in range(key_count):
        key_hex = input(key_prompt.format(i + 1) + " (16 hex chars): ").strip()
        key_bin = hex_string_to_binary_list(key_hex, 64)
        if not key_bin or len(key_bin) != 64:
            print(
                f"\n[Error] Invalid key {i+1}. Must be exactly 16 hexadecimal characters."
            )
            return None, None
        keys_bin.append(key_bin)

    return text_bin, keys_bin


def handle_des():
    """Handler for DES encryption/decryption."""
    mode = input("Choose mode: (e)ncrypt or (d)ecrypt: ").lower()
    if mode not in ["e", "d"]:
        return

    prompt_text = "Enter plaintext" if mode == "e" else "Enter ciphertext"
    text_bin, keys_bin = get_block_cipher_input(prompt_text, "Enter key {}", 1)

    if text_bin and keys_bin:
        verbose = input("Show step-by-step details? (y/n): ").lower() == "y"
        result_bin = des_process(text_bin, keys_bin[0], mode, verbose)
        print_section_header("Final Result")
        print_binary_data("Input", text_bin)
        print_binary_data("Output", result_bin)


def handle_3des():
    """Handler for 3DES encryption/decryption."""
    mode = input("Choose mode: (e)ncrypt or (d)ecrypt: ").lower()
    if mode not in ["e", "d"]:
        return

    key_type = input("Use (2) different keys or (3) different keys? ")
    if key_type not in ["2", "3"]:
        return

    key_count = int(key_type)
    prompt_text = "Enter plaintext" if mode == "e" else "Enter ciphertext"
    text_bin, keys_bin = get_block_cipher_input(prompt_text, "Enter key {}", key_count)

    if text_bin and keys_bin:
        verbose = (
            input("Show step-by-step details for each DES stage? (y/n): ").lower()
            == "y"
        )
        result_bin = tdes_process(
            text_bin,
            keys_bin[0],
            keys_bin[1],
            keys_bin[2] if key_count == 3 else None,
            mode,
            verbose,
        )
        print_section_header("Final Result")
        print_binary_data("Input", text_bin)
        print_binary_data("Output", result_bin)


def self_test_des():
    """Self-test for DES implementation."""
    print_section_header("INTERNAL DES SELF-TEST")
    plaintext_hex = "0123456789ABCDEF"
    key_hex = "133457799BBCDFF1"
    expected_ciphertext_hex = "85E813540F0AB405"

    p_bin = hex_string_to_binary_list(plaintext_hex, 64)
    k_bin = hex_string_to_binary_list(key_hex, 64)

    print(f"Test Plaintext: {plaintext_hex}")
    print(f"Test Key:       {key_hex}")

    c_bin = des_process(p_bin, k_bin, "e", verbose=False)
    c_hex = binary_to_hex(c_bin)

    print(f"Expected Ciphertext:  {expected_ciphertext_hex}")
    print(f"Actual Ciphertext:    {c_hex}")

    if c_hex == expected_ciphertext_hex:
        print("\n[SUCCESS] DES implementation matches the known test vector.")
    else:
        print("\n[FAILURE] DES implementation does NOT match the known test vector.")
    print("=" * 70)


def test_des():
    """Test DES encryption and decryption."""
    print("=" * 70)
    print("DES TEST SUITE")
    print("=" * 70)
    
    # Test 1: Known test vector
    print("\nTest 1: Known Test Vector")
    plaintext_hex = "0123456789ABCDEF"
    key_hex = "133457799BBCDFF1"
    expected_ciphertext_hex = "85E813540F0AB405"
    
    p_bin = hex_string_to_binary_list(plaintext_hex, 64)
    k_bin = hex_string_to_binary_list(key_hex, 64)
    
    c_bin = des_process(p_bin, k_bin, "e", verbose=False)
    c_hex = binary_to_hex(c_bin)
    d_bin = des_process(c_bin, k_bin, "d", verbose=False)
    d_hex = binary_to_hex(d_bin)
    
    test1_pass = (c_hex == expected_ciphertext_hex) and (p_bin == d_bin)
    print(f"  Encryption: {'✓ PASS' if c_hex == expected_ciphertext_hex else '✗ FAIL'}")
    print(f"  Decryption: {'✓ PASS' if p_bin == d_bin else '✗ FAIL'}")
    print(f"    Original:  {plaintext_hex}")
    print(f"    Decrypted: {d_hex}")
    
    # Test 2: Round-trip with different data
    print("\nTest 2: Round-trip Test")
    pt2_hex = "FEDCBA9876543210"
    k2_hex = "0123456789ABCDEF"
    
    pt2_bin = hex_string_to_binary_list(pt2_hex, 64)
    k2_bin = hex_string_to_binary_list(k2_hex, 64)
    
    ct2_bin = des_process(pt2_bin, k2_bin, "e", verbose=False)
    dt2_bin = des_process(ct2_bin, k2_bin, "d", verbose=False)
    
    test2_pass = pt2_bin == dt2_bin
    print(f"  Round-trip: {'✓ PASS' if test2_pass else '✗ FAIL'}")
    
    print("\n" + "=" * 70)
    all_pass = test1_pass and test2_pass
    print(f"OVERALL: {'✓ ALL TESTS PASSED' if all_pass else '✗ SOME TESTS FAILED'}")
    print("=" * 70)
    return all_pass


def test_3des():
    """Test 3DES encryption and decryption."""
    print("=" * 70)
    print("3DES TEST SUITE")
    print("=" * 70)
    
    # Test 1: 2-key 3DES
    print("\nTest 1: 2-Key 3DES")
    plaintext_hex = "0123456789ABCDEF"
    key1_hex = "133457799BBCDFF1"
    key2_hex = "0123456789ABCDEF"
    
    p_bin = hex_string_to_binary_list(plaintext_hex, 64)
    k1_bin = hex_string_to_binary_list(key1_hex, 64)
    k2_bin = hex_string_to_binary_list(key2_hex, 64)
    
    c_bin = tdes_process(p_bin, k1_bin, k2_bin, None, "e", verbose=False)
    d_bin = tdes_process(c_bin, k1_bin, k2_bin, None, "d", verbose=False)
    
    test1_pass = p_bin == d_bin
    print(f"  Round-trip: {'✓ PASS' if test1_pass else '✗ FAIL'}")
    
    # Test 2: 3-key 3DES
    print("\nTest 2: 3-Key 3DES")
    key3_hex = "FEDCBA9876543210"
    k3_bin = hex_string_to_binary_list(key3_hex, 64)
    
    c2_bin = tdes_process(p_bin, k1_bin, k2_bin, k3_bin, "e", verbose=False)
    d2_bin = tdes_process(c2_bin, k1_bin, k2_bin, k3_bin, "d", verbose=False)
    
    test2_pass = p_bin == d2_bin
    print(f"  Round-trip: {'✓ PASS' if test2_pass else '✗ FAIL'}")
    
    print("\n" + "=" * 70)
    all_pass = test1_pass and test2_pass
    print(f"OVERALL: {'✓ ALL TESTS PASSED' if all_pass else '✗ SOME TESTS FAILED'}")
    print("=" * 70)
    return all_pass


if __name__ == "__main__":
    test_des()
    print()
    test_3des()

