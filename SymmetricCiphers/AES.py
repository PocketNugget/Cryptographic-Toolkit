"""
AES (Advanced Encryption Standard) implementation with step-by-step solutions
and practical examples.

Supports AES-128 (10 rounds), AES-192 (12 rounds), and AES-256 (14 rounds).
"""

from utils.formatting_utils import (
    print_section_header,
    print_step_header,
    hex_string_to_binary_list,
    binary_to_hex,
)

# Standard AES S-box
AES_SBOX = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
]

# Inverse S-box
AES_INV_SBOX = [0] * 256
for i, v in enumerate(AES_SBOX):
    AES_INV_SBOX[v] = i


def gf_mul(a, b):
    """Galois Field (2^8) multiplication used by AES."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        carry = a & 0x80
        a = (a << 1) & 0xFF
        if carry:
            a ^= 0x1B  # x^8 + x^4 + x^3 + x + 1
        b >>= 1
    return p & 0xFF


def bytes_to_state(b):
    """Convert 16 bytes to 4x4 state matrix (column-major order)."""
    return [[b[4 * c + r] for c in range(4)] for r in range(4)]


def state_to_bytes(state):
    """Convert 4x4 state matrix to 16 bytes (column-major order)."""
    return bytes([state[r][c] for c in range(4) for r in range(4)])


def print_state_hex(state, title=""):
    """Print state matrix in hex format."""
    if title:
        print(f"  {title}:")
    for r in range(4):
        print("  " + " ".join(f"{state[r][c]:02X}" for c in range(4)))


def sub_bytes(state, sbox, verbose=False):
    """Apply S-box substitution to every byte of the state."""
    result = [[sbox[state[r][c]] for c in range(4)] for r in range(4)]
    if verbose:
        print_state_hex(result, "After SubBytes")
    return result


def shift_rows(state, verbose=False):
    """Shift rows to the left by row index (row 0 no shift)."""
    result = [list(row) for row in state]
    for r in range(1, 4):
        result[r] = state[r][r:] + state[r][:r]
    if verbose:
        print_state_hex(result, "After ShiftRows")
    return result


def inv_shift_rows(state, verbose=False):
    """Inverse shift rows (shift right)."""
    result = [list(row) for row in state]
    for r in range(1, 4):
        result[r] = state[r][-r:] + state[r][:-r]
    if verbose:
        print_state_hex(result, "After InvShiftRows")
    return result


def mix_single_column(col):
    """Mix one column using AES forward matrix."""
    s0, s1, s2, s3 = col
    r0 = (gf_mul(0x02, s0) ^ gf_mul(0x03, s1) ^ s2 ^ s3) & 0xFF
    r1 = (s0 ^ gf_mul(0x02, s1) ^ gf_mul(0x03, s2) ^ s3) & 0xFF
    r2 = (s0 ^ s1 ^ gf_mul(0x02, s2) ^ gf_mul(0x03, s3)) & 0xFF
    r3 = (gf_mul(0x03, s0) ^ s1 ^ s2 ^ gf_mul(0x02, s3)) & 0xFF
    return [r0, r1, r2, r3]


def mix_columns(state, verbose=False):
    """Apply MixColumns to the state."""
    result = [[0] * 4 for _ in range(4)]
    for c in range(4):
        col = [state[r][c] for r in range(4)]
        mixed = mix_single_column(col)
        for r in range(4):
            result[r][c] = mixed[r]
    if verbose:
        print_state_hex(result, "After MixColumns")
    return result


def inv_mix_single_column(col):
    """Inverse mix one column."""
    s0, s1, s2, s3 = col
    r0 = (gf_mul(0x0E, s0) ^ gf_mul(0x0B, s1) ^ gf_mul(0x0D, s2) ^ gf_mul(0x09, s3)) & 0xFF
    r1 = (gf_mul(0x09, s0) ^ gf_mul(0x0E, s1) ^ gf_mul(0x0B, s2) ^ gf_mul(0x0D, s3)) & 0xFF
    r2 = (gf_mul(0x0D, s0) ^ gf_mul(0x09, s1) ^ gf_mul(0x0E, s2) ^ gf_mul(0x0B, s3)) & 0xFF
    r3 = (gf_mul(0x0B, s0) ^ gf_mul(0x0D, s1) ^ gf_mul(0x09, s2) ^ gf_mul(0x0E, s3)) & 0xFF
    return [r0, r1, r2, r3]


def inv_mix_columns(state, verbose=False):
    """Apply inverse MixColumns to the state."""
    result = [[0] * 4 for _ in range(4)]
    for c in range(4):
        col = [state[r][c] for r in range(4)]
        mixed = inv_mix_single_column(col)
        for r in range(4):
            result[r][c] = mixed[r]
    if verbose:
        print_state_hex(result, "After InvMixColumns")
    return result


def add_round_key(state, round_key, verbose=False):
    """XOR the state with the round key."""
    result = [[state[r][c] ^ round_key[r][c] for c in range(4)] for r in range(4)]
    if verbose:
        print_state_hex(result, "After AddRoundKey")
    return result


def rot_word(word):
    """Rotate a word (4-byte list) left by one byte."""
    return [word[1], word[2], word[3], word[0]]


def sub_word(word, sbox):
    """Apply S-box to each byte of the 4-byte word."""
    return [sbox[b] for b in word]


def compute_rcon(n):
    """Compute Rcon list up to index n (1-based)."""
    rcon = [0] * (n + 1)
    rcon[1] = 0x01
    for i in range(2, n + 1):
        rcon[i] = gf_mul(rcon[i - 1], 0x02)
    return rcon


def key_expansion(key_bytes, verbose=False):
    """Expand a cipher key into the AES key schedule."""
    if isinstance(key_bytes, bytes):
        key = list(key_bytes)
    else:
        key = list(key_bytes)

    Nk = len(key) // 4  # number of 32-bit words in key
    if Nk not in (4, 6, 8):
        raise ValueError("Key must be 16, 24 or 32 bytes long")

    Nr = {4: 10, 6: 12, 8: 14}[Nk]  # Number of rounds
    Nb = 4
    n_words = Nb * (Nr + 1)

    if verbose:
        print_step_header(1, "Key Expansion")
        print(f"  Key length: {len(key)} bytes ({Nk} words)")
        print(f"  Number of rounds: {Nr}")
        print(f"  Total words needed: {n_words}")

    # Fill initial words from the key
    w = []
    for i in range(Nk):
        word = key[4 * i : 4 * i + 4]
        w.append(word)

    # Compute Rcon
    rcon = compute_rcon((n_words // Nk) + 1)

    # Expand
    for i in range(Nk, n_words):
        temp = w[i - 1].copy()
        if i % Nk == 0:
            temp = sub_word(rot_word(temp), AES_SBOX)
            temp[0] ^= rcon[i // Nk]
        elif Nk > 6 and i % Nk == 4:
            temp = sub_word(temp, AES_SBOX)
        prev = w[i - Nk]
        new_word = [prev[j] ^ temp[j] for j in range(4)]
        w.append(new_word)

    if verbose:
        print(f"  Key expansion complete: {len(w)} words generated")

    return w


def words_to_round_key_matrix(words, round_index):
    """Produce a 4x4 round key matrix for given round_index."""
    start = round_index * 4
    round_words = words[start : start + 4]
    matrix = [[round_words[col][row] for col in range(4)] for row in range(4)]
    return matrix


def aes_encrypt_block(plaintext, key_bytes, verbose=False):
    """Encrypt a single 16-byte block using AES."""
    if verbose:
        print_section_header("AES Encryption")
        print(f"  Plaintext: {plaintext.hex().upper()}")
        print(f"  Key: {key_bytes.hex().upper()}")

    # Key expansion
    expanded_words = key_expansion(key_bytes, verbose)
    Nr = (len(expanded_words) // 4) - 1
    round_keys = [words_to_round_key_matrix(expanded_words, r) for r in range(Nr + 1)]

    # Convert plaintext to state
    state = bytes_to_state(list(plaintext))
    if verbose:
        print_step_header(2, "Initial State")
        print_state_hex(state, "Plaintext State")

    # Initial round key addition
    if verbose:
        print_step_header(3, "Round 0 (Initial AddRoundKey)")
        print_state_hex(round_keys[0], "Round Key 0")
    state = add_round_key(state, round_keys[0], verbose)

    # Main rounds
    for r in range(1, Nr):
        if verbose:
            print_step_header(4, f"Round {r}")
        state = sub_bytes(state, AES_SBOX, verbose)
        state = shift_rows(state, verbose)
        state = mix_columns(state, verbose)
        if verbose:
            print_state_hex(round_keys[r], f"Round Key {r}")
        state = add_round_key(state, round_keys[r], verbose)

    # Final round (no MixColumns)
    if verbose:
        print_step_header(5, f"Round {Nr} (Final Round)")
    state = sub_bytes(state, AES_SBOX, verbose)
    state = shift_rows(state, verbose)
    if verbose:
        print_state_hex(round_keys[Nr], f"Round Key {Nr}")
    state = add_round_key(state, round_keys[Nr], verbose)

    ciphertext = state_to_bytes(state)
    if verbose:
        print_section_header("Result")
        print(f"  Ciphertext: {ciphertext.hex().upper()}")

    return ciphertext


def aes_decrypt_block(ciphertext, key_bytes, verbose=False):
    """Decrypt a single 16-byte block using AES."""
    if verbose:
        print_section_header("AES Decryption")
        print(f"  Ciphertext: {ciphertext.hex().upper()}")
        print(f"  Key: {key_bytes.hex().upper()}")

    # Key expansion
    expanded_words = key_expansion(key_bytes, verbose)
    Nr = (len(expanded_words) // 4) - 1
    round_keys = [words_to_round_key_matrix(expanded_words, r) for r in range(Nr + 1)]

    # Convert ciphertext to state
    state = bytes_to_state(list(ciphertext))
    if verbose:
        print_step_header(2, "Initial State")
        print_state_hex(state, "Ciphertext State")

    # Initial round key addition
    if verbose:
        print_step_header(3, f"Round {Nr} (Initial AddRoundKey)")
        print_state_hex(round_keys[Nr], f"Round Key {Nr}")
    state = add_round_key(state, round_keys[Nr], verbose)

    # Main rounds (inverse order)
    for r in range(Nr - 1, 0, -1):
        if verbose:
            print_step_header(4, f"Round {r}")
        state = inv_shift_rows(state, verbose)
        state = sub_bytes(state, AES_INV_SBOX, verbose)
        if verbose:
            print_state_hex(round_keys[r], f"Round Key {r}")
        state = add_round_key(state, round_keys[r], verbose)
        state = inv_mix_columns(state, verbose)

    # Final round
    if verbose:
        print_step_header(5, "Round 0 (Final Round)")
    state = inv_shift_rows(state, verbose)
    state = sub_bytes(state, AES_INV_SBOX, verbose)
    if verbose:
        print_state_hex(round_keys[0], "Round Key 0")
    state = add_round_key(state, round_keys[0], verbose)

    plaintext = state_to_bytes(state)
    if verbose:
        print_section_header("Result")
        print(f"  Plaintext: {plaintext.hex().upper()}")

    return plaintext


def get_bytes_from_user(prompt_message, required_length):
    """
    Prompts the user for text or hex input and returns padded bytes.
    """
    input_type = input(f"Input format for {prompt_message}: (t)ext or (h)ex [default: h]: ").lower().strip() or 'h'
    
    if input_type == 't':
        text_str = input(f"Enter {prompt_message} (as text, will be padded with zeros): ").strip()
        try:
            encoded_bytes = text_str.encode('utf-8')
        except UnicodeEncodeError as e:
            print(f"[Error] Invalid characters in text string: {e}")
            return None
            
        if len(encoded_bytes) > required_length:
            print(f"[Error] Text is too long. Max {required_length} bytes, but got {len(encoded_bytes)}")
            return None
            
        # Pad with null bytes
        padded_bytes = encoded_bytes.ljust(required_length, b'\x00')
        print(f"  > Padded to {required_length} bytes: {padded_bytes.hex().upper()}")
        return padded_bytes
        
    elif input_type == 'h':
        hex_prompt = f"Enter {prompt_message} ({required_length * 2} hex chars): "
        text_hex = input(hex_prompt).strip()
        
        if len(text_hex) != required_length * 2:
            print(f"[Error] Input must be exactly {required_length * 2} hexadecimal characters ({required_length} bytes).")
            return None
        
        try:
            text_bytes = bytes.fromhex(text_hex)
            return text_bytes
        except ValueError:
            print("[Error] Invalid hex input.")
            return None
    else:
        print("[Error] Invalid input type. Please choose 't' or 'h'.")
        return None


def handle_aes():
    """CLI handler for AES encryption/decryption."""
    print_section_header("Interactive AES Encryption/Decryption")
    mode = input("Choose mode: (e)ncrypt or (d)ecrypt: ").lower()
    if mode not in ["e", "d"]:
        print("[Error] Invalid mode.")
        return

    key_size = input("Key size: (1) 128-bit, (2) 192-bit, (3) 256-bit [default: 1]: ").strip() or "1"
    key_sizes = {"1": 16, "2": 24, "3": 32}
    key_len = key_sizes.get(key_size, 16)
    if key_size not in key_sizes:
        print(f"  > Invalid choice, defaulting to 128-bit (16 bytes).")

    # Get plaintext/ciphertext bytes
    prompt_text = "plaintext" if mode == "e" else "ciphertext"
    text_bytes = get_bytes_from_user(prompt_text, 16)  # AES block size is always 16 bytes
    if text_bytes is None:
        return  # Error was already printed by the helper function

    # Get key bytes
    key_bytes = get_bytes_from_user("key", key_len)
    if key_bytes is None:
        return  # Error was already printed by the helper function

    verbose = input("Show step-by-step details? (y/n): ").lower() == "y"

    if mode == "e":
        result = aes_encrypt_block(text_bytes, key_bytes, verbose)
    else:
        result = aes_decrypt_block(text_bytes, key_bytes, verbose)

    print_section_header("Final Result")
    print(f"Input (as hex):  {text_bytes.hex().upper()}")
    print(f"Key (as hex):    {key_bytes.hex().upper()}")
    print(f"Output (as hex): {result.hex().upper()}")


def test_aes():
    """Test AES encryption and decryption with known test vectors."""
    print("=" * 70)
    print("AES TEST SUITE")
    print("=" * 70)
    
    # Test 1: FIPS-197 AES-128 test vector
    print("\nTest 1: FIPS-197 AES-128 Test Vector")
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    plaintext = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    expected_ciphertext = bytes.fromhex("3925841D02DC09FBDC118597196A0B32")
    
    ciphertext = aes_encrypt_block(plaintext, key, verbose=False)
    decrypted = aes_decrypt_block(ciphertext, key, verbose=False)
    
    test1_pass = (ciphertext == expected_ciphertext) and (plaintext == decrypted)
    print(f"  Encryption: {'✓ PASS' if ciphertext == expected_ciphertext else '✗ FAIL'}")
    print(f"    Expected: {expected_ciphertext.hex().upper()}")
    print(f"    Got:      {ciphertext.hex().upper()}")
    print(f"  Decryption: {'✓ PASS' if plaintext == decrypted else '✗ FAIL'}")
    print(f"    Original: {plaintext.hex().upper()}")
    print(f"    Decrypted: {decrypted.hex().upper()}")
    
    # Test 2: Round-trip test with random data
    print("\nTest 2: Round-trip Encryption/Decryption")
    test_plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
    test_key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    
    test_ciphertext = aes_encrypt_block(test_plaintext, test_key, verbose=False)
    test_decrypted = aes_decrypt_block(test_ciphertext, test_key, verbose=False)
    
    test2_pass = test_plaintext == test_decrypted
    print(f"  Round-trip: {'✓ PASS' if test2_pass else '✗ FAIL'}")
    print(f"    Original:  {test_plaintext.hex().upper()}")
    print(f"    Decrypted: {test_decrypted.hex().upper()}")
    
    # Test 3: AES-192
    print("\nTest 3: AES-192 Round-trip")
    key192 = bytes.fromhex("000102030405060708090a0b0c0d0e0f1011121314151617")
    pt192 = bytes.fromhex("00112233445566778899aabbccddeeff")
    
    ct192 = aes_encrypt_block(pt192, key192, verbose=False)
    dt192 = aes_decrypt_block(ct192, key192, verbose=False)
    
    test3_pass = pt192 == dt192
    print(f"  AES-192: {'✓ PASS' if test3_pass else '✗ FAIL'}")
    
    # Test 4: AES-256
    print("\nTest 4: AES-256 Round-trip")
    key256 = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    pt256 = bytes.fromhex("00112233445566778899aabbccddeeff")
    
    ct256 = aes_encrypt_block(pt256, key256, verbose=False)
    dt256 = aes_decrypt_block(ct256, key256, verbose=False)
    
    test4_pass = pt256 == dt256
    print(f"  AES-256: {'✓ PASS' if test4_pass else '✗ FAIL'}")
    
    print("\n" + "=" * 70)
    all_pass = test1_pass and test2_pass and test3_pass and test4_pass
    print(f"OVERALL: {'✓ ALL TESTS PASSED' if all_pass else '✗ SOME TESTS FAILED'}")
    print("=" * 70)
    return all_pass

# ============================================================================
#
# EDUCATIONAL EXAMPLES
#
# ============================================================================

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
    print("\nTo encrypt or decrypt a message with AES:")
    print("1. Run this script: python AES_with_Examples.py")
    print("2. Select the 'Run Interactive AES' option from the menu.")
    print("3. Choose encryption or decryption.")
    print("4. Enter plaintext/ciphertext and key as hex strings.")
    print("5. The system will display the result.")
    print("6. You can also choose to see step-by-step details.")
    
    print("\nKey sizes supported:")
    print("  • AES-128: 128-bit key (16 bytes / 32 hex chars) → 10 rounds")
    print("  • AES-192: 192-bit key (24 bytes / 48 hex chars) → 12 rounds")
    print("  • AES-256: 256-bit key (32 bytes / 64 hex chars) → 14 rounds")
    
    print("\nExample key lengths:")
    print("  • 16 bytes (128 bits):  '000102030405060708090A0B0C0D0E0F'")
    print("  • 24 bytes (192 bits):  '000102030405060708090A0B0C0D0E0F1011121314151617'")
    print("  • 32 bytes (256 bits):  '000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F'")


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
        # Use the actual S-box from this script
        result = AES_SBOX[val]
        print(f"  0x{val:02X} → S-box[{row}][{col:X}] → 0x{result:02X}")
    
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
    ⊗ = GF(2^8) multiplication (the 'gf_mul' function)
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
    
    print(f"  State byte:  0x{state_byte:02X} = {state_byte:08b}")
    print(f"  Key byte:    0x{key_byte:02X} = {key_byte:08b}")
    print(f"  Result:      0x{result:02X} = {result:08b}")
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
    
    # Add the interactive handler and test suite to the menu
    functional_options = [
        ("Run Interactive AES", handle_aes),
        ("Run Test Suite", test_aes),
    ]
    
    print("\n" + "=" * 80)
    print("AES ALGORITHM - IMPLEMENTATION, EXAMPLES, AND TESTS")
    print("=" * 80)
    
    while True:
        print("\nAvailable Options:")
        print("-" * 20)
        print("Functional:")
        for i, (name, _) in enumerate(functional_options, 1):
            print(f"  {i}. {name}")
        
        print("\nEducational Examples:")
        offset = len(functional_options) + 1
        for i, (name, _) in enumerate(examples, offset):
            print(f"  {i}. {name}")
        
        print(f"\n  0. Run all educational examples")
        print("  q. Quit")
    
        choice = input("\nSelect an option: ").strip().lower()
        
        if choice == 'q':
            print("Exiting...")
            break
        
        if choice == '0':
            for name, func in examples:
                func()
                input("\nPress Enter to continue...")
            continue

        try:
            choice_num = int(choice)
            if 1 <= choice_num <= len(functional_options):
                # Run functional option
                functional_options[choice_num - 1][1]()
            elif len(functional_options) < choice_num <= len(functional_options) + len(examples):
                # Run educational example
                examples[choice_num - offset][1]()
            else:
                print("Invalid choice. Please try again.")
        except ValueError:
            print("Invalid input. Please enter a number or 'q'.")


if __name__ == "__main__":
    main()