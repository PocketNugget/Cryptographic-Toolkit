"""
AES (Advanced Encryption Standard) implementation with step-by-step solutions.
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


def handle_aes():
    """CLI handler for AES encryption/decryption."""
    mode = input("Choose mode: (e)ncrypt or (d)ecrypt: ").lower()
    if mode not in ["e", "d"]:
        return

    key_size = input("Key size: (1) 128-bit, (2) 192-bit, (3) 256-bit [default: 1]: ").strip() or "1"
    key_sizes = {"1": 16, "2": 24, "3": 32}
    key_len = key_sizes.get(key_size, 16)

    prompt_text = "Enter plaintext" if mode == "e" else "Enter ciphertext"
    text_hex = input(f"{prompt_text} (32 hex chars for 128-bit block): ").strip()
    
    if len(text_hex) != 32:
        print(f"[Error] Input must be exactly 32 hexadecimal characters (16 bytes).")
        return

    try:
        text_bytes = bytes.fromhex(text_hex)
    except ValueError:
        print("[Error] Invalid hex input.")
        return

    key_hex = input(f"Enter key ({key_len*2} hex chars): ").strip()
    if len(key_hex) != key_len * 2:
        print(f"[Error] Key must be exactly {key_len*2} hexadecimal characters ({key_len} bytes).")
        return

    try:
        key_bytes = bytes.fromhex(key_hex)
    except ValueError:
        print("[Error] Invalid hex key.")
        return

    verbose = input("Show step-by-step details? (y/n): ").lower() == "y"

    if mode == "e":
        result = aes_encrypt_block(text_bytes, key_bytes, verbose)
    else:
        result = aes_decrypt_block(text_bytes, key_bytes, verbose)

    print_section_header("Final Result")
    print(f"Input:  {text_hex.upper()}")
    print(f"Output: {result.hex().upper()}")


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


if __name__ == "__main__":
    test_aes()

