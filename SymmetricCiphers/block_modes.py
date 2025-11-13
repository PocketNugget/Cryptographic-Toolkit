"""
Block Cipher Modes of Operation for symmetric encryption.
Implements ECB, CBC, CFB, OFB, and CTR modes using DES as the underlying block cipher.
"""

from utils.formatting_utils import (
    print_section_header,
    print_step_header,
    print_binary_data,
    hex_string_to_binary_list,
    binary_to_hex,
    format_binary_grouped,
)
from SymmetricCiphers.DES import des_process


def pad_block(block, block_size=64):
    """Pad a block to the required size with zeros."""
    while len(block) < block_size:
        block.append(0)
    return block[:block_size]


def split_into_blocks(data, block_size=64):
    """Split data into blocks of specified size."""
    blocks = []
    for i in range(0, len(data), block_size):
        block = data[i : i + block_size]
        if len(block) < block_size:
            block = pad_block(block, block_size)
        blocks.append(block)
    return blocks


def ecb_mode(blocks, key, mode="e", verbose=False):
    """Electronic Codebook (ECB) Mode.
    
    Each block is encrypted/decrypted independently.
    """
    if verbose:
        print_section_header("ECB Mode")
        print(f"  Mode: {'Encryption' if mode == 'e' else 'Decryption'}")
        print(f"  Number of blocks: {len(blocks)}")
        print(f"  Note: Each block is processed independently")
    
    result_blocks = []
    for i, block in enumerate(blocks):
        if verbose:
            print_step_header(f"Block {i+1}", f"Processing block {i+1}")
            print_binary_data("  Input block", block)
        
        processed_block = des_process(block, key, mode, verbose=False)
        result_blocks.append(processed_block)
        
        if verbose:
            print_binary_data("  Output block", processed_block)
    
    return result_blocks


def cbc_mode(blocks, key, iv, mode="e", verbose=False):
    """Cipher Block Chaining (CBC) Mode.
    
    Each block is XORed with the previous ciphertext before encryption.
    """
    if verbose:
        print_section_header("CBC Mode")
        print(f"  Mode: {'Encryption' if mode == 'e' else 'Decryption'}")
        print(f"  Number of blocks: {len(blocks)}")
        print_binary_data("  Initialization Vector (IV)", iv)
    
    result_blocks = []
    prev_block = iv
    
    for i, block in enumerate(blocks):
        if verbose:
            print_step_header(f"Block {i+1}", f"Processing block {i+1}")
            print_binary_data("  Plaintext block", block)
            print_binary_data("  Previous block", prev_block)
        
        if mode == "e":
            # Encryption: XOR with previous ciphertext, then encrypt
            xor_result = [block[j] ^ prev_block[j] for j in range(64)]
            if verbose:
                print_binary_data("  After XOR", xor_result)
            cipher_block = des_process(xor_result, key, "e", verbose=False)
            result_blocks.append(cipher_block)
            prev_block = cipher_block
        else:
            # Decryption: Decrypt first, then XOR with previous ciphertext
            decrypted = des_process(block, key, "d", verbose=False)
            if verbose:
                print_binary_data("  After decryption", decrypted)
            plain_block = [decrypted[j] ^ prev_block[j] for j in range(64)]
            result_blocks.append(plain_block)
            prev_block = block  # Previous ciphertext for next block
        
        if verbose:
            print_binary_data("  Output block", result_blocks[-1])
    
    return result_blocks


def cfb_mode(blocks, key, iv, mode="e", verbose=False):
    """Cipher Feedback (CFB) Mode.
    
    Previous ciphertext is encrypted and XORed with plaintext.
    """
    if verbose:
        print_section_header("CFB Mode")
        print(f"  Mode: {'Encryption' if mode == 'e' else 'Decryption'}")
        print(f"  Number of blocks: {len(blocks)}")
        print_binary_data("  Initialization Vector (IV)", iv)
    
    result_blocks = []
    shift_register = iv
    
    for i, block in enumerate(blocks):
        if verbose:
            print_step_header(f"Block {i+1}", f"Processing block {i+1}")
            print_binary_data("  Plaintext block", block)
            print_binary_data("  Shift register", shift_register)
        
        # Encrypt the shift register
        encrypted_register = des_process(shift_register, key, "e", verbose=False)
        if verbose:
            print_binary_data("  Encrypted register", encrypted_register)
        
        # XOR with plaintext to get ciphertext
        output_block = [block[j] ^ encrypted_register[j] for j in range(64)]
        result_blocks.append(output_block)
        
        if verbose:
            print_binary_data("  Output block", output_block)
        
        # Update shift register: for encryption use output, for decryption use input
        if mode == "e":
            shift_register = output_block
        else:
            shift_register = block
    
    return result_blocks


def ofb_mode(blocks, key, iv, mode="e", verbose=False):
    """Output Feedback (OFB) Mode.
    
    Previous output is encrypted and XORed with plaintext.
    """
    if verbose:
        print_section_header("OFB Mode")
        print(f"  Mode: {'Encryption' if mode == 'e' else 'Decryption'}")
        print(f"  Number of blocks: {len(blocks)}")
        print_binary_data("  Initialization Vector (IV)", iv)
        print(f"  Note: OFB encryption and decryption are identical")
    
    result_blocks = []
    feedback = iv
    
    for i, block in enumerate(blocks):
        if verbose:
            print_step_header(f"Block {i+1}", f"Processing block {i+1}")
            print_binary_data("  Plaintext block", block)
            print_binary_data("  Feedback register", feedback)
        
        # Encrypt the feedback register
        encrypted_feedback = des_process(feedback, key, "e", verbose=False)
        if verbose:
            print_binary_data("  Encrypted feedback", encrypted_feedback)
        
        # XOR with plaintext to get ciphertext
        output_block = [block[j] ^ encrypted_feedback[j] for j in range(64)]
        result_blocks.append(output_block)
        
        if verbose:
            print_binary_data("  Output block", output_block)
        
        # Update feedback: always use the encrypted feedback (not the output)
        feedback = encrypted_feedback
    
    return result_blocks


def ctr_mode(blocks, key, nonce, mode="e", verbose=False):
    """Counter (CTR) Mode.
    
    Counter value is encrypted and XORed with plaintext.
    """
    if verbose:
        print_section_header("CTR Mode")
        print(f"  Mode: {'Encryption' if mode == 'e' else 'Decryption'}")
        print(f"  Number of blocks: {len(blocks)}")
        print_binary_data("  Nonce", nonce)
        print(f"  Note: CTR encryption and decryption are identical")
    
    result_blocks = []
    
    for i, block in enumerate(blocks):
        if verbose:
            print_step_header(f"Block {i+1}", f"Processing block {i+1}")
            print_binary_data("  Plaintext block", block)
        
        # Create counter: nonce || block_counter
        # For simplicity, we'll use nonce + block index
        counter = nonce[:]
        # Add block index to the last 32 bits (simplified)
        counter_val = int("".join(map(str, nonce[-32:])), 2) if len(nonce) >= 32 else 0
        counter_val = (counter_val + i) % (2**32)
        counter_bits = [int(b) for b in format(counter_val, "032b")]
        if len(nonce) >= 32:
            counter[-32:] = counter_bits
        else:
            counter = counter + counter_bits[: 64 - len(counter)]
        
        if verbose:
            print_binary_data(f"  Counter (nonce + {i})", counter)
        
        # Encrypt the counter
        encrypted_counter = des_process(counter, key, "e", verbose=False)
        if verbose:
            print_binary_data("  Encrypted counter", encrypted_counter)
        
        # XOR with plaintext to get ciphertext
        output_block = [block[j] ^ encrypted_counter[j] for j in range(64)]
        result_blocks.append(output_block)
        
        if verbose:
            print_binary_data("  Output block", output_block)
    
    return result_blocks


def handle_block_modes():
    """CLI handler for block cipher modes."""
    print("Block Cipher Modes of Operation")
    print("1. ECB (Electronic Codebook)")
    print("2. CBC (Cipher Block Chaining)")
    print("3. CFB (Cipher Feedback)")
    print("4. OFB (Output Feedback)")
    print("5. CTR (Counter)")
    
    choice = input("\nEnter mode (1-5): ").strip()
    if choice not in ["1", "2", "3", "4", "5"]:
        print("[Error] Invalid choice.")
        return
    
    mode_map = {
        "1": ("ECB", ecb_mode),
        "2": ("CBC", cbc_mode),
        "3": ("CFB", cfb_mode),
        "4": ("OFB", ofb_mode),
        "5": ("CTR", ctr_mode),
    }
    
    mode_name, mode_func = mode_map[choice]
    
    encrypt_mode = input("Choose operation: (e)ncrypt or (d)ecrypt: ").lower()
    if encrypt_mode not in ["e", "d"]:
        print("[Error] Invalid mode.")
        return
    
    # Get input
    if encrypt_mode == "e":
        text_hex = input("Enter plaintext (hex, multiple of 16 hex chars): ").strip()
    else:
        text_hex = input("Enter ciphertext (hex, multiple of 16 hex chars): ").strip()
    
    text_bin = hex_string_to_binary_list(text_hex, len(text_hex) * 4)
    if not text_bin:
        print("[Error] Invalid hex input.")
        return
    
    # Split into blocks
    blocks = split_into_blocks(text_bin, 64)
    
    # Get key
    key_hex = input("Enter key (16 hex chars): ").strip()
    key_bin = hex_string_to_binary_list(key_hex, 64)
    if not key_bin or len(key_bin) != 64:
        print("[Error] Invalid key. Must be exactly 16 hexadecimal characters.")
        return
    
    # Get IV/Nonce for modes that need it
    iv = None
    if choice in ["2", "3", "4", "5"]:
        iv_hex = input("Enter IV/Nonce (16 hex chars): ").strip()
        iv = hex_string_to_binary_list(iv_hex, 64)
        if not iv or len(iv) != 64:
            print("[Error] Invalid IV. Must be exactly 16 hexadecimal characters.")
            return
    
    verbose = input("Show step-by-step details? (y/n): ").lower() == "y"
    
    # Process
    if choice == "1":
        result_blocks = mode_func(blocks, key_bin, encrypt_mode, verbose)
    else:
        result_blocks = mode_func(blocks, key_bin, iv, encrypt_mode, verbose)
    
    # Combine results
    result = []
    for block in result_blocks:
        result.extend(block)
    
    print_section_header("Final Result")
    print_binary_data("Input", text_bin)
    print_binary_data("Output", result)
    print(f"\nOutput (hex): {binary_to_hex(result)}")


def test_block_modes():
    """Test all block cipher modes."""
    print("=" * 70)
    print("BLOCK CIPHER MODES TEST SUITE")
    print("=" * 70)
    
    # Test data
    text_hex = "0123456789ABCDEF0123456789ABCDEF"  # 2 blocks
    key_hex = "133457799BBCDFF1"
    iv_hex = "0000000000000000"
    
    text_bin = hex_string_to_binary_list(text_hex, len(text_hex) * 4)
    key_bin = hex_string_to_binary_list(key_hex, 64)
    iv_bin = hex_string_to_binary_list(iv_hex, 64)
    blocks = split_into_blocks(text_bin, 64)
    
    results = {}
    
    # Test ECB
    print("\nTest 1: ECB Mode")
    enc_blocks = ecb_mode(blocks, key_bin, "e", verbose=False)
    dec_blocks = ecb_mode(enc_blocks, key_bin, "d", verbose=False)
    results['ECB'] = blocks == dec_blocks
    print(f"  Round-trip: {'✓ PASS' if results['ECB'] else '✗ FAIL'}")
    
    # Test CBC
    print("\nTest 2: CBC Mode")
    enc_blocks = cbc_mode(blocks, key_bin, iv_bin, "e", verbose=False)
    dec_blocks = cbc_mode(enc_blocks, key_bin, iv_bin, "d", verbose=False)
    results['CBC'] = blocks == dec_blocks
    print(f"  Round-trip: {'✓ PASS' if results['CBC'] else '✗ FAIL'}")
    
    # Test CFB
    print("\nTest 3: CFB Mode")
    enc_blocks = cfb_mode(blocks, key_bin, iv_bin, "e", verbose=False)
    dec_blocks = cfb_mode(enc_blocks, key_bin, iv_bin, "d", verbose=False)
    results['CFB'] = blocks == dec_blocks
    print(f"  Round-trip: {'✓ PASS' if results['CFB'] else '✗ FAIL'}")
    
    # Test OFB
    print("\nTest 4: OFB Mode")
    enc_blocks = ofb_mode(blocks, key_bin, iv_bin, "e", verbose=False)
    dec_blocks = ofb_mode(enc_blocks, key_bin, iv_bin, "d", verbose=False)
    results['OFB'] = blocks == dec_blocks
    print(f"  Round-trip: {'✓ PASS' if results['OFB'] else '✗ FAIL'}")
    
    # Test CTR
    print("\nTest 5: CTR Mode")
    enc_blocks = ctr_mode(blocks, key_bin, iv_bin, "e", verbose=False)
    dec_blocks = ctr_mode(enc_blocks, key_bin, iv_bin, "d", verbose=False)
    results['CTR'] = blocks == dec_blocks
    print(f"  Round-trip: {'✓ PASS' if results['CTR'] else '✗ FAIL'}")
    
    print("\n" + "=" * 70)
    all_pass = all(results.values())
    print(f"OVERALL: {'✓ ALL TESTS PASSED' if all_pass else '✗ SOME TESTS FAILED'}")
    print("=" * 70)
    return all_pass


if __name__ == "__main__":
    test_block_modes()

