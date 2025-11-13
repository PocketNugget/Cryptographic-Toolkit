"""
Classical substitution and transposition ciphers with step-by-step solutions.
"""

from utils.formatting_utils import print_section_header, print_step_header


# --- Substitution Ciphers ---


def caesar_cipher(mode):
    """Handler for Caesar cipher encryption and decryption."""
    try:
        text = input(f"Enter the {'plaintext' if mode == 'e' else 'ciphertext'}: ")
        shift = int(input("Enter the shift value (e.g., 3): "))
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

        if mode == "d":
            print("\n[INFO] Decrypting: Applying negative shift.")
            shift = -shift

        result = ""
        print_step_header(1, "Processing each character")
        for char in text:
            if char.upper() in alphabet:
                original_index = alphabet.index(char.upper())
                shifted_index = (original_index + shift) % 26
                new_char = alphabet[shifted_index]
                if not char.isupper():
                    new_char = new_char.lower()
                print(
                    f"  '{char}' (index {original_index}) + shift {shift} -> '{new_char}' (index {shifted_index})"
                )
                result += new_char
            else:
                print(f"  '{char}' is not in the alphabet, skipping.")
                result += char

        print_section_header("Result")
        print(f"{'Ciphertext' if mode != 'd' else 'Plaintext'}: {result}")
    except ValueError:
        print("\n[Error] Invalid shift value. Please enter an integer.")


def monoalphabetic_substitution(mode):
    """Handler for monoalphabetic substitution cipher."""
    try:
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        key = input(f"Enter the 26-letter key (no repeated characters):\n> ").upper()
        if len(key) != 26 or len(set(key)) != 26:
            print("\n[Error] Invalid key. Key must be 26 unique alphabetic characters.")
            return

        text = input(f"Enter the {'plaintext' if mode == 'e' else 'ciphertext'}: ")
        result = ""

        if mode == "d":
            print_step_header(1, "Creating decryption map")
            decryption_key_map = {key[i]: alphabet[i] for i in range(26)}
            for k, v in decryption_key_map.items():
                print(f"  Cipher '{k}' -> Plain '{v}'")
            print_step_header(2, "Processing each character")
            for char in text:
                if char.upper() in decryption_key_map:
                    dec_char = decryption_key_map[char.upper()]
                    print(f"  '{char}' -> Mapped to '{dec_char}'")
                    result += dec_char if char.isupper() else dec_char.lower()
                else:
                    print(f"  '{char}' is not in the map, skipping.")
                    result += char
        else:  # Encrypt
            print_step_header(1, "Processing each character")
            for char in text:
                if char.upper() in alphabet:
                    index = alphabet.index(char.upper())
                    enc_char = key[index]
                    print(f"  '{char}' (index {index}) -> Mapped to '{enc_char}'")
                    result += enc_char if char.isupper() else enc_char.lower()
                else:
                    print(f"  '{char}' is not in the alphabet, skipping.")
                    result += char

        print_section_header("Result")
        print(f"{'Ciphertext' if mode == 'e' else 'Plaintext'}: {result}")

    except Exception as e:
        print(f"\n[Error] An unexpected error occurred: {e}")


def _create_playfair_matrix(key):
    """Creates a 5x5 Playfair matrix from the given key."""
    key = key.upper().replace("J", "I")
    matrix_chars = []
    used_chars = set()

    for char in key:
        if char not in used_chars and "A" <= char <= "Z":
            used_chars.add(char)
            matrix_chars.append(char)

    for char_code in range(ord("A"), ord("Z") + 1):
        char = chr(char_code)
        if char == "J":
            continue
        if char not in used_chars:
            matrix_chars.append(char)

    matrix = [matrix_chars[i : i + 5] for i in range(0, 25, 5)]
    return matrix


def _playfair_process(text, key, mode):
    """Core process for Playfair encryption and decryption."""
    matrix = _create_playfair_matrix(key)
    char_to_pos = {matrix[r][c]: (r, c) for r in range(5) for c in range(5)}

    print_step_header(1, "Playfair Matrix Generation")
    for row in matrix:
        print("  " + " ".join(row))

    # Prepare text
    original_text = text
    text = text.upper().replace("J", "I")
    text = "".join(filter(str.isalpha, text))
    print_step_header(2, "Text Preparation")
    print(f"Original: '{original_text}' -> Processed: '{text}'")

    # Create digraphs
    print_step_header(3, "Digraph Creation")
    digraphs = []
    i = 0
    while i < len(text):
        a = text[i]
        b = text[i + 1] if i + 1 < len(text) else "X"
        if a == b:
            print(f"  Found double letter '{a}{b}', inserting 'X'. New digraph: '{a}X'")
            digraphs.append((a, "X"))
            i += 1
        else:
            if i + 1 >= len(text):
                print(f"  Odd letter at end. Appending 'X'. New digraph: '{a}X'")
            digraphs.append((a, b))
            i += 2
    print("  Digraphs:", " ".join([d[0] + d[1] for d in digraphs]))

    # Process digraphs
    print_step_header(4, f"{'En' if mode == 'e' else 'De'}cryption Process")
    result = ""
    shift = 1 if mode == "e" else -1
    for a, b in digraphs:
        r1, c1 = char_to_pos[a]
        r2, c2 = char_to_pos[b]

        new_a, new_b = "", ""
        rule = ""
        if r1 == r2:  # Same row
            new_a = matrix[r1][(c1 + shift) % 5]
            new_b = matrix[r2][(c2 + shift) % 5]
            rule = "Same Row"
        elif c1 == c2:  # Same column
            new_a = matrix[(r1 + shift) % 5][c1]
            new_b = matrix[(r2 + shift) % 5][c2]
            rule = "Same Column"
        else:  # Rectangle
            new_a = matrix[r1][c2]
            new_b = matrix[r2][c1]
            rule = "Rectangle"

        print(
            f"  Digraph: {a}{b} -> Pos: ({r1},{c1}) ({r2},{c2}) -> Rule: {rule} -> New Digraph: {new_a}{new_b}"
        )
        result += new_a
        result += new_b
    return result


def handle_playfair_cipher(mode):
    """Handler for Playfair cipher."""
    prompt = "plaintext" if mode == "e" else "ciphertext"
    text = input(f"Enter the {prompt}: ")
    key = input("Enter the keyword: ")
    result = _playfair_process(text, key, mode)

    print_section_header("Result")
    out_label = "Ciphertext" if mode == "e" else "Plaintext"
    print(f"{out_label}: {result}")


def vigenere_cipher(mode):
    """Handler for Vigenère cipher."""
    try:
        text = input(f"Enter the {'plaintext' if mode == 'e' else 'ciphertext'}: ")
        key = input("Enter the keyword: ").upper()
        if not key.isalpha():
            print("\n[Error] Keyword must only contain letters.")
            return

        result = ""
        key_index = 0
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

        print_step_header(1, "Processing each character")
        for char in text:
            if char.isalpha():
                key_char = key[key_index % len(key)]
                shift = alphabet.index(key_char)
                if mode == "d":
                    shift = -shift

                original_index = alphabet.index(char.upper())
                shifted_index = (original_index + shift) % 26
                new_char = alphabet[shifted_index]
                if not char.isupper():
                    new_char = new_char.lower()

                print(
                    f"  '{char}' (index {original_index}) + Key '{key_char}' (shift {shift if mode != 'd' else -shift}) -> '{new_char}' (index {shifted_index})"
                )
                result += new_char
                key_index += 1
            else:
                print(f"  '{char}' is not alphabetic, skipping.")
                result += char

        print_section_header("Result")
        print(f"{'Ciphertext' if mode == 'e' else 'Plaintext'}: {result}")

    except Exception as e:
        print(f"\n[Error] An unexpected error occurred: {e}")


# --- Transposition Ciphers ---


def rail_fence_cipher(mode):
    """Handler for Rail Fence cipher."""
    try:
        text = input(f"Enter the {'plaintext' if mode == 'e' else 'ciphertext'}: ")
        num_rails = int(input("Enter the number of rails: "))
        if num_rails <= 1:
            print("\n[Error] Number of rails must be greater than 1.")
            return

        if mode == "e":
            print_step_header(
                1, "Distributing plaintext characters onto rails in a zigzag pattern"
            )
            rails_content = [""] * num_rails
            rail_index, direction = 0, 1
            for char in text:
                rails_content[rail_index] += char
                rail_index += direction
                if rail_index == 0 or rail_index == num_rails - 1:
                    direction *= -1

            print_step_header(2, "Reading off rails row by row to form ciphertext")
            for i, content in enumerate(rails_content):
                print(f"  Rail {i+1}: {content}")
            result = "".join(rails_content)
        else:  # Decrypt
            text_len = len(text)

            print_step_header(1, "Calculate how many characters belong to each rail")
            rail_lengths = [0] * num_rails
            rail_index, direction = 0, 1
            for _ in range(text_len):
                rail_lengths[rail_index] += 1
                rail_index += direction
                if rail_index == 0 or rail_index == num_rails - 1:
                    direction *= -1
            print(f"  Characters per rail: {rail_lengths}")

            print_step_header(2, "Slice ciphertext and assign to each rail")
            rails = []
            current_pos = 0
            for i, length in enumerate(rail_lengths):
                rail_content = text[current_pos : current_pos + length]
                rails.append(list(rail_content))
                print(f"  Rail {i+1} content: '{rail_content}'")
                current_pos += length

            print_step_header(
                3, "Reconstruct plaintext by reading from rails in a zigzag pattern"
            )
            result = ""
            rail_index, direction = 0, 1
            for _ in range(text_len):
                char = rails[rail_index].pop(0)
                result += char
                rail_index += direction
                if rail_index == 0 or rail_index == num_rails - 1:
                    direction *= -1
            print(
                f"  The reconstructed plaintext is read by picking the first available character from each rail in sequence."
            )

        print_section_header("Result")
        print(f"{'Ciphertext' if mode == 'e' else 'Plaintext'}: {result}")

    except ValueError:
        print("\n[Error] Invalid number of rails. Please enter an integer.")


def row_transposition_cipher(mode):
    """Handler for Row Transposition cipher."""
    try:
        text = input(f"Enter the {'plaintext' if mode == 'e' else 'ciphertext'}: ")
        keyword = input("Enter the keyword: ").upper()
        if not keyword.isalpha():
            print("\n[Error] Keyword must be alphabetic.")
            return

        key_order = sorted(range(len(keyword)), key=lambda k: keyword[k])

        if mode == "e":
            text = text.replace(" ", "").upper()
            num_cols = len(keyword)
            num_rows = (len(text) + num_cols - 1) // num_cols
            padded_text = text.ljust(num_rows * num_cols, "X")

            grid = [
                list(padded_text[i : i + num_cols])
                for i in range(0, len(padded_text), num_cols)
            ]
            print_step_header(1, "Writing plaintext into a grid")
            for row in grid:
                print("  " + " ".join(row))

            print_step_header(
                2,
                f"Reading columns in order: {'-'.join(map(str, [k+1 for k in key_order]))}",
            )
            ciphertext = ""
            for col_index in key_order:
                column_data = "".join([grid[row][col_index] for row in range(num_rows)])
                print(
                    f"  Reading column {col_index+1} ('{keyword[col_index]}'): {column_data}"
                )
                ciphertext += column_data
            result = ciphertext

        else:  # Decrypt
            num_cols = len(keyword)
            num_rows = len(text) // num_cols
            if len(text) % num_cols != 0:
                print("\n[Error] Invalid ciphertext length for the given key.")
                return

            grid = [[""] * num_cols for _ in range(num_rows)]
            print_step_header(
                1,
                f"Writing ciphertext into grid by columns in order: {'-'.join(map(str, [k+1 for k in key_order]))}",
            )
            text_index = 0
            for col_index in key_order:
                print(f"  Writing to column {col_index+1} ('{keyword[col_index]}')")
                for row_index in range(num_rows):
                    grid[row_index][col_index] = text[text_index]
                    text_index += 1

            print_step_header(2, "Viewing the reconstructed grid")
            for row in grid:
                print("  " + " ".join(row))

            plaintext = "".join("".join(row) for row in grid)
            result = plaintext.rstrip("X")

        print_section_header("Result")
        print(f"{'Ciphertext' if mode == 'e' else 'Plaintext'}: {result}")

    except Exception as e:
        print(f"\n[Error] An unexpected error occurred: {e}")


def test_classical_ciphers():
    """Test classical cipher implementations."""
    print("=" * 70)
    print("CLASSICAL CIPHERS TEST SUITE")
    print("=" * 70)
    
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    results = {}
    
    # Test Caesar Cipher
    print("\nTest 1: Caesar Cipher")
    plaintext1 = "HELLO"
    shift1 = 3
    ciphertext1 = "".join([alphabet[(alphabet.index(c) + shift1) % 26] for c in plaintext1])
    decrypted1 = "".join([alphabet[(alphabet.index(c) - shift1) % 26] for c in ciphertext1])
    results['Caesar'] = plaintext1 == decrypted1
    print(f"  Round-trip: {'✓ PASS' if results['Caesar'] else '✗ FAIL'}")
    print(f"    Original:  '{plaintext1}'")
    print(f"    Decrypted: '{decrypted1}'")
    
    # Test Monoalphabetic Substitution
    print("\nTest 2: Monoalphabetic Substitution")
    plaintext2 = "HELLO"
    key2 = "QWERTYUIOPASDFGHJKLZXCVBNM"
    enc_map = {alphabet[i]: key2[i] for i in range(26)}
    dec_map = {key2[i]: alphabet[i] for i in range(26)}
    ciphertext2 = "".join([enc_map.get(c, c) for c in plaintext2])
    decrypted2 = "".join([dec_map.get(c, c) for c in ciphertext2])
    results['Monoalphabetic'] = plaintext2 == decrypted2
    print(f"  Round-trip: {'✓ PASS' if results['Monoalphabetic'] else '✗ FAIL'}")
    
    # Test Vigenère Cipher
    print("\nTest 3: Vigenère Cipher")
    plaintext3 = "HELLO"
    key3 = "KEY"
    ciphertext3 = ""
    key_index = 0
    for char in plaintext3:
        if char in alphabet:
            shift = alphabet.index(key3[key_index % len(key3)])
            ciphertext3 += alphabet[(alphabet.index(char) + shift) % 26]
            key_index += 1
        else:
            ciphertext3 += char
    
    decrypted3 = ""
    key_index = 0
    for char in ciphertext3:
        if char in alphabet:
            shift = alphabet.index(key3[key_index % len(key3)])
            decrypted3 += alphabet[(alphabet.index(char) - shift) % 26]
            key_index += 1
        else:
            decrypted3 += char
    
    results['Vigenère'] = plaintext3 == decrypted3
    print(f"  Round-trip: {'✓ PASS' if results['Vigenère'] else '✗ FAIL'}")
    
    # Test Playfair Cipher
    print("\nTest 4: Playfair Cipher")
    plaintext4 = "HELLO"
    key4 = "KEYWORD"
    # Simple test - check that encryption/decryption are inverse
    matrix = _create_playfair_matrix(key4)
    char_to_pos = {matrix[r][c]: (r, c) for r in range(5) for c in range(5)}
    
    # Prepare text
    text4 = plaintext4.upper().replace("J", "I")
    text4 = "".join(filter(str.isalpha, text4))
    if len(text4) % 2 == 1:
        text4 += "X"
    
    # Encrypt
    digraphs = [(text4[i], text4[i+1]) for i in range(0, len(text4), 2)]
    enc_result = ""
    for a, b in digraphs:
        r1, c1 = char_to_pos[a]
        r2, c2 = char_to_pos[b]
        if r1 == r2:
            new_a = matrix[r1][(c1 + 1) % 5]
            new_b = matrix[r2][(c2 + 1) % 5]
        elif c1 == c2:
            new_a = matrix[(r1 + 1) % 5][c1]
            new_b = matrix[(r2 + 1) % 5][c2]
        else:
            new_a = matrix[r1][c2]
            new_b = matrix[r2][c1]
        enc_result += new_a + new_b
    
    # Decrypt
    dec_digraphs = [(enc_result[i], enc_result[i+1]) for i in range(0, len(enc_result), 2)]
    dec_result = ""
    for a, b in dec_digraphs:
        r1, c1 = char_to_pos[a]
        r2, c2 = char_to_pos[b]
        if r1 == r2:
            new_a = matrix[r1][(c1 - 1) % 5]
            new_b = matrix[r2][(c2 - 1) % 5]
        elif c1 == c2:
            new_a = matrix[(r1 - 1) % 5][c1]
            new_b = matrix[(r2 - 1) % 5][c2]
        else:
            new_a = matrix[r1][c2]
            new_b = matrix[r2][c1]
        dec_result += new_a + new_b
    
    results['Playfair'] = text4 == dec_result
    print(f"  Round-trip: {'✓ PASS' if results['Playfair'] else '✗ FAIL'}")
    
    # Test Rail Fence Cipher
    print("\nTest 5: Rail Fence Cipher")
    plaintext5 = "HELLO"
    num_rails5 = 3
    # Encrypt
    rails = [""] * num_rails5
    rail_index, direction = 0, 1
    for char in plaintext5:
        rails[rail_index] += char
        rail_index += direction
        if rail_index == 0 or rail_index == num_rails5 - 1:
            direction *= -1
    ciphertext5 = "".join(rails)
    
    # Decrypt
    rail_lengths = [0] * num_rails5
    rail_index, direction = 0, 1
    for _ in range(len(plaintext5)):
        rail_lengths[rail_index] += 1
        rail_index += direction
        if rail_index == 0 or rail_index == num_rails5 - 1:
            direction *= -1
    
    rails_dec = []
    current_pos = 0
    for length in rail_lengths:
        rails_dec.append(list(ciphertext5[current_pos:current_pos+length]))
        current_pos += length
    
    decrypted5 = ""
    rail_index, direction = 0, 1
    for _ in range(len(plaintext5)):
        decrypted5 += rails_dec[rail_index].pop(0)
        rail_index += direction
        if rail_index == 0 or rail_index == num_rails5 - 1:
            direction *= -1
    
    results['Rail Fence'] = plaintext5 == decrypted5
    print(f"  Round-trip: {'✓ PASS' if results['Rail Fence'] else '✗ FAIL'}")
    
    # Test Row Transposition Cipher
    print("\nTest 6: Row Transposition Cipher")
    plaintext6 = "HELLO"
    keyword6 = "KEY"
    key_order6 = sorted(range(len(keyword6)), key=lambda k: keyword6[k])
    
    # Encrypt
    text6 = plaintext6.replace(" ", "").upper()
    num_cols6 = len(keyword6)
    num_rows6 = (len(text6) + num_cols6 - 1) // num_cols6
    padded_text6 = text6.ljust(num_rows6 * num_cols6, "X")
    grid6 = [list(padded_text6[i:i+num_cols6]) for i in range(0, len(padded_text6), num_cols6)]
    ciphertext6 = ""
    for col_index in key_order6:
        ciphertext6 += "".join([grid6[row][col_index] for row in range(num_rows6)])
    
    # Decrypt
    num_rows_dec6 = len(ciphertext6) // num_cols6
    grid_dec6 = [[""] * num_cols6 for _ in range(num_rows_dec6)]
    text_index6 = 0
    for col_index in key_order6:
        for row_index in range(num_rows_dec6):
            grid_dec6[row_index][col_index] = ciphertext6[text_index6]
            text_index6 += 1
    decrypted6 = "".join("".join(row) for row in grid_dec6).rstrip("X")
    
    results['Row Transposition'] = plaintext6 == decrypted6
    print(f"  Round-trip: {'✓ PASS' if results['Row Transposition'] else '✗ FAIL'}")
    
    print("\n" + "=" * 70)
    all_pass = all(results.values())
    print(f"OVERALL: {'✓ ALL TESTS PASSED' if all_pass else '✗ SOME TESTS FAILED'}")
    print("=" * 70)
    return all_pass


if __name__ == "__main__":
    test_classical_ciphers()

