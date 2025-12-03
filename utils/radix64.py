"""Convert strings and hexadecimal values to base64 encoding with detailed debug output."""

import string
from utils.formatting_utils import print_section_header, print_step_header


def _bytes_to_base64(byte_data: bytes, debug: bool = False) -> str:
    """Convert bytes to base64 encoding with optional debug output."""
    # Base64 alphabet
    b64_alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    # Convert bytes to bits
    bits = "".join(format(byte, "08b") for byte in byte_data)
    if debug:
        print(f"As binary: {bits}")
        # Add spaces every 8 bits for readability
        readable_bits = " ".join(bits[i : i + 8] for i in range(0, len(bits), 8))
        print(f"As binary (grouped by bytes): {readable_bits}")

    # Pad with zeros if needed
    padding_length = (6 - (len(bits) % 6)) % 6
    bits += "0" * padding_length
    if debug and padding_length > 0:
        print(f"After padding with {padding_length} zeros: {bits}")

    # Convert 6 bits at a time to base64 characters
    result = ""
    if debug:
        print("\nConverting 6-bit chunks to Base64:")

    for i in range(0, len(bits), 6):
        chunk = bits[i : i + 6]
        index = int(chunk, 2)
        if debug:
            print(f"  Chunk: {chunk} -> Decimal: {index} -> Base64: {b64_alphabet[index]}")
        result += b64_alphabet[index]

    # Add padding '=' characters
    padding = (4 - (len(result) % 4)) % 4
    result += "=" * padding
    if debug and padding > 0:
        print(f"\nAdding {padding} padding '=' characters")

    if debug:
        print(f"Final Base64 result: {result}")

    return result


def str_to_base64(input_str: str, debug: bool = False) -> str:
    """Convert a string to base64 encoding with optional debug output.

    Args:
        input_str: Input string to encode
        debug: If True, prints detailed conversion steps

    Returns:
        Base64 encoded string
    """
    if debug:
        print_section_header("Radix-64 (Base64) Encoding")
        print_step_header(1, "Input Processing")
        print(f"Input string: {input_str}")

    # Convert string to bytes
    byte_data = input_str.encode()
    if debug:
        print(f"As bytes: {byte_data}")
        print(f"Individual bytes (decimal): {list(byte_data)}")
        hex_representation = " ".join(f"{b:02x}" for b in byte_data)
        print(f"As hex: {hex_representation}")
        print_step_header(2, "Binary Conversion")

    return _bytes_to_base64(byte_data, debug)


def hex_to_base64(hex_str: str, debug: bool = False) -> str:
    """Convert a hexadecimal string to base64 encoding.

    Raises:
        ValueError: If the input is not a valid hexadecimal string
    """
    if debug:
        print_section_header("Radix-64 (Base64) Encoding")
        print_step_header(1, "Input Processing")
        print(f"Input hex string: {hex_str}")

    # Remove '0x' prefix if present
    hex_str = hex_str.replace("0x", "").replace("0X", "")
    if debug:
        print(f"After removing 0x prefix: {hex_str}")

    # Validate hex string
    if not all(c in string.hexdigits for c in hex_str):
        msg = "Invalid hexadecimal string"
        raise ValueError(msg)

    # Convert hex to bytes and use the same process as `str_to_base64`
    byte_data = bytes.fromhex(hex_str)
    if debug:
        print(f"As bytes: {byte_data}")
        print(f"Individual bytes (decimal): {list(byte_data)}")
        print_step_header(2, "Binary Conversion")

    return _bytes_to_base64(byte_data, debug)


def handle_radix64() -> None:
    """CLI handler for Radix-64 operations."""
    print_section_header("Radix-64 (Base64) Encoding")
    print("1. Encode String")
    print("2. Encode Hex String")
    
    choice = input("\nEnter choice (1-2): ").strip()
    
    if choice == "1":
        message = input("Enter string to encode: ")
        verbose = input("Show step-by-step details? (y/n): ").lower() == "y"
        
        result = str_to_base64(message, debug=verbose)
        if not verbose:
            print(f"\nBase64 Result: {result}")
            
    elif choice == "2":
        try:
            hex_str = input("Enter hex string (e.g., 0x4a2b): ")
            verbose = input("Show step-by-step details? (y/n): ").lower() == "y"
            
            result = hex_to_base64(hex_str, debug=verbose)
            if not verbose:
                print(f"\nBase64 Result: {result}")
                
        except ValueError as e:
            print(f"\n[Error] {e}")
            
    else:
        print("\n[Error] Invalid choice.")


if __name__ == "__main__":
    # Test cases
    assert str_to_base64("Security") == "U2VjdXJpdHk="
    assert hex_to_base64("0x34fe9e33") == "NP6eMw=="
    print("Self-test passed!")
