"""Sha512 module for hashing strings and analyzing padding for specific bit lengths."""

import binascii
import struct
from utils.formatting_utils import print_section_header, print_step_header

initial_hash = (
    0x6A09E667F3BCC908,
    0xBB67AE8584CAA73B,
    0x3C6EF372FE94F82B,
    0xA54FF53A5F1D36F1,
    0x510E527FADE682D1,
    0x9B05688C2B3E6C1F,
    0x1F83D9ABFB41BD6B,
    0x5BE0CD19137E2179,
)

round_constants = (
    0x428A2F98D728AE22,
    0x7137449123EF65CD,
    0xB5C0FBCFEC4D3B2F,
    0xE9B5DBA58189DBBC,
    0x3956C25BF348B538,
    0x59F111F1B605D019,
    0x923F82A4AF194F9B,
    0xAB1C5ED5DA6D8118,
    0xD807AA98A3030242,
    0x12835B0145706FBE,
    0x243185BE4EE4B28C,
    0x550C7DC3D5FFB4E2,
    0x72BE5D74F27B896F,
    0x80DEB1FE3B1696B1,
    0x9BDC06A725C71235,
    0xC19BF174CF692694,
    0xE49B69C19EF14AD2,
    0xEFBE4786384F25E3,
    0x0FC19DC68B8CD5B5,
    0x240CA1CC77AC9C65,
    0x2DE92C6F592B0275,
    0x4A7484AA6EA6E483,
    0x5CB0A9DCBD41FBD4,
    0x76F988DA831153B5,
    0x983E5152EE66DFAB,
    0xA831C66D2DB43210,
    0xB00327C898FB213F,
    0xBF597FC7BEEF0EE4,
    0xC6E00BF33DA88FC2,
    0xD5A79147930AA725,
    0x06CA6351E003826F,
    0x142929670A0E6E70,
    0x27B70A8546D22FFC,
    0x2E1B21385C26C926,
    0x4D2C6DFC5AC42AED,
    0x53380D139D95B3DF,
    0x650A73548BAF63DE,
    0x766A0ABB3C77B2A8,
    0x81C2C92E47EDAEE6,
    0x92722C851482353B,
    0xA2BFE8A14CF10364,
    0xA81A664BBC423001,
    0xC24B8B70D0F89791,
    0xC76C51A30654BE30,
    0xD192E819D6EF5218,
    0xD69906245565A910,
    0xF40E35855771202A,
    0x106AA07032BBD1B8,
    0x19A4C116B8D2D0C8,
    0x1E376C085141AB53,
    0x2748774CDF8EEB99,
    0x34B0BCB5E19B48A8,
    0x391C0CB3C5C95A63,
    0x4ED8AA4AE3418ACB,
    0x5B9CCA4F7763E373,
    0x682E6FF3D6B2B8A3,
    0x748F82EE5DEFB2FC,
    0x78A5636F43172F60,
    0x84C87814A1F0AB72,
    0x8CC702081A6439EC,
    0x90BEFFFA23631E28,
    0xA4506CEBDE82BDE9,
    0xBEF9A3F7B2C67915,
    0xC67178F2E372532B,
    0xCA273ECEEA26619C,
    0xD186B8C721C0C207,
    0xEADA7DD6CDE0EB1E,
    0xF57D4F7FEE6ED178,
    0x06F067AA72176FBA,
    0x0A637DC5A2C898A6,
    0x113F9804BEF90DAE,
    0x1B710B35131C471B,
    0x28DB77F523047D84,
    0x32CAAB7B40C72493,
    0x3C9EBE0A15C9BEBC,
    0x431D67C49C100D4C,
    0x4CC5D4BECB3E42B6,
    0x597F299CFC657E2A,
    0x5FCB6FAB3AD6FAEC,
    0x6C44198C4A475817,
    0x98,
)


def _right_rotate(n: int, bits: int) -> int:
    return (n >> bits) | (n << (64 - bits)) & 0xFFFFFFFFFFFFFFFF


def _format_hex(value: int) -> str:
    """Format a 64-bit integer as a 16-character hex string."""
    return f"{value:016x}"


def analyze_padding(bit_length: int) -> tuple[str, str]:
    """Analyze the padding and length fields needed for a message of given bit length.

    Args:
        bit_length: int: Length of the message in bits

    Returns:
        Tuple[str, str]: (padding_hex, length_field_hex)
    """
    # Step 1: Calculate required padding bits
    padding_bits = (896 - (bit_length % 1024)) % 1024
    if padding_bits < 1:
        padding_bits += 1024

    # Convert to bytes (rounding up for partial bytes)
    padding_bytes = (padding_bits + 7) // 8

    # Create padding bytes (0x80 followed by zeros)
    padding = bytearray([0x80]) + bytearray([0] * (padding_bytes - 1))

    # Create length field (128 bits = 16 bytes)
    length_field = bytearray(struct.pack("!Q", 0) + struct.pack("!Q", bit_length))

    return padding.hex(), length_field.hex()


def sha512(message: str | int, verbose: bool = False, is_bit_length: bool = False) -> str | tuple[str, str]:
    """Hashes the given message using SHA-512 algorithm or analyzes padding for a bit length.

    Raises:
        TypeError: If the message type is incorrect
    """
    if is_bit_length:
        if not isinstance(message, int):
            msg = "Bit length must be an integer."
            raise TypeError(msg)

        padding_hex, length_field_hex = analyze_padding(message)
        padding_bits = (896 - (message % 1024)) % 1024
        if padding_bits < 1:
            padding_bits += 1024

        if verbose:
            print_section_header(f"SHA-512 Padding Analysis for {message}-bit message")

            print("\n1. Initial Message State:")
            print(f"   - Message length: {message} bits")
            print(f"   - Bytes needed (ceiling): {(message + 7) // 8} bytes")

            print("\n2. SHA-512 Padding Rules:")
            print("   - Total length must be a multiple of 1024 bits")
            print("   - Message + Padding (excluding length) must be congruent to 896 mod 1024 bits")
            print("   - Padding starts with '1' bit followed by necessary '0' bits")
            print("   - Last 128 bits reserved for length field")

            print("\n3. Padding Calculation:")
            print(f"   - Current length mod 1024: {message % 1024} bits")
            print(f"   - Bits needed to reach 896 mod 1024: {padding_bits} bits")
            print(f"   - Total padding bytes needed: {(padding_bits + 7) // 8} bytes")
            print("   - Padding structure:")
            print("     * First byte: 0x80 (binary: 10000000)")
            print(f"     * Following zero bits: {padding_bits - 1}")

            print("\n4. Final Padding (hex):")
            print(f"   {padding_hex}")

            print("\n5. Length Field (128 bits, hex):")
            print(f"   {length_field_hex}")
            print(f"   (Represents {message} in big-endian format)")

            total_bits = message + padding_bits + 128  # message + padding + length field

            print("\n6. Final Structure:")
            print(f"   - Original message: {message} bits")
            print(f"   - Padding field: {padding_bits} bits")
            print("   - Length field: 128 bits")
            print(f"   - Total length: {total_bits} bits")
            print(f"   - Number of 1024-bit blocks: {total_bits // 1024}")

            msg_pad_bits = message + padding_bits
            print("\n7. Verification:")
            print(f"   - Is total length multiple of 1024? {total_bits % 1024 == 0}")
            print(f"   - Is message+padding ≡ 896 mod 1024? {msg_pad_bits % 1024 == 896}")
            print(f"   - Does padding start with 0x80? {padding_hex.startswith('80')}")
            print(f"   - Is length field correct? {int(length_field_hex, 16) == message}")

        return padding_hex, length_field_hex

    # Original SHA-512 logic for string messages
    if not isinstance(message, str):
        msg = "Given message should be a string."
        raise TypeError(msg)

    if verbose:
        print_section_header("SHA-512 Hashing Process")
        print(f"Processing message: '{message}'")
        print(f"Original message length: {len(message)} bytes")
        print_step_header(1, "Append padding bits")

    message_array = bytearray(message, encoding="utf-8")
    mdi = len(message_array) % 128
    padding_len = 119 - mdi if mdi < 112 else 247 - mdi

    if verbose:
        print(f"Original message in hex: {message_array.hex()}")
        print(f"Padding length needed: {padding_len + 1} bytes")  # +1 for the 0x80 byte

    message_array.append(0x80)
    message_array.extend([0] * padding_len)

    if verbose:
        print_step_header(2, "Append length")
        print(f"Original message length in bits: {len(message) * 8}")

    ending = struct.pack("!Q", len(message) * 8)
    message_array.extend(bytearray(ending))

    if verbose:
        print(f"Final padded message length: {len(message_array)} bytes")
        print(f"Number of 1024-bit blocks: {len(message_array) // 128}")
        print_step_header(3, "Initialize hash buffer")
        for i, h in enumerate(initial_hash):
            print(f"H{i} = {_format_hex(h)}")

    sha512_hash = list(initial_hash)

    # Process each 1024-bit (128-byte) block
    for chunk_start in range(0, len(message_array), 128):
        if verbose:
            print(f"\nProcessing block {chunk_start // 128 + 1}")

        chunk = message_array[chunk_start : chunk_start + 128]

        # Prepare message schedule W
        w = [0] * 80
        w[0:16] = struct.unpack("!16Q", chunk)

        if verbose:
            print("\nInitial message schedule (W0-W15):")
            for i in range(16):
                print(f"W{i:2d} = {_format_hex(w[i])}")

        # Extend the message schedule
        for i in range(16, 80):
            s0 = _right_rotate(w[i - 15], 1) ^ _right_rotate(w[i - 15], 8) ^ (w[i - 15] >> 7)
            s1 = _right_rotate(w[i - 2], 19) ^ _right_rotate(w[i - 2], 61) ^ (w[i - 2] >> 6)
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFFFFFFFFFF

            if verbose and i < 20:  # Show the first few extended words
                print(f"W{i:2d} = {_format_hex(w[i])}")

        # Initialize working variables
        a, b, c, d, e, f, g, h = sha512_hash

        if verbose:
            print("\nInitial working variables:")
            print(f"a = {_format_hex(a)}")
            print(f"b = {_format_hex(b)}")
            print(f"c = {_format_hex(c)}")
            print(f"d = {_format_hex(d)}")
            print(f"e = {_format_hex(e)}")
            print(f"f = {_format_hex(f)}")
            print(f"g = {_format_hex(g)}")
            print(f"h = {_format_hex(h)}")

        # Main hash computation
        for i in range(80):
            if verbose and i < 2:  # Show details for the first few rounds
                print(f"\nRound {i + 1}:")

            sum1 = _right_rotate(e, 14) ^ _right_rotate(e, 18) ^ _right_rotate(e, 41)
            ch = (e & f) ^ (~e & g)
            temp1 = h + sum1 + ch + round_constants[i] + w[i]
            sum0 = _right_rotate(a, 28) ^ _right_rotate(a, 34) ^ _right_rotate(a, 39)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = sum0 + maj

            if verbose and i < 2:
                print(f"sum1 = {_format_hex(sum1)}")
                print(f"ch = {_format_hex(ch)}")
                print(f"temp1 = {_format_hex(temp1)}")
                print(f"sum0 = {_format_hex(sum0)}")
                print(f"maj = {_format_hex(maj)}")
                print(f"temp2 = {_format_hex(temp2)}")

            h = g
            g = f
            f = e
            e = (d + temp1) & 0xFFFFFFFFFFFFFFFF
            d = c
            c = b
            b = a
            a = (temp1 + temp2) & 0xFFFFFFFFFFFFFFFF

            if verbose and i < 2:
                print("\nUpdated working variables:")
                print(f"a = {_format_hex(a)}")
                print(f"b = {_format_hex(b)}")
                print(f"c = {_format_hex(c)}")
                print(f"d = {_format_hex(d)}")
                print(f"e = {_format_hex(e)}")
                print(f"f = {_format_hex(f)}")
                print(f"g = {_format_hex(g)}")
                print(f"h = {_format_hex(h)}")

        # Compute intermediate hash value
        sha512_hash = [
            (x + y) & 0xFFFFFFFFFFFFFFFF for x, y in zip(sha512_hash, (a, b, c, d, e, f, g, h), strict=False)
        ]

        if verbose:
            print("\nIntermediate hash value:")
            for i, h in enumerate(sha512_hash):
                print(f"H{i} = {_format_hex(h)}")

    if verbose:
        print_step_header(4, "Final hash value")

    final_hash = binascii.hexlify(b"".join(struct.pack("!Q", element) for element in sha512_hash)).decode()

    if verbose:
        print(final_hash)

    return final_hash


def handle_sha512() -> None:
    """CLI handler for SHA-512 operations."""
    print_section_header("SHA-512 Hash Function")
    print("1. Hash a string")
    print("2. Analyze padding for bit length")
    
    choice = input("\nEnter choice (1-2): ").strip()
    
    if choice == "1":
        message = input("Enter message to hash: ")
        verbose = input("Show step-by-step details? (y/n): ").lower() == "y"
        
        result = sha512(message, verbose=verbose)
        if not verbose:
            print(f"\nSHA-512 Hash: {result}")
            
    elif choice == "2":
        try:
            bit_length = int(input("Enter message length in bits: "))
            sha512(bit_length, verbose=True, is_bit_length=True)
        except ValueError:
            print("\n[Error] Invalid input. Please enter an integer.")
            
    else:
        print("\n[Error] Invalid choice.")


if __name__ == "__main__":
    # Test cases
    assert sha512("Hello, world!") == (
        "c1527cd893c124773d811911970c8fe6e857d6df5dc9226bd8a160614c0cd963a4dde"
        "a2b94bb7d36021ef9d865d5cea294a82dd49a0bb269f51f6e7a57f79421"
    )
    print("Self-test passed!")
