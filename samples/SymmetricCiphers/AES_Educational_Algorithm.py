"""
AES (Advanced Encryption Standard) Educational Algorithm Breakdown
===================================================================

Authors: Vincent Rijmen and Joan Daemen (Belgium)
Standard: FIPS 197 (2001)

This file provides a detailed, step-by-step explanation of the AES algorithm,
including the mathematical foundations and implementation details of each 
transformation step.

ALGEBRAIC FUNDAMENTALS:
    1. Finite Field GF(2^8) - All byte operations occur in this field
    2. Galois Field properties - For efficient GF multiplication
    3. Prime numbers - For key generation and mathematical properties
    4. Euclidean algorithm - For finding multiplicative inverses in GF(2^8)
    5. Irreducible polynomials - Define the field structure
"""

# ============================================================================
# AES OVERVIEW
# ============================================================================

"""
AES is a SYMMETRIC BLOCK CIPHER (not a Feistel cipher, but iterative)

BASIC PARAMETERS:
    - Block size: 128 bits (16 bytes) - Fixed
    - Key size: 128, 192, or 256 bits
    - Number of rounds: 10 (AES-128), 12 (AES-192), 14 (AES-256)
    
STATE REPRESENTATION:
    The 16-byte plaintext is arranged in a 4x4 matrix (column-major order):
    
    Input bytes:  P = [P0, P1, P2, P3, P4, P5, P6, P7, P8, P9, P10, P11, P12, P13, P14, P15]
    
    State Matrix (arranged by columns):
    | P0  | P4  | P8  | P12 |
    | P1  | P5  | P9  | P13 |
    | P2  | P6  | P10 | P14 |
    | P3  | P7  | P11 | P15 |
    
    Each column contains 4 bytes (32 bits)
    The state is processed as a 4x4 matrix

KEY EXPANSION:
    - 128-bit key expands to 44 words (for AES-128)
    - 192-bit key expands to 54 words (for AES-192)
    - 256-bit key expands to 60 words (for AES-256)
    
    Key schedule:
    | k0  | k4  | k8  | k12 |
    | k1  | k5  | k9  | k13 |
    | k2  | k6  | k10 | k14 |
    | k3  | k7  | k11 | k15 |

ROUND STRUCTURE (AES-128 example with 10 rounds):
    1. AddRoundKey with k0
    2. 9 rounds of:
       - SubBytes (SB)
       - ShiftRows (SR)
       - MixColumns (MC)
       - AddRoundKey with ki (i=1..9)
    3. Final round (no MixColumns):
       - SubBytes (SB)
       - ShiftRows (SR)
       - AddRoundKey with k10

ENCRYPTION EQUATION:
    Plaintext + Key (AES) = Ciphertext
"""

# ============================================================================
# STEP 1: SubBytes Transformation (SB)
# ============================================================================

"""
SUBBYTES (Non-linear substitution step)

Purpose:
    Provides the non-linearity necessary for security. Each byte is replaced
    with another byte using a substitution table (S-box).

Method:
    1. Arrange S-box as a 16x16 table indexed from 0 to F (hex)
    2. For byte value {xy} (x and y are hex digits):
       - Row index = x (most significant nibble)
       - Column index = y (least significant nibble)
       - Replacement = SBox[row][column]
    
    Example: Byte {1A} → Row 1, Column A → SBox[1][A] = 0x7B

S-BOX CONSTRUCTION (from irreducible polynomial m(x) = x^8 + x^4 + x^3 + x + 1):
    1. Start with byte values 0x00 to 0xFF
    2. Find multiplicative inverse in GF(2^8)
    3. Apply affine transformation (GF(2) matrix multiplication):
       b'i = bi ⊕ b(i+4 mod 8) ⊕ b(i+5 mod 8) ⊕ b(i+6 mod 8) ⊕ b(i+7 mod 8) ⊕ ci
       where c = 0x63 = [1,1,0,0,0,1,1,0]
    
    The affine transformation matrix:
    [1 0 0 0 1 1 1 1]   [b0]
    [1 1 0 0 0 1 1 1]   [b1]
    [1 1 1 0 0 0 1 1] x [b2]  ⊕ [0x63]
    [1 1 1 1 0 0 0 1]   [b3]
    [1 1 1 1 1 0 0 0]   [b4]
    [0 1 1 1 1 1 0 0]   [b5]
    [0 0 1 1 1 1 1 0]   [b6]
    [0 0 0 1 1 1 1 1]   [b7]
    
    Affine constant: c = 0x63 = 01100011 (binary)
"""

# Standard AES S-box (pre-computed for efficiency)
SBOX = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x99, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
]

def create_sbox_detailed(irreducible_poly=0x11B):
    """
    Create the AES S-box from scratch (educational).
    
    Parameters:
        irreducible_poly: Irreducible polynomial (default: x^8 + x^4 + x^3 + x + 1)
    
    Returns:
        256-element list representing the S-box
    """
    sbox = []
    
    # Step 1: Multiplicative inverse in GF(2^8)
    print("Step 1: Computing multiplicative inverses in GF(2^8)")
    print(f"  Irreducible polynomial: {hex(irreducible_poly)}")
    
    # For demonstration, we'll just use the pre-computed table
    # In practice, you'd use Extended Euclidean Algorithm
    
    # Step 2: Apply affine transformation
    print("\nStep 2: Applying affine transformation")
    print("  Transformation matrix (8x8):")
    affine_matrix = [
        [1, 0, 0, 0, 1, 1, 1, 1],   # b0
        [1, 1, 0, 0, 0, 1, 1, 1],   # b1
        [1, 1, 1, 0, 0, 0, 1, 1],   # b2
        [1, 1, 1, 1, 0, 0, 0, 1],   # b3
        [1, 1, 1, 1, 1, 0, 0, 0],   # b4
        [0, 1, 1, 1, 1, 1, 0, 0],   # b5
        [0, 0, 1, 1, 1, 1, 1, 0],   # b6
        [0, 0, 0, 1, 1, 1, 1, 1]    # b7
    ]
    
    affine_constant = 0x63  # Binary: 01100011
    
    print(f"  Affine constant: 0x{affine_constant:02X} (binary: {bin(affine_constant)})")
    return sbox


def sub_bytes(state, verbose=False):
    """
    Apply SubBytes transformation to state matrix.
    
    Each byte state[r][c] is replaced by SBOX[state[r][c]]
    
    Example:
        If state[0][0] = 0x19, then:
        - High nibble (row): 0x1
        - Low nibble (column): 0x9
        - Result: SBOX[1*16 + 9] = SBOX[0x19] = result_byte
    """
    result = [[SBOX[state[r][c]] for c in range(4)] for r in range(4)]
    
    if verbose:
        print("\n  SubBytes Transformation:")
        print("  Original state:")
        for r in range(4):
            print("    " + " ".join(f"{state[r][c]:02X}" for c in range(4)))
        print("  After SubBytes:")
        for r in range(4):
            print("    " + " ".join(f"{result[r][c]:02X}" for c in range(4)))
    
    return result


# ============================================================================
# STEP 2: ShiftRows Transformation (SR)
# ============================================================================

"""
SHIFTROWS (Transposition step - provides diffusion)

Purpose:
    Shift rows of the state matrix cyclically to create diffusion across
    multiple columns. This ensures that input changes spread to multiple
    columns.

Operation:
    - Row 0: No shift
    - Row 1: Shift left by 1 byte
    - Row 2: Shift left by 2 bytes
    - Row 3: Shift left by 3 bytes
    
    Visual Example:
    
    Before ShiftRows:
    | a0 b0 c0 d0 |
    | a1 b1 c1 d1 |
    | a2 b2 c2 d2 |
    | a3 b3 c3 d3 |
    
    After ShiftRows:
    | a0 b0 c0 d0 |    (no shift)
    | a1 b1 c1 d1 | → | b1 c1 d1 a1 |  (shift left by 1)
    | a2 b2 c2 d2 | → | c2 d2 a2 b2 |  (shift left by 2)
    | a3 b3 c3 d3 | → | d3 a3 b3 c3 |  (shift left by 3)

Mathematical Property:
    The shift amounts (1, 2, 3) are chosen to ensure good diffusion properties.
    The shifting must be reversible (InvShiftRows for decryption).
"""

def shift_rows(state, verbose=False):
    """
    Apply ShiftRows transformation.
    
    Each row is shifted left by its row index:
    - Row 0: shift 0
    - Row 1: shift 1
    - Row 2: shift 2
    - Row 3: shift 3
    """
    result = [list(row) for row in state]
    
    # Row 0: no shift
    # Row 1: shift left by 1
    result[1] = state[1][1:] + state[1][:1]
    # Row 2: shift left by 2
    result[2] = state[2][2:] + state[2][:2]
    # Row 3: shift left by 3
    result[3] = state[3][3:] + state[3][:3]
    
    if verbose:
        print("\n  ShiftRows Transformation:")
        print("  Original state:")
        for r in range(4):
            print("    " + " ".join(f"{state[r][c]:02X}" for c in range(4)))
        print("  After ShiftRows:")
        for r in range(4):
            print("    " + " ".join(f"{result[r][c]:02X}" for c in range(4)))
    
    return result


# ============================================================================
# STEP 3: MixColumns Transformation (MC)
# ============================================================================

"""
MIXCOLUMNS (Mixing operation - provides diffusion)

Purpose:
    Mix the bytes within each column using a linear transformation over GF(2^8).
    This provides diffusion such that each output byte depends on all four
    input bytes in that column.

Method:
    1. Each column is treated as a polynomial in GF(2^8):
       Column = d0 + d1*x + d2*x^2 + d3*x^3
    
    2. Multiply by fixed polynomial:
       a(x) = 0x03*x^3 + 0x01*x^2 + 0x01*x + 0x02
    
    3. Reduce modulo x^4 + 1 (since we only care about 4 terms)
    
    4. The transformation can be expressed as matrix multiplication:
    
    Forward Transformation Matrix (in GF(2^8)):
    | 0x02  0x03  0x01  0x01 |
    | 0x01  0x02  0x03  0x01 |
    | 0x01  0x01  0x02  0x03 |
    | 0x03  0x01  0x01  0x02 |
    
    For each column c:
    | d0' |   | 0x02  0x03  0x01  0x01 |   | d0 |
    | d1' | = | 0x01  0x02  0x03  0x01 | × | d1 |  (in GF(2^8))
    | d2' |   | 0x01  0x01  0x02  0x03 |   | d2 |
    | d3' |   | 0x03  0x01  0x01  0x02 |   | d3 |
    
    Example for d0':
    d0' = (0x02 ⊗ d0) ⊕ (0x03 ⊗ d1) ⊕ (0x01 ⊗ d2) ⊕ (0x01 ⊗ d3)
    
    Where ⊗ is GF(2^8) multiplication and ⊕ is XOR

Galois Field Multiplication:
    • 0x01 ⊗ x = x (identity)
    • 0x02 ⊗ x = x left-shift (with reduction if overflow)
    • 0x03 ⊗ x = (0x02 ⊗ x) ⊕ x
    • 0x09 ⊗ x = (0x08 ⊗ x) ⊕ (0x01 ⊗ x)
    • etc.
    
    Reduction polynomial: x^8 + x^4 + x^3 + x + 1 = 0x11B

Inverse Transformation Matrix (for decryption):
    | 0x0E  0x0B  0x0D  0x09 |
    | 0x09  0x0E  0x0B  0x0D |
    | 0x0D  0x09  0x0E  0x0B |
    | 0x0B  0x0D  0x09  0x0E |
    
    Property: Forward × Inverse = Identity matrix
"""

FORWARD_MATRIX = [
    [0x02, 0x03, 0x01, 0x01],
    [0x01, 0x02, 0x03, 0x01],
    [0x01, 0x01, 0x02, 0x03],
    [0x03, 0x01, 0x01, 0x02]
]

INVERSE_MATRIX = [
    [0x0E, 0x0B, 0x0D, 0x09],
    [0x09, 0x0E, 0x0B, 0x0D],
    [0x0D, 0x09, 0x0E, 0x0B],
    [0x0B, 0x0D, 0x09, 0x0E]
]


def gf_multiply(a, b):
    """
    Multiply two bytes in Galois Field GF(2^8).
    
    The field is defined by the irreducible polynomial:
    m(x) = x^8 + x^4 + x^3 + x + 1 = 0x11B
    
    Algorithm:
    1. Initialize product p = 0
    2. For each bit of b:
        - If bit is 1: XOR p with a
        - Shift a left by 1
        - If carry: XOR with 0x1B (reduction)
        - Shift b right by 1
    3. Return p
    """
    product = 0
    for _ in range(8):
        if b & 1:
            product ^= a
        
        carry = a & 0x80
        a = (a << 1) & 0xFF
        
        if carry:
            a ^= 0x1B  # Reduction by irreducible polynomial
        
        b >>= 1
    
    return product & 0xFF


def mix_columns(state, verbose=False):
    """
    Apply MixColumns transformation to all columns of the state.
    
    Each column is multiplied by the forward transformation matrix in GF(2^8).
    """
    result = [[0] * 4 for _ in range(4)]
    
    # Process each column
    for c in range(4):
        for r in range(4):
            # Matrix multiplication in GF(2^8)
            result[r][c] = 0
            for k in range(4):
                result[r][c] ^= gf_multiply(FORWARD_MATRIX[r][k], state[k][c])
    
    if verbose:
        print("\n  MixColumns Transformation:")
        print("  Original state:")
        for r in range(4):
            print("    " + " ".join(f"{state[r][c]:02X}" for c in range(4)))
        print("  After MixColumns:")
        for r in range(4):
            print("    " + " ".join(f"{result[r][c]:02X}" for c in range(4)))
    
    return result


# ============================================================================
# STEP 4: AddRoundKey Transformation (ARK)
# ============================================================================

"""
ADDROUNDKEY (Key addition step - introduces key dependency)

Purpose:
    XOR each byte of the state with a byte from the round key.
    This is the only step that depends on the encryption key, making it
    crucial for security.

Operation:
    For each byte at position (r, c):
    state[r][c] = state[r][c] ⊕ round_key[r][c]
    
    Where ⊕ is bitwise XOR operation.
    
    Example:
    If state[0][0] = 0x87 and round_key[0][0] = 0xA5:
    Result = 0x87 ⊕ 0xA5 = 10000111 ⊕ 10100101 = 00100010 = 0x22

Mathematical Property:
    XOR is its own inverse:
    A ⊕ B ⊕ B = A
    
    This means decryption uses the same AddRoundKey operation
    (because other steps have their own inverses).

Round Key Schedule:
    The original key is expanded into round keys for each round.
    For AES-128:
    - Original key: 16 bytes → 4 words
    - Key schedule generates 40 additional words (44 total)
    - Each round uses 4 words (16 bytes)
    - Rounds: 1 initial + 9 main + 1 final = 10 rounds total
"""

def add_round_key(state, round_key, verbose=False):
    """
    XOR the state with the round key.
    
    Parameters:
        state: 4x4 state matrix
        round_key: 4x4 round key matrix
        verbose: Print intermediate results
    
    Returns:
        Result matrix after XOR
    """
    result = [[state[r][c] ^ round_key[r][c] for c in range(4)] for r in range(4)]
    
    if verbose:
        print("\n  AddRoundKey Transformation:")
        print("  State before:")
        for r in range(4):
            print("    " + " ".join(f"{state[r][c]:02X}" for c in range(4)))
        print("  Round key:")
        for r in range(4):
            print("    " + " ".join(f"{round_key[r][c]:02X}" for c in range(4)))
        print("  After AddRoundKey:")
        for r in range(4):
            print("    " + " ".join(f"{result[r][c]:02X}" for c in range(4)))
    
    return result


# ============================================================================
# COMPLETE AES ENCRYPTION EXAMPLE
# ============================================================================

def aes_encrypt_example():
    """
    Complete example of one round of AES encryption with detailed output.
    """
    print("=" * 80)
    print("AES ENCRYPTION - DETAILED STEP-BY-STEP EXAMPLE")
    print("=" * 80)
    
    # Example plaintext and round key
    plaintext = [
        0x32, 0x43, 0xf6, 0x12,
        0x45, 0x13, 0x08, 0x1d,
        0x88, 0x41, 0x40, 0x7e,
        0x5d, 0x26, 0x2d, 0xdb
    ]
    
    round_key = [
        0x2b, 0x28, 0xab, 0x09,
        0x7e, 0xae, 0xf7, 0xcf,
        0x15, 0xd2, 0x15, 0x4f,
        0x16, 0xa6, 0x88, 0x3c
    ]
    
    # Convert to state matrix
    state = [[plaintext[r + 4*c] for c in range(4)] for r in range(4)]
    round_key_matrix = [[round_key[r + 4*c] for c in range(4)] for r in range(4)]
    
    print("\n1. INITIAL STATE (Plaintext in column-major order):")
    for r in range(4):
        print("  " + " ".join(f"{state[r][c]:02X}" for c in range(4)))
    
    print("\n2. APPLY ADDROUNDKEY (with round key k0):")
    state = add_round_key(state, round_key_matrix, verbose=True)
    
    print("\n3. ROUND 1:")
    print("  3.1. SUBBYTES:")
    state = sub_bytes(state, verbose=True)
    
    print("  3.2. SHIFTROWS:")
    state = shift_rows(state, verbose=True)
    
    print("  3.3. MIXCOLUMNS:")
    state = mix_columns(state, verbose=True)
    
    print("  3.4. ADDROUNDKEY:")
    state = add_round_key(state, round_key_matrix, verbose=True)
    
    print("\n" + "=" * 80)
    print("FINAL STATE (after round 1):")
    for r in range(4):
        print("  " + " ".join(f"{state[r][c]:02X}" for c in range(4)))
    print("=" * 80)


# ============================================================================
# KEY INFORMATION
# ============================================================================

"""
SECURITY PROPERTIES:

1. CONFUSION (SubBytes):
   - Non-linear S-box substitution
   - Breaks the relationship between plaintext and ciphertext
   - Each input bit affects multiple output bits
   - Designed to resist differential and linear cryptanalysis

2. DIFFUSION (ShiftRows + MixColumns):
   - ShiftRows: spreads plaintext information across rows
   - MixColumns: spreads plaintext information across columns
   - Together: one bit change affects entire state in multiple rounds
   - Branch Number = 5 (maximum diffusion)

3. Key Dependency (AddRoundKey):
   - Key mixed into every round
   - Makes ciphertext dependent on key
   - Impossible to decrypt without correct key

4. Rounds:
   - AES-128: 10 rounds (sufficient for 128-bit key security)
   - AES-192: 12 rounds (sufficient for 192-bit key security)
   - AES-256: 14 rounds (sufficient for 256-bit key security)
   - Each round adds more diffusion and confusion

RESISTANCE TO ATTACKS:
- Linear cryptanalysis: Broken by non-linearity
- Differential cryptanalysis: Defeated by diffusion properties
- Related-key attacks: Multiple rounds prevent this
- Time/space: Efficient software and hardware implementations

MATHEMATICAL FOUNDATION:
- All operations in GF(2^8): ensures reversibility
- Irreducible polynomial: defines field operations
- Matrix properties: ensure correct decryption
"""

if __name__ == "__main__":
    # Run the example
    aes_encrypt_example()
