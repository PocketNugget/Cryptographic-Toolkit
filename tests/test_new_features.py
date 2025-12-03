import sys
import os

# Add project root to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from AsymmetricCiphers.ecdh import EllipticCurve, Point, ECDH
from MessageAuthentication.sha512 import sha512
from utils.radix64 import str_to_base64, hex_to_base64
from AsymmetricCiphers.RSA import generate_rsa_keys, rsa_sign, rsa_verify

def test_ecdh():
    print("Testing ECDH...")
    curve = EllipticCurve(a=2, b=2, p=17, order=19)
    generator = Point(5, 1)
    ecdh = ECDH(curve, generator)
    
    alice_priv = 6
    bob_priv = 13
    
    alice_pub = ecdh.generate_public_key(alice_priv)
    bob_pub = ecdh.generate_public_key(bob_priv)
    print(f"  Alice Public: ({alice_pub.x}, {alice_pub.y})")
    print(f"  Bob Public:   ({bob_pub.x}, {bob_pub.y})")
    
    alice_shared = ecdh.compute_shared_secret(alice_priv, bob_pub)
    bob_shared = ecdh.compute_shared_secret(bob_priv, alice_pub)
    print(f"  Alice Shared: ({alice_shared.x}, {alice_shared.y})")
    print(f"  Bob Shared:   ({bob_shared.x}, {bob_shared.y})")
    
    assert alice_shared == bob_shared
    assert alice_shared == Point(6, 3)  # Corrected expected result
    print("  -> PASS")

def test_sha512():
    print("\nTesting SHA-512...")
    # Known vector
    msg = "Hello, world!"
    expected = (
        "c1527cd893c124773d811911970c8fe6e857d6df5dc9226bd8a160614c0cd963a4dde"
        "a2b94bb7d36021ef9d865d5cea294a82dd49a0bb269f51f6e7a57f79421"
    )
    result = sha512(msg)
    print(f"  Input: '{msg}'")
    print(f"  Hash:  {result[:32]}...{result[-32:]}")
    assert result == expected
    print("  -> PASS")

def test_radix64():
    print("\nTesting Radix-64...")
    s_input = "Security"
    s_encoded = str_to_base64(s_input)
    print(f"  String: '{s_input}' -> '{s_encoded}'")
    assert s_encoded == "U2VjdXJpdHk="
    
    h_input = "0x34fe9e33"
    h_encoded = hex_to_base64(h_input)
    print(f"  Hex:    '{h_input}' -> '{h_encoded}'")
    assert h_encoded == "NP6eMw=="
    print("  -> PASS")

def test_rsa_signatures():
    print("\nTesting RSA Signatures...")
    # Small keys for speed
    p, q = 17, 11
    public, private = generate_rsa_keys(p, q, e=7, verbose=False)
    print(f"  Public Key: {public}")
    
    msg_hash = 88
    signature = rsa_sign(private, msg_hash, verbose=False)
    print(f"  Message Hash: {msg_hash}")
    print(f"  Signature:    {signature}")
    
    is_valid = rsa_verify(public, signature, msg_hash, verbose=False)
    print(f"  Valid?        {is_valid}")
    
    assert is_valid
    
    # Test invalid signature
    assert not rsa_verify(public, signature + 1, msg_hash, verbose=False)
    print("  -> PASS")

if __name__ == "__main__":
    try:
        test_ecdh()
        test_sha512()
        test_radix64()
        test_rsa_signatures()
        print("\nALL TESTS PASSED")
    except AssertionError as e:
        print("\nTEST FAILED")
        raise e
    except Exception as e:
        print(f"\nERROR: {e}")
        raise e
