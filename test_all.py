"""
Master test suite for all cryptographic implementations.
Run this script to verify all ciphers encrypt and decrypt correctly.
"""

import sys
sys.path.insert(0, '.')

def run_all_tests():
    """Run all test suites."""
    print("=" * 70)
    print("CRYPTOGRAPHIC TOOLKIT - COMPREHENSIVE TEST SUITE")
    print("=" * 70)
    
    results = {}
    
    # Test DES
    print("\n" + "=" * 70)
    try:
        from SymmetricCiphers.DES import test_des, test_3des
        results['DES'] = test_des()
        print()
        results['3DES'] = test_3des()
    except Exception as e:
        print(f"DES/3DES Test Error: {e}")
        results['DES'] = False
        results['3DES'] = False
    
    # Test AES
    print("\n" + "=" * 70)
    try:
        from SymmetricCiphers.AES import test_aes
        results['AES'] = test_aes()
    except Exception as e:
        print(f"AES Test Error: {e}")
        results['AES'] = False
    
    # Test Block Modes
    print("\n" + "=" * 70)
    try:
        from SymmetricCiphers.block_modes import test_block_modes
        results['Block Modes'] = test_block_modes()
    except Exception as e:
        print(f"Block Modes Test Error: {e}")
        results['Block Modes'] = False
    
    # Test Stream Cipher
    print("\n" + "=" * 70)
    try:
        from SymmetricCiphers.stream_cipher import test_rc4
        results['RC4'] = test_rc4()
    except Exception as e:
        print(f"RC4 Test Error: {e}")
        results['RC4'] = False
    
    # Test Product Cipher
    print("\n" + "=" * 70)
    try:
        from SymmetricCiphers.product_ciphers import test_product_cipher
        results['Product Cipher'] = test_product_cipher()
    except Exception as e:
        print(f"Product Cipher Test Error: {e}")
        results['Product Cipher'] = False
    
    # Test RSA
    print("\n" + "=" * 70)
    try:
        from AsymmetricCiphers.RSA import test_rsa
        results['RSA'] = test_rsa()
    except Exception as e:
        print(f"RSA Test Error: {e}")
        results['RSA'] = False
    
    # Test Diffie-Hellman
    print("\n" + "=" * 70)
    try:
        from AsymmetricCiphers.diffie_hellman import test_diffie_hellman
        results['Diffie-Hellman'] = test_diffie_hellman()
    except Exception as e:
        print(f"Diffie-Hellman Test Error: {e}")
        results['Diffie-Hellman'] = False
    
    # Test Classical Ciphers
    print("\n" + "=" * 70)
    try:
        from SymmetricCiphers.classical_ciphers import test_classical_ciphers
        results['Classical Ciphers'] = test_classical_ciphers()
    except Exception as e:
        print(f"Classical Ciphers Test Error: {e}")
        results['Classical Ciphers'] = False
    
    # Summary
    print("\n" + "=" * 70)
    print("TEST SUMMARY")
    print("=" * 70)
    for name, passed in results.items():
        status = "✓ PASS" if passed else "✗ FAIL"
        print(f"  {name:20} {status}")
    
    print("=" * 70)
    all_passed = all(results.values())
    print(f"OVERALL: {'✓ ALL TESTS PASSED' if all_passed else '✗ SOME TESTS FAILED'}")
    print(f"Passed: {sum(results.values())}/{len(results)}")
    print("=" * 70)
    
    return all_passed


if __name__ == "__main__":
    success = run_all_tests()
    sys.exit(0 if success else 1)

