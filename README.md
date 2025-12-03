# 🔐 Cryptographic-Toolkit

A comprehensive Python toolkit for learning and experimenting with cryptography. This project includes fully-implemented, tested, and educational implementations of classical and modern cryptographic algorithms with step-by-step solvers that demonstrate how each cipher works.

> **Perfect for students and practitioners** learning cryptography fundamentals, from Caesar ciphers to RSA and AES encryption.

---

## 📋 Table of Contents

- [Features](#-features)
- [Installation](#-installation)
- [Quick Start](#-quick-start)
- [Available Algorithms](#-available-algorithms)
- [Project Structure](#-project-structure)
- [Testing](#-testing)
- [Usage Examples](#-usage-examples)
- [Documentation](#-documentation)
- [License](#-license)

---

## ✨ Features

✅ **Complete Implementation** - All algorithms fully implemented with encryption/decryption capabilities  
✅ **Educational Focus** - Step-by-step execution with detailed output for learning  
✅ **Comprehensive Testing** - All implementations verified with test vectors and round-trip tests  
✅ **Interactive CLI** - User-friendly menu-driven interface for easy experimentation  
✅ **Multiple Key Sizes** - Support for various key lengths (AES-128/192/256, RSA variable)  
✅ **Block Cipher Modes** - ECB, CBC, CFB, OFB, CTR modes implemented  
✅ **Cryptanalysis Tools** - Frequency analysis and mathematical utilities included  
✅ **MIT Licensed** - Open source and free to use

---

## 🚀 Installation

### Prerequisites

- Python 3.7 or higher
- No external dependencies required (uses only Python standard library)

### Setup

```bash
# Clone the repository
git clone https://github.com/PocketNugget/Cryptographic-Toolkit.git
cd Cryptographic-Toolkit

# Run the toolkit
python maincode.py
```

---

## ⚡ Quick Start

### Interactive Mode (Recommended for Learning)

```bash
python maincode.py
```

This launches an interactive menu where you can:

- Select any cipher to encrypt/decrypt
- Step through the algorithm
- See intermediate results and explanations

### Run All Tests

```bash
python test_all.py
```

Verify all implementations against known test vectors.

---

## 🔒 Available Algorithms

### Classical Ciphers (Substitution)

| Algorithm                       | Encrypt | Decrypt | Notes                         |
| ------------------------------- | ------- | ------- | ----------------------------- |
| **Caesar Cipher**               | ✅      | ✅      | Fixed shift substitution      |
| **Monoalphabetic Substitution** | ✅      | ✅      | Random character substitution |
| **Playfair Cipher**             | ✅      | ✅      | 5x5 grid digraph cipher       |
| **Vigenère Cipher**             | ✅      | ✅      | Polyalphabetic substitution   |

### Transposition Ciphers

| Algorithm             | Encrypt | Decrypt | Notes                      |
| --------------------- | ------- | ------- | -------------------------- |
| **Rail Fence Cipher** | ✅      | ✅      | Zigzag pattern             |
| **Row Transposition** | ✅      | ✅      | Column-based rearrangement |

### Modern Block Ciphers

| Algorithm             | Key Sizes       | Modes                   | Status               |
| --------------------- | --------------- | ----------------------- | -------------------- |
| **DES**               | 56-bit          | ECB, CBC, CFB, OFB, CTR | ✅ FIPS Verified     |
| **3DES (Triple DES)** | 112/168-bit     | Multiple                | ✅ Tested            |
| **AES**               | 128/192/256-bit | Multiple                | ✅ FIPS-197 Verified |

### Stream Ciphers

| Algorithm | Status | Notes                            |
| --------- | ------ | -------------------------------- |
| **RC4**   | ✅     | Variable-length key (8-256 bits) |

### Advanced Modes

| Mode    | Algorithm    | Status                   |
| ------- | ------------ | ------------------------ |
| **ECB** | Block Cipher | ✅ Electronic Codebook   |
| **CBC** | Block Cipher | ✅ Cipher Block Chaining |
| **CFB** | Block Cipher | ✅ Cipher Feedback       |
| **OFB** | Block Cipher | ✅ Output Feedback       |
| **CTR** | Block Cipher | ✅ Counter Mode          |

### Asymmetric Ciphers

| Algorithm          | Operations                       | Status                        |
| ------------------ | -------------------------------- | ----------------------------- |
| **RSA**            | Key Gen, Encrypt, Decrypt, Sign, Verify | ✅ Full Implementation        |
| **Diffie-Hellman** | Key Exchange                     | ✅ Shared Secret Verification |
| **ECDH**           | Elliptic Curve Key Exchange      | ✅ Implemented                |

### Message Authentication

| Algorithm  | Status | Notes                            |
| ---------- | ------ | -------------------------------- |
| **SHA-512**| ✅     | Secure Hash Algorithm (512-bit)  |

### Cryptanalysis Tools

| Tool                   | Purpose                                 | Status         |
| ---------------------- | --------------------------------------- | -------------- |
| **Frequency Analysis** | Attack classical ciphers                | ✅ Implemented |
| **Mathematical Tools** | GCD, Modular Exp, Polynomial GCD        | ✅ Utilities   |
| **Radix-64**           | Base64 Encoding                         | ✅ Utility     |

---

## 📁 Project Structure

```
Cryptographic-Toolkit/
├── maincode.py                    # Interactive CLI entry point
├── test_all.py                    # Comprehensive test suite
├── README.md                      # This file
├── LICENSE                        # MIT License
├── TEST_SUMMARY.md               # Detailed test results
│
├── SymmetricCiphers/             # Classical & Modern Block Ciphers
│   ├── classical_ciphers.py      # Caesar, Monoalphabetic, Playfair, Vigenère, etc.
│   ├── DES.py                    # DES & 3DES implementation
│   ├── AES.py                    # AES (FIPS-197)
│   ├── block_modes.py            # ECB, CBC, CFB, OFB, CTR modes
│   ├── stream_cipher.py          # RC4 stream cipher
│   └── product_ciphers.py        # Combined substitution-transposition
│
├── AsymmetricCiphers/            # Public Key Cryptography
│   ├── RSA.py                    # RSA encryption & key generation
│   └── diffie_hellman.py         # Diffie-Hellman key exchange
│
├── Cryptanalysis/                # Cryptanalysis Tools
│   └── frequency_analysis.py     # Frequency-based attacks
│
├── utils/                        # Helper Utilities
│   ├── formatting_utils.py       # Terminal formatting
│   ├── math_tools.py             # GCD, Extended Euclidean, etc.
│   └── __init__.py
│
└── samples/                      # Sample code & notebooks
    ├── SymmetricCiphers/        # Educational examples
    ├── AsymmetricCiphers/       # DH, ECC, RSA examples
    └── MessageAuthentication/   # SHA examples
```

---

## ✅ Testing

### Test Coverage

All implementations are tested against known test vectors and verified for round-trip encryption/decryption:

| Component         | Test Cases                        | Status  |
| ----------------- | --------------------------------- | ------- |
| DES               | FIPS test vector + Round-trip     | ✅ PASS |
| 3DES              | 2-key & 3-key + Round-trip        | ✅ PASS |
| AES               | FIPS-197 vector + AES-128/192/256 | ✅ PASS |
| Block Modes       | ECB, CBC, CFB, OFB, CTR           | ✅ PASS |
| RC4 Stream        | Multiple key/text combinations    | ✅ PASS |
| Product Cipher    | Multiple test cases               | ✅ PASS |
| RSA               | Known example + Sign/Verify       | ✅ PASS |
| Diffie-Hellman    | Key exchange verification         | ✅ PASS |
| ECDH              | Shared secret verification        | ✅ PASS |
| SHA-512           | Known test vector                 | ✅ PASS |
| Radix-64          | String & Hex encoding             | ✅ PASS |
| Classical Ciphers | All types verified                | ✅ PASS |

### Running Tests

```bash
# Run all tests
python test_all.py

# Run specific tests
python -c "from SymmetricCiphers.AES import test_aes; test_aes()"
python -c "from AsymmetricCiphers.RSA import test_rsa; test_rsa()"
python -c "from AsymmetricCiphers.diffie_hellman import test_diffie_hellman; test_diffie_hellman()"
```

---

## 💡 Usage Examples

### Example 1: Encrypt with AES

```python
from SymmetricCiphers.AES import handle_aes

# Run interactive AES encryption
handle_aes()
```

### Example 2: RSA Key Generation and Encryption

```python
from AsymmetricCiphers.RSA import handle_rsa

# Run interactive RSA operations
handle_rsa()
```

### Example 3: Caesar Cipher

```python
from SymmetricCiphers.classical_ciphers import caesar_cipher

# Encrypt
caesar_cipher("e")  # Interactive mode

# Or use directly in code
plaintext = "hello"
key = 3
# Ciphertext would be "khoor"
```

### Example 4: Frequency Analysis

```python
from Cryptanalysis.frequency_analysis import handle_frequency_analysis

# Perform frequency analysis on ciphertext
handle_frequency_analysis()
```

---

## 📚 Documentation

### Learning Path

1. **Start with Classical Ciphers** - Understand fundamental concepts
   - Caesar Cipher (simplest)
   - Monoalphabetic Substitution
   - Vigenère Cipher
2. **Move to Block Ciphers** - Modern symmetric encryption
   - DES (educational, deprecated for real use)
   - AES (modern standard)
   - Block cipher modes
3. **Explore Stream Ciphers** - Alternative to block modes
   - RC4 (educational purposes only)
4. **Learn Asymmetric Cryptography** - Public key systems
   - RSA (encryption & signatures)
   - Diffie-Hellman (key exchange)

### Additional Resources

- **TEST_SUMMARY.md** - Detailed test results and verification data
- **samples/** directory - Educational examples and Jupyter notebooks
- **Individual module docstrings** - Technical documentation in source code

---

## 🤝 Contributing

Contributions are welcome! Areas for enhancement:

- Elliptic Curve Cryptography (ECC)
- Digital signature implementations
- Additional cryptanalysis attacks
- Performance optimizations
- Extended documentation

---

## ⚠️ Important Notes

### Educational Use Only

This toolkit is designed for **educational purposes** to understand cryptographic principles:

- Classical ciphers (Caesar, Vigenère, etc.) are **not secure** for real applications
- DES is **deprecated** - use AES for actual encryption
- RC4 is **broken** - for educational demonstration only
- RSA implementation is educational - use established libraries (like `cryptography`) for production

### For Production Use

For real-world applications, use established libraries:

- **`cryptography`** library - Production-grade implementations
- **`PyCryptodome`** - Fork of PyCrypto with modern ciphers
- **TLS/SSL** - Use native OS implementations

---

## 📄 License

This project is licensed under the **MIT License** - see [LICENSE](LICENSE) file for details.

```
MIT License

Copyright (c) 2025 Goben Diego C.A.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
```

---

## 📧 Contact & Support

For questions or issues:

- Open an issue on [GitHub Issues](https://github.com/PocketNugget/Cryptographic-Toolkit/issues)
- Check existing documentation in the **samples/** directory
- Review **TEST_SUMMARY.md** for implementation details

---

**Happy learning! 🚀**
