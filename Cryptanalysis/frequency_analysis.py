"""
Frequency analysis tools for cryptanalysis.
"""

from utils.formatting_utils import print_section_header

ENGLISH_LETTER_FREQUENCY = {
    "E": 12.70,
    "T": 9.06,
    "A": 8.17,
    "O": 7.51,
    "I": 6.97,
    "N": 6.75,
    "S": 6.33,
    "H": 6.09,
    "R": 5.99,
    "D": 4.25,
    "L": 4.03,
    "C": 2.78,
    "U": 2.76,
    "M": 2.41,
    "W": 2.36,
    "F": 2.23,
    "G": 2.02,
    "Y": 1.97,
    "P": 1.93,
    "B": 1.29,
    "V": 0.98,
    "K": 0.77,
    "J": 0.15,
    "X": 0.15,
    "Q": 0.10,
    "Z": 0.07,
}


def handle_frequency_analysis():
    """Performs a frequency analysis on a given ciphertext."""
    text = input("Enter the ciphertext to analyze:\n> ")
    frequency = {}
    total_letters = 0
    for char in text.upper():
        if "A" <= char <= "Z":
            frequency[char] = frequency.get(char, 0) + 1
            total_letters += 1
    if total_letters == 0:
        print("\n[Info] No alphabetic characters found to analyze.")
        return

    for char in frequency:
        frequency[char] = (frequency[char] / total_letters) * 100

    sorted_freq = sorted(frequency.items(), key=lambda item: item[1], reverse=True)
    sorted_english = sorted(
        ENGLISH_LETTER_FREQUENCY.items(), key=lambda item: item[1], reverse=True
    )
    suggested_mapping = {
        cipher_char: english_char
        for (cipher_char, _), (english_char, _) in zip(sorted_freq, sorted_english)
    }

    print_section_header("Frequency Analysis Results")
    print(
        f"{'Cipher Letter':<15}{'Frequency (%)':<15}{'Suggested Plaintext Letter':<25}"
    )
    print("-" * 55)
    for char, freq in sorted_freq:
        mapped_char = suggested_mapping.get(char, "?")
        print(f"{char:<15}{freq:<15.2f}{mapped_char:<25}")

    print("\n--- Sample Decryption ---")
    sample_decryption = ""
    for char in text:
        upper_char = char.upper()
        if upper_char in suggested_mapping:
            dec_char = suggested_mapping[upper_char]
            sample_decryption += dec_char if char.isupper() else dec_char.lower()
        else:
            sample_decryption += char
    print(sample_decryption)

