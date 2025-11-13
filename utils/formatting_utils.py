"""
Utility functions for formatting binary data and displaying output.
"""

import os


def format_binary_grouped(binary_list, group_size=4):
    """
    Format binary list in groups of bits with spaces between groups.
    """
    if not binary_list:
        return ""
    binary_str = "".join(str(bit) for bit in binary_list)
    grouped = [
        binary_str[i : i + group_size] for i in range(0, len(binary_str), group_size)
    ]
    return " ".join(grouped)


def binary_to_hex(binary_list):
    """
    Convert binary list to hexadecimal string.
    """
    if not binary_list:
        return ""
    padded = binary_list[:]
    while len(padded) % 4 != 0:
        padded.insert(0, 0)
    binary_str = "".join(str(bit) for bit in padded)
    hex_value = hex(int(binary_str, 2))[2:].upper().zfill(len(padded) // 4)
    return hex_value


def hex_string_to_binary_list(hex_str, bit_length=64):
    """
    Convert hexadecimal string to binary list of a specific length.
    """
    if hex_str.startswith(("0x", "0X")):
        hex_str = hex_str[2:]

    try:
        int_value = int(hex_str, 16)
        binary_str = bin(int_value)[2:].zfill(bit_length)
        return [int(bit) for bit in binary_str]
    except (ValueError, TypeError):
        return None


def print_section_header(title, char="="):
    """
    Print a formatted section header with decorative characters.
    """
    width = 70
    padding = (width - len(title) - 2) // 2
    if padding < 0:
        padding = 0
    print(f"\n{char * padding} {title} {char * padding}")


def print_binary_data(label, binary_list, show_hex=True):
    """
    Print binary data in formatted groups with optional hex representation.
    """
    formatted_binary = format_binary_grouped(binary_list)
    if show_hex and binary_list:
        hex_value = binary_to_hex(binary_list)
        print(f"{label:20} ({len(binary_list):2d} bits): {formatted_binary}")
        print(f"{' ' * 20}              HEX: {hex_value}")
    else:
        print(f"{label:20} ({len(binary_list):2d} bits): {formatted_binary}")


def print_step_header(step_num, title, sub_title=""):
    """
    Print a formatted step header for algorithm phases.
    """
    if sub_title:
        print(f"\n--- Step {step_num}: {title} ({sub_title}) ---")
    else:
        print(f"\n--- Step {step_num}: {title} ---")


def clear_screen():
    """Clears the terminal screen."""
    os.system("cls" if os.name == "nt" else "clear")

