"""
This module implements the Hamming code for forward error correction.

It can take any string, convert it into a single large bit sequence,
and then 'encode' it by adding special parity bits. 

NOTE: This implementation treats an entire message as one large Hamming
      block. Because of this, the original data length must be passed
      along with the encoded message to allow the decoder to handle
      any padding correctly.

The main functions are:
- encode_string: Takes a string and returns a Hamming-encoded bit string.
- decode_string: Takes a corrupted bit string, corrects the error, and
                 returns the original string.
"""

import random


def demonstration():
    original = input("Enter a string (default: meow): ") or "meow"

    # Encode the string
    encoded, data_len = encode_string(original)
    print(f"\nOriginal string: {original}")
    print(f"Encoded bits   : {encoded}")

    # Flip one random bit
    corrupted, flips = flip_bits(encoded, 1)
    flip_index = flips[0]

    # Show the flipped bit indicator
    label_corrupted = "Corrupted bits :"
    indicator = " " * (len(label_corrupted) + 1 + flip_index) + "|"

    print(indicator)
    print(f"{label_corrupted} {corrupted}")
    print(f"(A single bit was flipped at index {flip_index})")

    # Decode and show correction
    decoded_bits = decode(corrupted, data_len)
    decoded_str = bits_to_string(decoded_bits)
    print("\nDecoded bits   :", decoded_bits)
    print("Decoded string :", decoded_str)

    # Show naive extraction (no correction)
    naive_str = bits_to_string(naive_extract(corrupted, data_len))
    print("\nNaively extracted (no correction):", naive_str)


def hamming_params(data_bits_len):
    """Calculates the required number of parity bits for a given data length."""

    r = 1
    # Find r (number of parity bits) such that 2^r >= data_bits + r + 1
    while (2**r) < (data_bits_len + r + 1):
        r += 1

    total_bits = data_bits_len + r
    parity_positions = [2**i for i in range(r)]  # Parity bits are at positions 1, 2, 4, 8...
    data_positions = [i for i in range(1, total_bits + 1) if i not in parity_positions]
    return total_bits, data_bits_len, parity_positions, data_positions


def xor(bits):
    """Helper function to XOR a list of bits (0s and 1s)."""
    result = 0
    for b in bits:
        result ^= b
    return result


def hamming(data_bits):
    """Encodes a bit string by adding calculated parity bits."""

    # Figure out the geometry of the final encoded block
    total_bits, data_len, parity_pos, data_pos = hamming_params(len(data_bits))

    # Pad the data with zeros if it's smaller than the block's data capacity
    if len(data_bits) < data_len:
        data_bits = data_bits.ljust(data_len, "0")

    encoded = [0] * total_bits

    # Place data bits into correct positions, leaving parity positions as 0
    for i, pos in enumerate(data_pos):
        encoded[pos - 1] = int(data_bits[i])

    # Calculate and place the parity bits
    for p in parity_pos:
        # Get all data bits that this parity bit is responsible for
        bits_to_xor = [encoded[idx] for idx in range(total_bits)
                       if (idx + 1) not in parity_pos and ((idx + 1) & p) != 0]
        # The parity bit is the XOR of all those data bits
        encoded[p - 1] = xor(bits_to_xor)

    return ''.join(str(b) for b in encoded)


def unhamming(block, data_size):
    """Decodes a block, finds a single-bit error, and corrects it."""

    bits = [int(b) for b in block]

    # Figure out the block's original geometry using the original data size
    total_bits, _, parity_pos, data_pos = hamming_params(data_size)

    error_syndrome = 0
    # Recalculate what each parity bit *should* be
    for p in parity_pos:
        bits_to_xor = [bits[i] for i in range(total_bits)
                       if (i + 1) not in parity_pos and ((i + 1) & p) != 0]

        # If stored parity bit doesn't match our calculation, add it to the sum
        if xor(bits_to_xor) != bits[p - 1]:
            error_syndrome += p

    # The sum of the incorrect parity positions gives the exact index of the error
    if error_syndrome != 0:
        # Flip the bit at the identified error position (1-based index)
        bits[error_syndrome - 1] ^= 1

    # Extract the original data bits, which are now corrected
    data_bits = ''.join(str(bits[pos - 1]) for pos in data_pos)
    return data_bits[:data_size] # Trim off any padding


def encode_string(s):
    """Converts a string to bits and runs it through the Hamming encoder."""

    bit_string = ''.join(f'{ord(c):08b}' for c in s)
    encoded = hamming(bit_string)
    return encoded, len(bit_string)


def decode(encoded_str, original_data_size):
    """Top-level function to decode a bit string."""

    decoded_bits = unhamming(encoded_str, int(original_data_size))
    return decoded_bits


def bits_to_string(bit_string):
    """Converts a bit string (e.g., '01101101') back into a text string."""

    # Process in 8-bit chunks
    chars = [chr(int(bit_string[i:i+8], 2)) for i in range(0, len(bit_string), 8)]
    return ''.join(chars)


def flip_bits(s, num_flips):
    """Helper to introduce a specific number of random errors in a bit string."""

    s_list = list(s)
    flip_indices = random.sample(range(len(s)), num_flips)
    for idx in flip_indices:
        s_list[idx] = '1' if s_list[idx] == '0' else '0'
    return "".join(s_list), flip_indices


def naive_extract(encoded_str, data_size):
    """Strips out parity bits without doing any error checking or correction."""

    _, _, _, data_pos = hamming_params(data_size)
    data_bits = ''.join(encoded_str[pos - 1] for pos in data_pos)
    return data_bits[:data_size] # Trim padding


def decode_string(encoded_str, original_data_size):
    """Decodes a bit string all the way back to a text string."""

    decoded_bits = decode(encoded_str, original_data_size)
    return bits_to_string(decoded_bits)


if __name__ == "__main__":
    demonstration()