
def solve_rc4():
    # Convert signed bytes to unsigned
    def to_unsigned(signed_bytes):
        return [b & 0xFF for b in signed_bytes]

    UNKNOWN_KEY_SIGNED = [1, 35, 69, 103, -119, -85, -51, -17, -2, -36, -70, -104, 118, 84, 50, 16]
    JAVA_CIPHER_SIGNED = [-58, 23, -12, -12, -74, 92, -50, -112]

    key = to_unsigned(UNKNOWN_KEY_SIGNED)
    ciphertext = to_unsigned(JAVA_CIPHER_SIGNED)

    # RC4 Key Scheduling Algorithm (KSA)
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]

    # RC4 Pseudo-Random Generation Algorithm (PRGA)
    i = 0
    j = 0
    plaintext = []
    for char in ciphertext:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        k = S[(S[i] + S[j]) % 256]
        plaintext.append(char ^ k)

    return bytes(plaintext)

rc4_part = solve_rc4()
print(f"RC4 Part: {rc4_part}")
