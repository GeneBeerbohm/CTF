
import struct

def solve():
    # --- Part 1: RC4 ---
    def to_unsigned(signed_bytes):
        return [b & 0xFF for b in signed_bytes]

    UNKNOWN_KEY_SIGNED = [1, 35, 69, 103, -119, -85, -51, -17, -2, -36, -70, -104, 118, 84, 50, 16]
    JAVA_CIPHER_SIGNED = [-58, 23, -12, -12, -74, 92, -50, -112]

    rc4_key = to_unsigned(UNKNOWN_KEY_SIGNED)
    rc4_cipher = to_unsigned(JAVA_CIPHER_SIGNED)

    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + rc4_key[i % len(rc4_key)]) % 256
        S[i], S[j] = S[j], S[i]

    i = 0
    j = 0
    part1_chars = []
    for char in rc4_cipher:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        k = S[(S[i] + S[j]) % 256]
        part1_chars.append(char ^ k)
    
    part1 = bytes(part1_chars).decode('utf-8', errors='ignore')
    print(f"Part 1: {part1}")

    # --- Part 2: Custom TEA ---
    # Key from 0x3F8
    # 0f 1e 2d 3c 4b 5a 69 78 87 96 a5 b4 c3 d2 e1 f0
    tea_key = [0x3c2d1e0f, 0x78695a4b, 0xb4a59687, 0xf0e1d2c3]
    
    target_v1 = 0x6421ACBE
    target_v2 = 0xFA7CB432
    
    delta = 0x9E3779B9
    sum_val = (delta * 32) & 0xFFFFFFFF
    
    v1 = target_v1
    v2 = target_v2
    
    def mask(x):
        return x & 0xFFFFFFFF

    for _ in range(32):
        # v8 calculation based on sum at start of round (in encryption)
        # Note: In encryption, v8 is calculated using sum, then v3 updated, then v4 updated using SAME sum.
        # Then sum updated.
        # So in decryption, we have sum at END of round (from next round). We must subtract delta first?
        # Encryption order:
        # Loop 32 times:
        #   v3 += ... (uses sum)
        #   v4 += ... (uses sum)
        #   sum -= 0x61C88647 (sum += delta)
        
        # So sum at START of decryption loop (reverse) is sum_after_enc.
        # We must restore sum to "start of round" state BEFORE using it?
        # Wait, encryption uses `sum` then updates it.
        # So decryption should `restore sum` then use it?
        # Yes. Encryption: S_in -> Ops -> S_out.
        # Decryption starts with S_out. S_in = S_out - delta.
        # So:
        # sum -= delta
        # Use sum to decrypt v4
        # Use sum to decrypt v3
        
        # Wait, sum in encryption is `v6`.
        # Initial v6 = delta (line 15).
        # Loop 1 uses v6=delta.
        # Loop 1 End: v6 += delta.
        # ...
        # Loop 32 End: v6 = delta * 33.
        # Function returns.
        
        # So we start decryption with v6 = delta * 33 ?
        # No, we start with v6 = delta * 33.
        # Loop 1 (reverse):
        #   v6 -= delta  (Now v6 = delta * 32, matches Encryption Round 32 state)
        #   decrypt v4
        #   decrypt v3
        
        # Is my start sum correct?
        # sum_val = delta * 32.
        # In range(32):
        #   ...
        #   sum_val -= delta
        
        # If I start with delta * 32.
        # First iteration: v8 calculated from delta*32.
        # Matches encryption round 32.
        # At end of loop sum_val -= delta.
        # Correct.
        
        v8 = (sum_val >> 2) & 3
        
        # Decrypt v2 (v4)
        # v4 += Term1 ^ Term2
        # v4 -= Term1 ^ Term2
        
        # Term1: ((v3 >> 5) ^ (v3 << 2)) + ((v3 >> 3) ^ (v3 << 4))
        # Note: In encryption `v3` is the UPDATED v3.
        # In decryption, `v1` is already the updated v1 (since we process reverse order).
        # So `v1` corresponds to `v3` input for v4 step.
        
        y = v1 # (v3)
        term1 = mask( ( (y >> 5) ^ (y << 2) ) + ( (y >> 3) ^ (y << 4) ) )
        # key index for v4 was v8^1
        term2 = mask( (sum_val ^ y) + (y ^ tea_key[v8 ^ 1]) )
        
        v2 = mask(v2 - (term1 ^ term2))
        
        # Decrypt v1 (v3)
        # v3 += Term1 ^ Term2
        # v3 -= Term1 ^ Term2
        # Uses v4 (v2) which is now restored to its input state for this step? No.
        # In Encryption:
        #   v3_new = v3_old + F(v4_old)
        #   v4_new = v4_old + F(v3_new)
        # Decryption:
        #   v4_old = v4_new - F(v3_new)  (We just did this)
        #   v3_old = v3_new - F(v4_old)  (Now using v2 which is v4_old)
        
        z = v2 # (v4)
        term1_z = mask( ( (z >> 5) ^ (z << 2) ) + ( (z >> 3) ^ (z << 4) ) )
        term2_z = mask( (sum_val ^ z) + (z ^ tea_key[v8]) )
        
        v1 = mask(v1 - (term1_z ^ term2_z))
        
        sum_val = mask(sum_val - delta)

    part2 = struct.pack('<II', v1, v2).decode('utf-8', errors='ignore')
    print(f"Part 2: {part2}")
    
    print(f"Full Flag Content: {part1}{part2}")

if __name__ == "__main__":
    solve()
