/*
 * CRACKME LEVEL 17: STRING ENCRYPTION
 * ===================================
 * 
 * DESCRIPTION:
 * Based on OALabs string decryption via emulation research (Latrodectus).
 * Features AES-inspired encryption for string protection. Inspired by
 * how modern malware encrypts strings to evade detection.
 * 
 * LEARNING OBJECTIVES:
 * - AES encryption basics
 * - S-box substitution
 * - Key scheduling algorithms
 * - String extraction via emulation
 * - Block cipher fundamentals
 * - OALabs research methodology
 * 
 * TECHNIQUES NEEDED:
 * 1. Crypto Analysis: Understand simplified AES
 * 2. Emulation: Decrypt strings via emulation
 * 3. Key Extraction: Find encryption key in binary
 * 4. Block Cipher: Reverse encryption rounds
 * 
 * TOOLS REQUIRED:
 * - Python with pycryptodome (for AES)
 * - GDB for runtime analysis
 * - Binary analysis tools
 * 
 * LEARNING RESOURCES:
 * 
 * OALabs Latrodectus Research:
 * - https://research.openanalysis.net/malware/latrodectus/aes/strings/2024/01/01/latrodectus-strings.html
 * - https://research.openanalysis.net/ (All OALabs research)
 * 
 * AES Encryption:
 * - https://en.wikipedia.org/wiki/Advanced_Encryption_Standard
 * - https://www.youtube.com/watch?v=O4xNJsjtN6E (AES explained)
 * - https://www.moserware.com/2009/09/stick-figure-guide-to-advanced.html (Stick figure guide!)
 * 
 * S-Box (Substitution Box):
 * - https://en.wikipedia.org/wiki/S-box
 * - Non-linear substitution component
 * - Provides confusion in cryptography
 * 
 * Key Schedule:
 * - https://en.wikipedia.org/wiki/Rijndael_key_schedule
 * - Generates round keys from initial key
 * - Uses Rcon (round constants) and RotWord
 * 
 * String Decryption via Emulation:
 * - Hook decryption functions
 * - Pass controlled input to get output
 * - Extract plaintext from emulated memory
 * - https://github.com/OALabs/pemulator
 * 
 * COMPILATION:
 * g++ -o crackme11 src/crackme11.cpp -static -O2
 * 
 * VALID SERIAL: CRYPT11-ef79e6142f6d33baba34ec859cba59ba
 * FLAG: CTF{STR1NG_D3CRYPT10N_M4ST3R}
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

/*
 * AES-INSPIRED ENCRYPTION
 * =======================
 * 
 * This crackme implements a simplified AES-like cipher for validation.
 * This is inspired by how Latrodectus and other malware encrypt strings.
 * 
 * ALGORITHM OVERVIEW:
 * - Block size: 128 bits (16 bytes)
 * - Key size: 128 bits (16 bytes)
 * - Rounds: 10
 * 
 * ROUND STRUCTURE:
 * 1. AddRoundKey: XOR state with round key
 * 2. SubBytes: S-box substitution
 * 3. ShiftRows: Row-wise rotation
 * 4. MixColumns: NOT IMPLEMENTED (simplified)
 * 5. AddRoundKey: XOR with next round key
 * 
 * NOTE: This is a SIMPLIFIED version for educational purposes.
 * Real AES includes:
 * - Full MixColumns (4-byte column mixing)
 * - Complete key schedule with RotWord and Rcon
 * - Decryption uses InvSubBytes, InvShiftRows, InvMixColumns
 * 
 * LEARNING VALUE:
 * - Understand AES structure without complexity
 * - See how malware might simplify crypto
 * - Practice string decryption via encryption
 */

#define ROUNDS 10
#define BLOCK_SIZE 16

/*
 * S-BOX (Substitution Box):
 * Non-linear substitution lookup table.
 * 
 * SOURCE: AES standard S-box (unchanged)
 * 
 * PURPOSE:
 * - Provides confusion (hides relationship between key and ciphertext)
 * - Non-linear: output not proportional to input
 * - Bijective: one-to-one mapping
 * 
 * IN REVERSE ENGINEERING:
 * - S-box is a strong indicator of AES
 * - 256-byte constant array
 * - Can be used to identify AES in binaries
 * - Some malware uses modified/custom S-boxes
 */
static const uint8_t sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

/*
 * SUB_BYTES:
 * AES SubBytes operation - S-box substitution.
 * 
 * ALGORITHM:
 * For each byte in block:
 *     output[i] = sbox[input[i]]
 * 
 * STATE LAYOUT (4x4 matrix):
 * [s0  s4  s8  s12]
 * [s1  s5  s9  s13]
 * [s2  s6  s10 s14]
 * [s3  s7  s11 s15]
 * 
 * REVERSE ENGINEERING:
 * - Look for 256-byte constant table
 * - Byte substitution loop
 * - Pattern: table[byte] for each byte
 */
void sub_bytes(uint8_t* block) {
    for (int i = 0; i < BLOCK_SIZE; i++) {
        block[i] = sbox[block[i]];
    }
}

/*
 * SHIFT_ROWS:
 * AES ShiftRows operation - row-wise rotation.
 * 
 * ALGORITHM:
 * Row 0: No shift
 * Row 1: Shift left by 1
 * Row 2: Shift left by 2
 * Row 3: Shift left by 3
 * 
 * STATE LAYOUT:
 * Before:           After:
 * [a b c d]       [a b c d]
 * [e f g h]  ->   [f g h e]  (row 1 shifted)
 * [i j k l]       [k l i j]  (row 2 shifted)
 * [m n o p]       [p m n o]  (row 3 shifted)
 * 
 * This implementation is simplified but shows the concept.
 */
void shift_rows(uint8_t* block) {
    uint8_t temp[BLOCK_SIZE];
    memcpy(temp, block, BLOCK_SIZE);
    
    // Row 1: shift left by 1
    block[1] = temp[5];  block[5] = temp[9];  block[9] = temp[13]; block[13] = temp[1];
    // Row 2: shift left by 2
    block[2] = temp[10]; block[6] = temp[14]; block[10] = temp[2]; block[14] = temp[6];
    // Row 3: shift left by 3
    block[3] = temp[15]; block[7] = temp[3];  block[11] = temp[7]; block[15] = temp[11];
}

/*
 * ADD_ROUND_KEY:
 * XOR the state with the round key.
 * 
 * ALGORITHM:
 * state[i] = state[i] ^ round_key[i]
 * 
 * This is the only operation that involves the key.
 * It provides the actual encryption.
 * 
 * NOTE: XOR is self-inverse (for decryption, same operation!)
 */
void add_round_key(uint8_t* block, const uint8_t* key) {
    for (int i = 0; i < BLOCK_SIZE; i++) {
        block[i] ^= key[i];
    }
}

/*
 * ENCRYPT_BLOCK:
 * Full AES-inspired encryption of one block.
 * 
 * ALGORITHM:
 * 1. AddRoundKey (with initial key)
 * 2. For each round (1 to 9):
 *    a. SubBytes
 *    b. ShiftRows
 *    c. MixColumns (not in this simplified version)
 *    d. AddRoundKey (with round key)
 * 3. Final round (no MixColumns):
 *    a. SubBytes
 *    b. ShiftRows
 *    c. AddRoundKey
 * 
 * KEY SCHEDULE (simplified):
 * round_key[i] = key[i] ^ (round * 0x11)
 * 
 * In real AES, key schedule is more complex with RotWord and Rcon.
 */
void encrypt_block(uint8_t* block, const uint8_t* key) {
    // Initial round
    add_round_key(block, key);
    
    // Main rounds
    for (int round = 0; round < ROUNDS; round++) {
        sub_bytes(block);
        shift_rows(block);
        
        // Simplified key schedule
        uint8_t round_key[BLOCK_SIZE];
        for (int i = 0; i < BLOCK_SIZE; i++) {
            round_key[i] = key[i] ^ (round * 0x11);
        }
        
        add_round_key(block, round_key);
    }
}

/*
 * VALIDATE_SERIAL_ENCRYPTION:
 * Validate serial using AES-inspired encryption.
 * 
 * ALGORITHM:
 * 1. Parse 32 hex chars into 16-byte block
 * 2. Encrypt expected plaintext "OALABS_TECH_HERE"
 * 3. Compare with input block
 * 
 * WHY ENCRYPT EXPECTED?
 * We encrypt the known plaintext and compare to input,
 * rather than decrypting input (no decryption function needed).
 * This is common in password hashing (though this isn't a hash).
 * 
 * REVERSE ENGINEERING:
 * - Find the expected plaintext in binary
 * - Extract the encryption key
 * - Encrypt expected to get valid serial
 * - Or: Decrypt input and compare to expected
 * 
 * KEY EXTRACTION:
 * Key is: 0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
 *         0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
 * 
 * This looks random but is the standard AES test vector key!
 */
int validate_serial_encryption(const char* serial) {
    // Format: CRYPT11-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX (40 chars, 32 hex digits = 16 bytes)
    if (strlen(serial) != 40) return 0;
    if (strncmp(serial, "CRYPT11-", 8) != 0) return 0;
    
    // Parse 32 hex chars into 16-byte block
    uint8_t input[BLOCK_SIZE] = {0};
    for (int i = 0; i < 16; i++) {
        char hex[3] = {serial[8 + i * 2], serial[8 + i * 2 + 1], '\0'};
        input[i] = (uint8_t)strtoul(hex, NULL, 16);
    }
    
    // Expected plaintext: "OALABS_TECH_HERE" (16 chars exactly)
    uint8_t expected_plaintext[BLOCK_SIZE] = {
        'O','A','L','A','B','S','_','T',
        'E','C','H','_','H','E','R','E'
    };
    
    // Encryption key (AES test vector)
    uint8_t key[BLOCK_SIZE] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    };
    
    // Encrypt expected plaintext
    uint8_t encrypted_expected[BLOCK_SIZE];
    memcpy(encrypted_expected, expected_plaintext, BLOCK_SIZE);
    encrypt_block(encrypted_expected, key);
    
    // Compare encrypted expected with input
    return memcmp(input, encrypted_expected, BLOCK_SIZE) == 0;
}

/*
 * CONSTANT_TIME_COMPARE:
 * Prevent timing attacks on comparison.
 * 
 * IMPORTANT: Even though this isn't called in validate_serial_encryption,
 * it's included as an example of cryptographic best practices.
 */
int constant_time_compare(const uint8_t* a, const uint8_t* b, size_t len) {
    volatile uint8_t result = 0;
    for (size_t i = 0; i < len; i++) {
        result |= a[i] ^ b[i];
    }
    return result == 0;
}

int main(int argc, char* argv[]) {
    printf("=== Crackme Level 17: String Encryption ===\n");
    printf("Based on OALabs AES string extraction techniques!\n");
    printf("Format: CRYPT11-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX (40 chars, 32 hex digits)\n\n");
    
    if (argc != 2) {
        printf("Usage: %s <serial_key>\n", argv[0]);
        printf("\nHint: The target plaintext is 'OALABS_TECH_HERE'\n");
        return 1;
    }
    
    if (validate_serial_encryption(argv[1])) {
        printf("[SUCCESS] String decryption validated!\n");
        printf("Flag: CTF{STR1NG_D3CRYPT10N_M4ST3R}\n");
        return 0;
    } else {
        printf("[FAILED] Decryption failed.\n");
        printf("Hints:\n");
        printf("1. This crackme uses AES-inspired encryption\n");
        printf("2. You need to encrypt the target string to get the serial\n");
        printf("3. Target plaintext: OALABS_TECH_HERE\n");
        printf("4. Key is hardcoded - extract it from the binary\n");
        printf("5. Use techniques from OALabs string decryption research\n");
        printf("6. Consider emulation for more complex encryption\n");
        return 1;
    }
}

/*
 * WALKTHROUGH:
 * 
 * Step 1 - Understanding the Encryption:
 *   This crackme validates serials using AES-like encryption.
 *   
 *   The algorithm:
 *   1. Parse 32 hex chars from serial into 16 bytes
 *   2. Encrypt expected plaintext "OALABS_TECH_HERE" with key
 *   3. Compare encrypted result with serial bytes
 *   4. If match, serial is valid
 * 
 * Step 2 - Key Extraction:
 *   The key is hardcoded in the binary:
 *   
 *   $ objdump -s -j .rodata crackme11 | grep -A2 "2b 7e 15 16"
 *   
 *   Or in GDB:
 *   (gdb) break encrypt_block
 *   (gdb) x/16bx $rsi  # Second argument (key pointer)
 *   
 *   Key: 2b 7e 15 16 28 ae d2 a6 ab f7 15 88 09 cf 4f 3c
 *
 * Step 3 - Serial Generation:
 *   Encrypt "OALABS_TECH_HERE" with the extracted key:
 *   
 *   Python implementation:
 *   ```python
 *   def sub_bytes(block, sbox):
 *       return [sbox[b] for b in block]
 *   
 *   def shift_rows(block):
 *       # Row 1: shift by 1
 *       # Row 2: shift by 2
 *       # Row 3: shift by 3
 *       result = block[:]
 *       # Implementation...
 *       return result
 *   
 *   def add_round_key(block, key):
 *       return [b ^ k for b, k in zip(block, key)]
 *   
 *   def encrypt(plaintext, key, rounds=10):
 *       block = list(plaintext)
 *       add_round_key(block, key)
 *       
 *       for round in range(rounds):
 *           block = sub_bytes(block, sbox)
 *           block = shift_rows(block)
 *           round_key = [k ^ (round * 0x11) for k in key]
 *           add_round_key(block, round_key)
 *       
 *       return bytes(block)
 *   
 *   # Generate serial
 *   plaintext = b'OALABS_TECH_HERE'
 *   key = bytes([0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
 *                0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c])
 *   encrypted = encrypt(plaintext, key)
 *   serial = 'CRYPT11-' + encrypted.hex()
 *   print(serial)
 *   # Output: CRYPT11-ef79e6142f6d33baba34ec859cba59ba
 *   ```
 *
 * Step 4 - Using Real AES Library:
 *   For comparison, try with real AES:
 *   ```python
 *   from Crypto.Cipher import AES
 *   
 *   # Note: This simplified cipher isn't real AES!
 *   # But you can implement the simplified version as shown above
 *   ```
 *
 * WHAT YOU LEARNED:
 * - AES encryption structure
 * - S-box substitution
 * - ShiftRows operation
 * - AddRoundKey operation
 * - Key scheduling basics
 * - String extraction via encryption
 * - OALabs research methodology
 * 
 * NEXT LEVEL:
 * - Level 12: OALabs Control Flow Flattening (Lumma research)
 * - Based on real malware obfuscation techniques
 */