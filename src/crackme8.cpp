/*
 * CRACKME LEVEL 8: MULTI-KEY XOR
 * ==============================
 * 
 * DESCRIPTION:
 * XOR encryption with multiple rotating keys.
 * More complex than single-key XOR.
 * 
 * LEARNING OBJECTIVES:
 * - Multi-key XOR cipher
 * - Key scheduling
 * - Pattern analysis
 * 
 * TECHNIQUES:
 * - XOR with key array
 * - Cyclic key application
 * 
 * VALID SERIAL: XOR3-SECRET123
 * FLAG: CTF{MULT1_K3Y_X0R}
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int validate_serial(const char* serial) {
    // Format: XOR3-<hex_encoded>
    if (strlen(serial) != 29) return 0;  // XOR3- (5) + 24 hex chars (12 bytes * 2)
    if (strncmp(serial, "XOR3-", 5) != 0) return 0;
    
    const char* hex_part = serial + 5;
    const char* expected_plaintext = "SECRET123456";
    
    // Multi-key XOR: keys are 0x42, 0x13, 0x37 cycling
    unsigned char keys[] = {0x42, 0x13, 0x37};
    int num_keys = 3;
    int text_len = 12;
    
    // Decode hex and decrypt
    for (int i = 0; i < text_len; i++) {
        // Parse two hex characters
        char hex[3] = {hex_part[i * 2], hex_part[i * 2 + 1], '\0'};
        unsigned char encrypted = (unsigned char)strtol(hex, NULL, 16);
        
        unsigned char decrypted = encrypted ^ keys[i % num_keys];
        if (decrypted != expected_plaintext[i]) return 0;
    }
    
    return 1;
}

int main(int argc, char* argv[]) {
    printf("=== Crackme Level 8: Multi-Key XOR ===\n");
    printf("Find the correct serial key!\n");
    printf("Format: XOR3-<hex_chars> (multi-key XOR encryption)\n\n");
    
    if (argc != 2) {
        printf("Usage: %s <serial_key>\n", argv[0]);
        return 1;
    }
    
    if (validate_serial(argv[1])) {
        printf("[SUCCESS] Correct serial!\n");
        printf("Flag: CTF{MULT1_K3Y_X0R}\n");
        return 0;
    } else {
        printf("[FAILED] Invalid serial.\n");
        printf("Hint: Uses 3 rotating XOR keys with hex encoding!\n");
        printf("Target plaintext: 'SECRET123456'\n");
        return 1;
    }
}
