/*
 * CRACKME LEVEL 7: ROT13 CIPHER
 * ===============================
 * 
 * DESCRIPTION:
 * Classic ROT13 Caesar cipher. Each letter rotated by 13 positions.
 * Simple introduction to substitution ciphers.
 * 
 * LEARNING OBJECTIVES:
 * - ROT13 cipher understanding
 * - Substitution cipher basics
 * - Symmetric encoding (ROT13 is its own inverse)
 * 
 * TECHNIQUES:
 * - Letter rotation
 * - Caesar cipher fundamentals
 * 
 * VALID SERIAL: ROT13-URYYB (decodes to HELLO)
 * FLAG: CTF{R0T13_C1PH3R}
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

char rot13_char(char c) {
    if (isalpha(c)) {
        char base = isupper(c) ? 'A' : 'a';
        return (c - base + 13) % 26 + base;
    }
    return c;
}

void rot13_decode(const char* input, char* output) {
    while (*input) {
        *output++ = rot13_char(*input++);
    }
    *output = '\0';
}

int validate_serial(const char* serial) {
    // Format: ROT13-<encoded>
    if (strlen(serial) != 11) return 0;
    if (strncmp(serial, "ROT13-", 6) != 0) return 0;
    
    const char* encoded = serial + 6;
    char decoded[16];
    rot13_decode(encoded, decoded);
    
    // Expected decoded: "HELLO"
    return strcmp(decoded, "HELLO") == 0;
}

int main(int argc, char* argv[]) {
    printf("=== Crackme Level 7: ROT13 Cipher ===\n");
    printf("Find the correct serial key!\n");
    printf("Format: ROT13-<5_chars>\n\n");
    
    if (argc != 2) {
        printf("Usage: %s <serial_key>\n", argv[0]);
        return 1;
    }
    
    if (validate_serial(argv[1])) {
        printf("[SUCCESS] Correct serial!\n");
        printf("Flag: CTF{R0T13_C1PH3R}\n");
        return 0;
    } else {
        printf("[FAILED] Invalid serial.\n");
        printf("Hint: Each letter is shifted by 13 positions!\n");
        printf("H becomes U, E becomes R, L becomes Y...\n");
        return 1;
    }
}
