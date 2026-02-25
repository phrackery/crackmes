/*
 * CRACKME LEVEL 6: BASE64 ENCODING
 * =================================
 * 
 * DESCRIPTION:
 * Serial is Base64 encoded. Must decode to find valid serial.
 * Introduces encoding/decoding concepts.
 * 
 * LEARNING OBJECTIVES:
 * - Base64 encoding recognition
 * - Decoding techniques
 * - Common encoding in malware/configs
 * 
 * TECHNIQUES:
 * - Base64 alphabet: A-Z, a-z, 0-9, +, /, =
 * - Decoding implementation or tools
 * 
 * VALID SERIAL: BASE64-SGVsbG8xMjM (decodes to "Hello123")
 * FLAG: CTF{B4S3_64_M4ST3R}
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

// Simple Base64 decoding table
static const int base64_decode_table[256] = {
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62, -1, -1, -1, 63,
    52, 53, 54, 55, 56, 57, 58, 59, 60, 61, -1, -1, -1, 0, -1, -1,
    -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, -1,
    -1, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
    41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1
};

int base64_decode(const char* input, char* output, size_t* out_len) {
    size_t len = strlen(input);
    if (len % 4 != 0) return -1;
    
    size_t j = 0;
    for (size_t i = 0; i < len; i += 4) {
        int a = base64_decode_table[(unsigned char)input[i]];
        int b = base64_decode_table[(unsigned char)input[i + 1]];
        int c = base64_decode_table[(unsigned char)input[i + 2]];
        int d = base64_decode_table[(unsigned char)input[i + 3]];
        
        if (a < 0 || b < 0 || c < 0 || d < 0) return -1;
        
        output[j++] = (a << 2) | (b >> 4);
        if (input[i + 2] != '=') output[j++] = (b << 4) | (c >> 2);
        if (input[i + 3] != '=') output[j++] = (c << 6) | d;
    }
    
    output[j] = '\0';
    *out_len = j;
    return 0;
}

int validate_serial(const char* serial) {
    // Format: BASE64-<encoded_part>
    if (strncmp(serial, "BASE64-", 7) != 0) return 0;
    
    const char* encoded = serial + 7;
    char decoded[32];
    size_t decoded_len;
    
    if (base64_decode(encoded, decoded, &decoded_len) != 0) return 0;
    
    // Expected decoded value: "Hello123"
    return strcmp(decoded, "Hello123") == 0;
}

int main(int argc, char* argv[]) {
    printf("=== Crackme Level 6: Base64 Encoding ===\n");
    printf("Find the correct serial key!\n");
    printf("Format: BASE64-<encoded_data>\n\n");
    
    if (argc != 2) {
        printf("Usage: %s <serial_key>\n", argv[0]);
        return 1;
    }
    
    if (validate_serial(argv[1])) {
        printf("[SUCCESS] Correct serial!\n");
        printf("Flag: CTF{B4S3_64_M4ST3R}\n");
        return 0;
    } else {
        printf("[FAILED] Invalid serial.\n");
        printf("Hint: The serial contains Base64 encoded data!\n");
        printf("Decode 'SGVsbG8xMjM=' to find the pattern.\n");
        return 1;
    }
}
