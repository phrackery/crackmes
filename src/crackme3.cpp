/*
 * CRACKME LEVEL 3: CASE SENSITIVITY
 * ===================================
 * 
 * DESCRIPTION:
 * Teaches the importance of case sensitivity in validation.
 * The serial looks simple but requires exact case matching.
 * 
 * LEARNING OBJECTIVES:
 * - Case sensitivity awareness
 * - String comparison details
 * - Attention to detail in reversing
 * 
 * TECHNIQUES:
 * - Exact string matching (case-sensitive)
 * - No partial matches accepted
 * 
 * VALID SERIAL: BeginNER-2024-CAsE
 * FLAG: CTF{C4S3_S3NS1T1V1TY_M4TT3RS}
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int validate_serial(const char* serial) {
    // Case-sensitive exact match required
    // Common mistake: using strcasecmp() which is case-insensitive
    // This uses strcmp() which IS case-sensitive
    return strcmp(serial, "BeginNER-2024-CAsE") == 0;
}

int main(int argc, char* argv[]) {
    printf("=== Crackme Level 3: Case Sensitivity ===\n");
    printf("Find the correct serial key!\n");
    printf("Hint: Case matters!\n\n");
    
    if (argc != 2) {
        printf("Usage: %s <serial_key>\n", argv[0]);
        return 1;
    }
    
    if (validate_serial(argv[1])) {
        printf("[SUCCESS] Correct serial!\n");
        printf("Flag: CTF{C4S3_S3NS1T1V1TY_M4TT3RS}\n");
        return 0;
    } else {
        printf("[FAILED] Invalid serial.\n");
        printf("Hint: Check your capitalization carefully!\n");
        return 1;
    }
}
