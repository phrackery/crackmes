/*
 * CRACKME LEVEL 4: FORMAT VALIDATION
 * ===================================
 * 
 * DESCRIPTION:
 * Introduces format validation with multiple constraints.
 * Must match exact pattern with specific character positions.
 * 
 * LEARNING OBJECTIVES:
 * - Pattern recognition
 * - Format string analysis
 * - Position-based validation
 * 
 * TECHNIQUES:
 * - Length checking
 * - Prefix validation
 * - Character position validation
 * 
 * VALID SERIAL: FMT-1234-abCD-5678
 * FLAG: CTF{F0RM4T_V4L1D4T10N}
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

int validate_serial(const char* serial) {
    // Check exact length: FMT-1234-abCD-5678 = 18 chars
    if (strlen(serial) != 18) return 0;
    
    // Check prefix "FMT-"
    if (strncmp(serial, "FMT-", 4) != 0) return 0;
    
    // Check dashes at positions 3, 8, and 13
    if (serial[3] != '-' || serial[8] != '-' || serial[13] != '-') return 0;
    
    // Check segment 1: 4 digits (positions 4-7)
    for (int i = 4; i < 8; i++) {
        if (!isdigit(serial[i])) return 0;
    }
    
    // Check segment 2: 4 alphanumeric, mixed case (positions 9-12)
    for (int i = 9; i < 13; i++) {
        if (!isalnum(serial[i])) return 0;
    }
    
    // Check segment 3: 4 digits (positions 14-17)
    for (int i = 14; i < 18; i++) {
        if (!isdigit(serial[i])) return 0;
    }
    
    // Check specific characters
    if (serial[4] != '1' || serial[12] != 'D') return 0;
    
    return 1;
}

int main(int argc, char* argv[]) {
    printf("=== Crackme Level 4: Format Validation ===\n");
    printf("Find the correct serial key!\n");
    printf("Format: FMT-XXXX-xxxx-XXXX\n\n");
    
    if (argc != 2) {
        printf("Usage: %s <serial_key>\n", argv[0]);
        return 1;
    }
    
    if (validate_serial(argv[1])) {
        printf("[SUCCESS] Correct serial!\n");
        printf("Flag: CTF{F0RM4T_V4L1D4T10N}\n");
        return 0;
    } else {
        printf("[FAILED] Invalid serial.\n");
        printf("Hint: Check the format carefully - prefix, dashes, and character types!\n");
        return 1;
    }
}
