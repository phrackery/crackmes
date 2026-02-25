/*
 * CRACKME LEVEL 5: ARITHMETIC CHAIN
 * ===================================
 * 
 * DESCRIPTION:
 * Chain of simple arithmetic operations.
 * Each character depends on the previous calculation.
 * 
 * LEARNING OBJECTIVES:
 * - Arithmetic operation tracing
 * - Sequential dependency analysis
 * - Pattern recognition in math
 * 
 * TECHNIQUES:
 * - Addition, subtraction, multiplication chain
 * - Character code manipulation
 * 
 * VALID SERIAL: MATH-15-28-42-56
 * FLAG: CTF{M4TH_CH41N_M4ST3R}
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int validate_serial(const char* serial) {
    // Format: MATH-A-B-C-D where A,B,C,D are numbers
    if (strlen(serial) != 16) return 0;
    if (strncmp(serial, "MATH-", 5) != 0) return 0;
    
    // Parse numbers between dashes
    int a, b, c, d;
    if (sscanf(serial + 5, "%d-%d-%d-%d", &a, &b, &c, &d) != 4) return 0;
    
    // Validate arithmetic chain:
    // a = 15 (base)
    // b = a + 13 = 28
    // c = b + 14 = 42
    // d = c + 14 = 56
    // Pattern: each adds incrementing value (13, 14, 14)
    
    if (a != 15) return 0;
    if (b != a + 13) return 0;
    if (c != b + 14) return 0;
    if (d != c + 14) return 0;
    
    return 1;
}

int main(int argc, char* argv[]) {
    printf("=== Crackme Level 5: Arithmetic Chain ===\n");
    printf("Find the correct serial key!\n");
    printf("Format: MATH-A-B-C-D (numbers follow a pattern)\n\n");
    
    if (argc != 2) {
        printf("Usage: %s <serial_key>\n", argv[0]);
        return 1;
    }
    
    if (validate_serial(argv[1])) {
        printf("[SUCCESS] Correct serial!\n");
        printf("Flag: CTF{M4TH_CH41N_M4ST3R}\n");
        return 0;
    } else {
        printf("[FAILED] Invalid serial.\n");
        printf("Hint: The numbers follow an arithmetic progression!\n");
        return 1;
    }
}
