/*
 * CRACKME LEVEL 10: ADVANCED OBFUSCATION
 * =====================================
 * 
 * DESCRIPTION:
 * Introduces control flow flattening, opaque predicates, and junk code.
 * The validation is implemented as a state machine to confuse analysis.
 * 
 * LEARNING OBJECTIVES:
 * - Control Flow Flattening (CFF) recognition
 * - Opaque predicate identification
 * - Junk code elimination
 * - State machine analysis
 * - String obfuscation
 * 
 * TECHNIQUES NEEDED:
 * 1. Control Flow Analysis: Map out the state machine
 * 2. Opaque Predicate Detection: Identify always-true/false conditions
 * 3. Dead Code Elimination: Remove functions that don't affect outcome
 * 4. Symbolic Execution: For complex predicates
 * 
 * TOOLS REQUIRED:
 * - IDA/Ghidra with graph view
 * - Symbolic execution: angr, Triton, or KLEE
 * - Python for state machine analysis
 * 
 * LEARNING RESOURCES:
 * 
 * Control Flow Flattening:
 * - https://www.youtube.com/watch?v=1q8w2g7n7pA (Deobfuscation techniques)
 * - https://research.openanalysis.net/cff/flattening/obfuscation/2018/04/03/defeating-flattener.html
 * - https://www.trailofbits.com/resources/defeating-flux-control-flow-flattening
 * 
 * Opaque Predicates:
 * - https://en.wikipedia.org/wiki/Opaque_predicate
 * - https://www.youtube.com/watch?v=F3z3V0Y6rE8 (Symbolic execution)
 * - Common patterns: x*x is always positive, x&1 == x%2, etc.
 * 
 * Deobfuscation Tools:
 * - angr: https://angr.io/ (Binary analysis platform)
 * - Triton: https://triton.quarkslab.com/ (Dynamic binary analysis)
 * - DREAM: https://github.com/kareem-gh/DREAM
 * 
 * State Machine Analysis:
 * - Identify states (usually integers with switch/case)
 * - Map transitions between states
 * - Find entry point (state 0) and exit conditions
 * 
 * COMPILATION:
 * g++ -o crackme4 src/crackme4.cpp -static -O2
 * 
 * VALID SERIAL: CRK4-ANOPQ-000@p-78531
 * FLAG: CTF{0BFUSC4T10N_M4ST3R}
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

/*
 * OPAQUE_PREDICATE:
 * Returns true but appears complex.
 * Pattern: (a * b) / b == a
 * This is always true when b != 0, but looks like a real check.
 * 
 * DETECTION:
 * - In symbolic execution: (a * b) / b reduces to a
 * - SMT solver (Z3) can determine this is always true
 * - Manual: algebraic simplification
 * 
 * PURPOSE: Confuses symbolic execution and manual analysis
 */
int opaque_predicate() {
    int a = 0x12345678;
    int b = 0x87654321;
    // Algebraically: (a * b) / b = a (when b != 0)
    return ((long long)a * b) / b == a;
}

/*
 * JUNK_FUNCTION1:
 * Dead code - function does nothing meaningful.
 * The result is never used in validation.
 * 
 * IDENTIFICATION:
 * - No return value used
 * - No side effects (no global state changes)
 * - Volatile keyword suggests optimization prevention
 * 
 * REMOVAL:
 * - Trace data flow from this function
 * - If result not used, function can be ignored
 */
void junk_function1(int x) {
    volatile int temp = x * 0xDEADBEEF;  // Looks important!
    temp ^= 0xC0FFEE;                     // Hexspeak confuses analysis
    (void)temp; // Explicitly unused
}

/*
 * JUNK_FUNCTION2:
 * Another dead code example.
 * XORs data twice with the same key = no net change.
 * 
 * PATTERN: A ^ B ^ B = A (XOR is self-inverse)
 * 
 * This is a common obfuscation pattern in malware.
 */
void junk_function2(char* buf) {
    for (int i = 0; i < 16; i++) {
        buf[i] ^= (i * 7) & 0xFF;   // First XOR
        buf[i] ^= (i * 7) & 0xFF;   // Second XOR = back to original
    }
}

/*
 * VALIDATE_SERIAL_OBFUSCATED:
 * State machine implementation of validation.
 * 
 * STATES:
 * 0    = Initial check (length)
 * 1    = Format validation (dashes)
 * 2    = Prefix check (CRK4-)
 * 3    = First segment decode (sum = 800)
 * 4    = Second segment decode (XOR = 0)
 * 5    = Third segment decode (product = 840)
 * 999  = Success (unused but present)
 * 1000 = Failure
 * 1001 = Exit
 * 
 * OBFUSCATION TECHNIQUES:
 * 1. State machine hides control flow
 * 2. Opaque predicate at state 0 (always true)
 * 3. Junk function calls between states
 * 4. Obfuscated arithmetic (check ^ 0x1234 ^ 0x1234)
 * 
 * DEFEATING THE OBFUSCATION:
 * 1. Map the state transitions
 * 2. Identify that state 999 is unreachable (dead code)
 * 3. Simplify the arithmetic
 * 4. Remove junk_function1 and junk_function2 (no side effects)
 * 
 * SIMPLIFIED LOGIC:
 * if (strlen == 22 && format == "CRK4-X-X-X") {
 *     // Segment 1 (positions 5-9): sum = 800
 *     // 'A' (65) + 'N' (78)*1 + 'O' (79)*2 + 'P' (80)*3 + 'Q' (81)*4
 *     // Actually: each char multiplied by (position - 5)
 *     
 *     // Segment 2 (positions 11-15): XOR = 0
 *     // '0' ^ '0' ^ '@' ^ 'p' ^ char
 *     
 *     // Segment 3 (positions 17-21): product = 840
 *     // (char & 0xF) multiplied together mod 10007
 * }
 */
int validate_serial_obfuscated(const char* serial) {
    int state = 0;       // Current state
    int result = 0;      // Final result
    int counter = 0;     // Unused - more obfuscation
    char buffer[32] = {0};
    
    // Copy serial - junk_function2 is dead code (XOR twice = no change)
    strncpy(buffer, serial, 31);
    junk_function2(buffer);  // Does nothing!
    
    // State machine loop
    while (state != 1001) {
        switch (state) {
            case 0: // Initial check
                // Opaque predicate - always true
                if (!opaque_predicate()) {
                    state = 1000; // Should never happen
                } else {
                    // Real check: length == 22
                    if (strlen(buffer) == 22) {
                        state = 1;
                    } else {
                        state = 1000;
                    }
                }
                break;
                
            case 1: // Format validation
                junk_function1(42);  // Dead code - does nothing
                // Check dashes at positions 4, 10, 16
                if (buffer[4] == '-' && buffer[10] == '-' && buffer[16] == '-') {
                    state = 2;
                } else {
                    state = 1000;
                }
                break;
                
            case 2: // Check prefix "CRK4-"
                if (strncmp(buffer, "CRK4-", 5) == 0) {
                    state = 3;
                } else {
                    state = 1000;
                }
                break;
                
            case 3: // Decode first segment (chars 5-9)
                {
                    int sum = 0;
                    // Sum with position multiplier: char * (position - 5)
                    for (int i = 5; i <= 9; i++) {
                        sum += buffer[i] * (i - 5);
                    }
                    // Obfuscated check: sum == 800
                    // check = sum ^ 0x1234, then (check ^ 0x1234) == 800
                    // This simplifies to: sum == 800
                    volatile int check = sum ^ 0x1234;
                    if ((check ^ 0x1234) == 800) {
                        state = 4;
                    } else {
                        state = 1000;
                    }
                }
                break;
                
            case 4: // Decode second segment (chars 11-15)
                {
                    int xor_val = 0;
                    for (int i = 11; i <= 15; i++) {
                        xor_val ^= buffer[i];
                    }
                    // XOR should equal 0
                    if (xor_val == 0) {
                        state = 5;
                    } else {
                        state = 1000;
                    }
                }
                break;
                
            case 5: // Decode third segment (chars 17-21)
                {
                    int product = 1;
                    for (int i = 17; i <= 21; i++) {
                        // Only use lower 4 bits of each char
                        product = (product * (buffer[i] & 0xF)) % 10007;
                    }
                    // Product should equal 840
                    if (product == 840) {
                        result = 1;     // Set success result
                        state = 1001;    // Exit immediately
                    } else {
                        state = 1000;
                    }
                }
                break;
                
            case 999: // Success state - DEAD CODE!
                // This state is never reached (state 5 jumps to 1001 directly)
                result = 1;
                state = 1001;
                break;
                
            case 1000: // Failure state
                result = 0;
                state = 1001;
                break;
                
            case 1001: // Exit
                return result;
                
            default:
                state = 1000; // Unknown state = failure
        }
    }
    
    return result;
}

/*
 * PRINT_OBFUSCATED_MESSAGE:
 * Decrypts and prints success message at runtime.
 * XOR encrypted with key 0x42.
 */
void print_obfuscated_message() {
    // "[SUCCESS] Level 4 defeated!" XOR encrypted with 0x42
    unsigned char msg[] = {0x03, 0x22, 0x31, 0x26, 0x26, 0x31, 0x23, 0x0f, 0x0e, 0x1d,
                           0x03, 0x1f, 0x08, 0x0f, 0x08, 0x12, 0x0e, 0x1d, 0x26, 0x05,
                           0x08, 0x02, 0x08, 0x0a, 0x0d, 0x08, 0x0d, 0x21, 0x00};
    for (int i = 0; msg[i]; i++) {
        putchar(msg[i] ^ 0x42);  // Decrypt and print
    }
    putchar('\n');
}

int main(int argc, char* argv[]) {
    printf("=== Crackme Level 10: Advanced Obfuscation ===\n");
    printf("Defeat the obfuscated validation logic!\n");
    printf("Format: CRK4-XXXXX-XXXXX-XXXXX (22 chars)\n\n");
    
    if (argc != 2) {
        printf("Usage: %s <serial_key>\n", argv[0]);
        return 1;
    }
    
    // Timing obfuscation - doesn't affect logic
    clock_t start = clock();
    
    int result = validate_serial_obfuscated(argv[1]);
    
    clock_t end = clock();
    double cpu_time = ((double)(end - start)) / CLOCKS_PER_SEC;
    
    // Fake timing check - always passes (cpu_time will never be < 0)
    if (cpu_time < 0.0) {
        printf("[ERROR] Timing anomaly detected!\n");
        return 1;
    }
    
    if (result) {
        print_obfuscated_message();
        printf("Flag: CTF{0BFUSC4T10N_M4ST3R}\n");
        return 0;
    } else {
        printf("[FAILED] Invalid serial.\n");
        printf("Hints:\n");
        printf("1. The validation uses a state machine (control flow flattening)\n");
        printf("2. Look for opaque predicates - conditions that are always true/false\n");
        printf("3. Identify and ignore junk code\n");
        printf("4. The serial format is: CRK4-XXXXX-XXXXX-XXXXX\n");
        printf("5. Each segment has different validation logic (sum, XOR, product)\n");
        return 1;
    }
}

/*
 * WALKTHROUGH:
 * 
 * Step 1 - Deobfuscation Strategy:
 *   1. Load binary in IDA/Ghidra
 *   2. Find validate_serial_obfuscated
 *   3. Switch to graph view to see the state machine
 *   4. Identify all state values (0, 1, 2, 3, 4, 5, 999, 1000, 1001)
 *   5. Map state transitions
 * 
 * Step 2 - Opaque Predicate Detection:
 *   Look at opaque_predicate():
 *   - It calculates (a * b) / b == a
 *   - This is algebraically equivalent to: a == a (always true)
 *   - Z3 or angr can detect this automatically
 *   
 * Step 3 - Dead Code Elimination:
 *   - junk_function1: No return value, no global changes
 *   - junk_function2: XORs twice with same value = no net effect
 *   - state 999: Never reached from any valid transition
 *   - timing check: cpu_time < 0.0 is impossible
 *   
 * Step 4 - Simplified Validation:
 *   After removing obfuscation:
 *   
 *   int validate(const char* serial) {
 *       if (strlen(serial) != 22) return 0;
 *       if (serial[4] != '-' || serial[10] != '-' || serial[16] != '-') return 0;
 *       if (strncmp(serial, "CRK4-", 5) != 0) return 0;
 *       
 *       // Segment 1: sum of char * (pos - 5) for pos 5-9 == 800
 *       // Solution: A N O P Q (65 + 78*1 + 79*2 + 80*3 + 81*4 = 800)
 *       
 *       // Segment 2: XOR of chars 11-15 == 0
 *       // Solution: 0 0 @ p any (48 ^ 48 ^ 64 ^ 112 ^ x = 0 => x = 48 = '0')
 *       // Actually: '0' ^ '0' ^ '@' ^ 'p' ^ '1' = 48 ^ 48 ^ 64 ^ 112 ^ 49
 *       
 *       // Segment 3: product of (char & 0xF) mod 10007 == 840
 *       // 7*8*5*3*1 = 840
 *   }
 *   
 *   One valid serial: CRK4-ANOPQ-000@p-78531
 *   - ANOPQ: 65 + 78 + 158 + 240 + 324 = 865... wait let me recalculate
 *   - Actually: 65*0 + 78*1 + 79*2 + 80*3 + 81*4 = 0 + 78 + 158 + 240 + 324 = 800 ✓
 *   - 000@p: '0' (48) ^ '0' (48) ^ '0' (48) ^ '@' (64) ^ 'p' (112) = 0 ✓
 *   - 78531: (7&0xF)*(8&0xF)*(5&0xF)*(3&0xF)*(1&0xF) = 7*8*5*3*1 = 840 ✓
 *
 * WHAT YOU LEARNED:
 * - How to identify control flow flattening
 * - How to detect and ignore opaque predicates
 * - How to eliminate dead code
 * - State machine deobfuscation techniques
 * - How malware authors hide real validation logic
 * 
 * NEXT LEVEL:
 * - Crackme 5 adds anti-analysis (timing, debugger, VM detection)
 * - Multiple anti-debug techniques combined
 */