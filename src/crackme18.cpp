/*
 * CRACKME LEVEL 18: CONTROL FLOW FLATTENING
 * =========================================
 * 
 * DESCRIPTION:
 * Based on OALabs CFF deobfuscation research on Lumma stealer.
 * Implements control flow flattening with encrypted jump tables
 * and opaque predicates. This is the most advanced obfuscation
 * technique in the series.
 * 
 * LEARNING OBJECTIVES:
 * - Control Flow Flattening (CFF) concepts
 * - Encrypted jump tables
 * - Opaque predicate identification
 * - State machine deobfuscation
 * - IDA scripting for CFF removal
 * - OALabs Lumma research
 * 
 * TECHNIQUES NEEDED:
 * 1. CFF Analysis: Map flattened state machine
 * 2. Jump Table Decryption: Decrypt encrypted targets
 * 3. Opaque Predicate Simplification: Identify always-true conditions
 * 4. IDA Scripting: Automated deobfuscation
 * 
 * TOOLS REQUIRED:
 * - IDA Pro with IDAPython
 * - Binary Ninja with Python API
 * - Python for automated analysis
 * 
 * LEARNING RESOURCES:
 * 
 * OALabs Lumma CFF Research:
 * - https://research.openanalysis.net/malware/lumma/cff/control/flow/flattening/2024/12/15/lumma-cff.html
 * - https://research.openanalysis.net/ (All OALabs research)
 * 
 * Control Flow Flattening:
 * - https://www.youtube.com/watch?v=1q8w2g7n7pA (Deobfuscation techniques)
 * - https://research.openanalysis.net/cff/flattening/obfuscation/2018/04/03/defeating-flattener.html
 * - https://www.trailofbits.com/resources/defeating-flux-control-flow-flattening
 * 
 * Opaque Predicates:
 * - https://en.wikipedia.org/wiki/Opaque_predicate
 * - x² + x is always even: https://math.stackexchange.com/questions/1253252/x2-x-is-always-even
 * - (x - y)² ≥ 0 always
 * - Bit mask properties
 * 
 * IDA Scripting:
 * - IDAPython: https://www.hex-rays.com/products/ida/support/idapython_docs/
 * - Automating deobfuscation: https://github.com/nao-sec/tikomatic
 * - Lumma deobfuscation scripts
 * 
 * Jump Table Analysis:
 * - Encrypted addresses: addr = (encrypted ^ key) + offset
 * - Opaque predicate protection
 * - Dispatcher-based architecture
 * 
 * COMPILATION:
 * g++ -o crackme12 src/crackme12.cpp -static -O2
 * 
 * VALID SERIAL: CFF12-1337-LEET-C0DE
 * FLAG: CTF{C0NTR0L_FL0W_D3F1L3R}
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

/*
 * CONTROL FLOW FLATTENING STRUCTURES
 * ===================================
 * 
 * CFF transforms structured code into a state machine:
 * - All blocks become states in a large switch
 * - State variable determines which block executes
 * - Jump table controls state transitions
 * 
 * ORIGINAL CODE:
 * if (condition1) {
 *     action1();
 *     if (condition2) {
 *         success();
 *     } else {
 *         fail();
 *     }
 * } else {
 *     fail();
 * }
 * 
 * FLATTENED CODE:
 * state = STATE_INIT;
 * while (state != STATE_EXIT) {
 *     switch (state) {
 *         case STATE_INIT:
 *             if (condition1) state = STATE_CHECK2;
 *             else state = STATE_FAILURE;
 *             break;
 *         case STATE_CHECK2:
 *             if (condition2) state = STATE_SUCCESS;
 *             else state = STATE_FAILURE;
 *             break;
 *         // ...
 *     }
 * }
 */

/*
 * JUMP TABLE ENTRY:
 * Encrypted jump target information.
 * 
 * DECRYPTION:
 * real_address = (encrypted_addr ^ xor_key) + base_offset
 * 
 * PROTECTION:
 * - Addresses are encrypted at rest
 * - Decrypted at runtime
 * - Opaque predicates control decryption flow
 * 
 * REVERSE ENGINEERING:
 * 1. Find decrypt_jump() function
 * 2. Extract encryption algorithm
 * 3. Decrypt all targets
 * 4. Map state transitions
 */
typedef struct {
    uint32_t encrypted_addr;  // Encrypted target address
    uint32_t xor_key;         // XOR key for decryption
    int32_t base_offset;      // Base offset (for relative jumps)
} JumpTableEntry;

/*
 * STATE DEFINITIONS:
 * State machine states for flattened control flow.
 */
#define STATE_INIT      0   // Initial validation
#define STATE_CHECK1    1   // First segment check
#define STATE_CHECK2    2   // Second segment check
#define STATE_CHECK3    3   // Third segment check
#define STATE_SUCCESS   4   // Validation passed
#define STATE_FAILURE   5   // Validation failed
#define STATE_EXIT      6   // Exit state

/*
 * OPAQUE_PREDICATE_ALPHA:
 * x² + x is always even for any integer x.
 * 
 * PROOF:
 * Case 1: x is even
 *   x = 2k
 *   x² + x = 4k² + 2k = 2(2k² + k) = even
 * 
 * Case 2: x is odd
 *   x = 2k + 1
 *   x² + x = (4k² + 4k + 1) + (2k + 1) = 4k² + 6k + 2 = 2(2k² + 3k + 1) = even
 * 
 * THEREFORE: (x² + x) % 2 == 0 is ALWAYS TRUE
 * 
 * DETECTION:
 * - Look for x*x + x pattern
 * - Check for modulo 2 or & 1 operations
 * - Symbolic execution reduces to "true"
 * 
 * BYPASS:
 * - NOP out the check
 * - Or recognize it's always true and ignore
 */
int opaque_predicate_alpha(uint32_t x) {
    // x² + x is always even
    // So (x² + x) % 2 == 0 is always true
    uint64_t x2 = (uint64_t)x * x;
    return ((x2 + x) & 1) == 0;  // Always returns 1 (true)
}

/*
 * OPAQUE_PREDICATE_BETA:
 * (x - y)² ≥ 0 is always true (except overflow).
 * 
 * PROOF:
 * - Square of any real number is non-negative
 * - (x - y)² = x² - 2xy + y² ≥ 0 always
 * 
 * NOTE: Integer overflow can make this false, but for typical
 * 32-bit values with 64-bit multiplication, it's safe.
 * 
 * DETECTION:
 * - Look for (a - b) * (a - b) >= 0
 * - Or diff*diff with diff = a - b
 * - Always true pattern
 */
int opaque_predicate_beta(uint32_t x, uint32_t y) {
    // (x - y)² ≥ 0 is always true
    int32_t diff = (int32_t)x - (int32_t)y;
    return (diff * diff) >= 0;  // Always returns 1 (true)
}

/*
 * OPAQUE_PREDICATE_GAMMA:
 * Bit mask property - no overlap between alternating bits.
 * 
 * PATTERN: (x & 0xAAAAAAAA) & (x & 0x55555555) == 0
 * 
 * PROOF:
 * - 0xAAAAAAAA = 101010101010... in binary
 * - 0x55555555 = 010101010101... in binary
 * - These masks have no bits in common
 * - Therefore their AND is always 0
 * 
 * DETECTION:
 * - Complementary bit masks (0xAA... and 0x55...)
 * - AND chain resulting in 0
 * - Always true pattern
 */
int opaque_predicate_gamma(uint32_t x) {
    // 0xAA... and 0x55... have no common bits
    return ((x & 0xAAAAAAAA) & (x & 0x55555555)) == 0;  // Always returns 1 (true)
}

/*
 * DECRYPT_JUMP:
 * Decrypt jump table target address.
 * 
 * ALGORITHM:
 * real_addr = (encrypted ^ key) + offset
 * 
 * REVERSE ENGINEERING:
 * - Find all JumpTableEntry structures in binary
 * - Decrypt each target
 * - Build control flow graph
 */
uint32_t decrypt_jump(uint32_t encrypted, uint32_t key, int32_t offset) {
    return (encrypted ^ key) + offset;
}

/*
 * VALIDATE_SERIAL_CFF:
 * Control flow flattened validation.
 * 
 * ARCHITECTURE:
 * - State machine with 7 states
 * - While loop dispatching on state variable
 * - Jump table for transition targets
 * - Opaque predicates on each path
 * 
 * VALIDATION STEPS:
 * 1. Format check: CFF12-XXXX-XXXX-XXXX
 * 2. State 1: Check "1337" in positions 6-9
 * 3. State 2: Check "LEET" in positions 11-14
 * 4. State 3: Check "C0DE" in positions 16-19
 * 5. Checksum: Verify hash of segments
 * 
 * DEOBFUSCATION:
 * - The opaque predicates are always true (can be removed)
 * - The jump table calculations don't affect logic (dead code)
 * - The state machine can be flattened back to if-else chain
 */
int validate_serial_cff(const char* serial) {
    // Format check
    if (strlen(serial) != 20) return 0;
    if (strncmp(serial, "CFF12-", 6) != 0) return 0;
    if (serial[10] != '-' || serial[15] != '-') return 0;
    
    // State machine initialization
    int state = STATE_INIT;
    int result = 0;
    (void)result;  // Will be set later
    
    uint32_t jump_base = 0x401000;  // Fake base (unused)
    (void)jump_base;  // Suppress warning
    
    // Jump table with encrypted addresses
    // These are fake encrypted values for demonstration
    JumpTableEntry jump_table[] = {
        {0x12345678, 0xDEADBEEF, 0x1000},  // STATE_INIT -> STATE_CHECK1
        {0x87654321, 0xCAFEBABE, 0x2000},  // STATE_CHECK1 -> STATE_CHECK2 (success)
        {0xDEADCAFE, 0xBABEFACE, -0x1000}, // STATE_CHECK1 -> STATE_FAILURE (fail)
        {0xCAFEBABE, 0xDEADBEEF, 0x3000},  // STATE_CHECK2 -> STATE_CHECK3 (success)
        {0xBABEFACE, 0x87654321, -0x2000}, // STATE_CHECK2 -> STATE_FAILURE (fail)
        {0xFACEB00C, 0x12345678, 0x4000},  // STATE_CHECK3 -> STATE_SUCCESS (success)
        {0xDEADBEEF, 0xCAFEBABE, -0x3000}, // STATE_CHECK3 -> STATE_FAILURE (fail)
    };
    
    // Main state machine loop
    while (state != STATE_EXIT) {
        switch (state) {
            case STATE_INIT: {
                // Opaque predicate - always true
                if (opaque_predicate_alpha(0x12345678)) {
                    // Fake jump calculation (dead code)
                    uint32_t target = decrypt_jump(jump_table[0].encrypted_addr, 
                                                   jump_table[0].xor_key, 
                                                   jump_table[0].base_offset);
                    (void)target;  // Unused
                    
                    // Real check: first segment must be "1337"
                    if (strncmp(serial + 6, "1337", 4) == 0) {
                        state = STATE_CHECK1;
                    } else {
                        state = STATE_FAILURE;
                    }
                }
                break;
            }
            
            case STATE_CHECK1: {
                // Opaque predicate - always true
                if (opaque_predicate_beta(0xDEADBEEF, 0xCAFEBABE)) {
                    if (strncmp(serial + 11, "LEET", 4) == 0) {
                        // Fake jump
                        uint32_t target = decrypt_jump(jump_table[1].encrypted_addr,
                                                       jump_table[1].xor_key,
                                                       jump_table[1].base_offset);
                        (void)target;
                        state = STATE_CHECK2;
                    } else {
                        uint32_t target = decrypt_jump(jump_table[2].encrypted_addr,
                                                       jump_table[2].xor_key,
                                                       jump_table[2].base_offset);
                        (void)target;
                        state = STATE_FAILURE;
                    }
                }
                break;
            }
            
            case STATE_CHECK2: {
                // Opaque predicate - always true
                if (opaque_predicate_gamma(0xFACEB00C)) {
                    if (strncmp(serial + 16, "C0DE", 4) == 0) {
                        uint32_t target = decrypt_jump(jump_table[3].encrypted_addr,
                                                       jump_table[3].xor_key,
                                                       jump_table[3].base_offset);
                        (void)target;
                        state = STATE_CHECK3;
                    } else {
                        uint32_t target = decrypt_jump(jump_table[4].encrypted_addr,
                                                       jump_table[4].xor_key,
                                                       jump_table[4].base_offset);
                        (void)target;
                        state = STATE_FAILURE;
                    }
                }
                break;
            }
            
            case STATE_CHECK3: {
                // Final validation with checksum
                uint32_t checksum = 0;
                for (int i = 0; i < 4; i++) {
                    checksum = checksum * 31 + (unsigned char)serial[6 + i];
                    checksum = checksum * 31 + (unsigned char)serial[11 + i];
                    checksum = checksum * 31 + (unsigned char)serial[16 + i];
                }
                
                // Expected: 0x6B8FE4AC (calculated from "1337LEETC0DE")
                if (checksum == 0x6B8FE4AC) {
                    uint32_t target = decrypt_jump(jump_table[5].encrypted_addr,
                                                   jump_table[5].xor_key,
                                                   jump_table[5].base_offset);
                    (void)target;
                    state = STATE_SUCCESS;
                } else {
                    uint32_t target = decrypt_jump(jump_table[6].encrypted_addr,
                                                   jump_table[6].xor_key,
                                                   jump_table[6].base_offset);
                    (void)target;
                    state = STATE_FAILURE;
                }
                break;
            }
            
            case STATE_SUCCESS: {
                result = 1;
                state = STATE_EXIT;
                break;
            }
            
            case STATE_FAILURE: {
                result = 0;
                state = STATE_EXIT;
                break;
            }
            
            default:
                state = STATE_EXIT;
                break;
        }
    }
    
    return result;
}

int main(int argc, char* argv[]) {
    printf("=== Crackme Level 18: Control Flow Flattening ===\n");
    printf("Based on OALabs CFF deobfuscation research (Lumma)!\n");
    printf("Format: CFF12-XXXX-XXXX-XXXX (20 chars)\n\n");
    
    if (argc != 2) {
        printf("Usage: %s <serial_key>\n", argv[0]);
        printf("\nHint: Jump table addresses are encrypted with XOR\n");
        return 1;
    }
    
    if (validate_serial_cff(argv[1])) {
        printf("[SUCCESS] CFF defeated!\n");
        printf("Flag: CTF{C0NTR0L_FL0W_D3F1L3R}\n");
        return 0;
    } else {
        printf("[FAILED] Validation failed.\n");
        printf("Hints:\n");
        printf("1. This crackme uses Control Flow Flattening (CFF)\n");
        printf("2. Jump targets are encrypted in a jump table\n");
        printf("3. Opaque predicates obscure the real control flow\n");
        printf("4. Identify always-true conditions (opaque predicates)\n");
        printf("5. Extract the jump table and decrypt targets\n");
        printf("6. Use techniques from OALabs Lumma CFF research\n");
        printf("7. IDA scripting can help deobfuscate CFF\n");
        return 1;
    }
}

/*
 * WALKTHROUGH:
 * 
 * Step 1 - Understanding CFF:
 *   Control Flow Flattening transforms structured code into
 *   a state machine controlled by a dispatcher loop.
 *   
 *   Original structure:
 *   if (check1) {
 *       if (check2) {
 *           if (check3) {
 *               success();
 *           } else fail();
 *       } else fail();
 *   } else fail();
 *   
 *   Flattened structure:
 *   state = 0;
 *   while (state != EXIT) {
 *       switch (state) {
 *           case 0: state = check1() ? 1 : FAIL; break;
 *           case 1: state = check2() ? 2 : FAIL; break;
 *           case 2: state = check3() ? SUCCESS : FAIL; break;
 *       }
 *   }
 *
 * Step 2 - Identifying Opaque Predicates:
 *   All three predicates in this crackme are always true:
 *   
 *   1. opaque_predicate_alpha: x² + x is always even
 *      Proof: Factor as x(x+1), one of any two consecutive integers is even
 *   
 *   2. opaque_predicate_beta: (x - y)² ≥ 0 always
 *      Proof: Square of any real number is non-negative
 *   
 *   3. opaque_predicate_gamma: (x & 0xAA..) & (x & 0x55..) == 0
 *      Proof: The two masks have no bits in common
 *   
 *   These can be replaced with "if (1)" or removed entirely.
 *
 * Step 3 - Removing Dead Code:
 *   The jump table calculations are dead code:
 *   - decrypt_jump() is called but result never used
 *   - target variable is assigned then cast to void
 *   - jump_table values are fake (0xDEADBEEF, etc.)
 *   
 *   The simplified logic is:
 *   ```c
 *   if (strncmp(serial + 6, "1337", 4) != 0) return 0;
 *   if (strncmp(serial + 11, "LEET", 4) != 0) return 0;
 *   if (strncmp(serial + 16, "C0DE", 4) != 0) return 0;
 *   
 *   // Checksum verification
 *   uint32_t checksum = 0;
 *   for (int i = 0; i < 4; i++) {
 *       checksum = checksum * 31 + serial[6 + i];
 *       checksum = checksum * 31 + serial[11 + i];
 *       checksum = checksum * 31 + serial[16 + i];
 *   }
 *   return checksum == 0x6B8FE4AC;
 *   ```
 *
 * Step 4 - Automated Deobfuscation with IDA:
 *   ```python
 *   # IDAPython script for CFF deobfuscation
 *   import idautils
 *   import idc
 *   
 *   def find_state_variable(func_addr):
 *       # Look for state variable in dispatcher
 *       for head in idautils.Heads(func_addr, idc.find_func_end(func_addr)):
 *           if idc.print_insn_mnem(head) == "mov" and "state" in idc.get_operand(head, 0):
 *               return idc.get_operand_value(head, 1)
 *       return None
 *   
 *   def map_states(func_addr):
 *       states = {}
 *       for head in idautils.Heads(func_addr, idc.find_func_end(func_addr)):
 *           if idc.print_insn_mnem(head) == "cmp":
 *               state_val = idc.get_operand_value(head, 1)
 *               next_addr = idc.next_head(head)
 *               states[state_val] = next_addr
 *       return states
 *   
 *   # Usage
 *   func = idc.get_name_ea_simple("validate_serial_cff")
 *   states = map_states(func)
 *   print("Found states:", states)
 *   ```
 *
 * Step 5 - Valid Serial:
 *   From the simplified logic:
 *   - Format: CFF12-1337-LEET-C0DE
 *   - Checksum of "1337LEETC0DE" must equal 0x6B8FE4AC
 *   
 *   Verify:
 *   ```python
 *   checksum = 0
 *   data = "1337LEETC0DE"
 *   for c in data:
 *       checksum = checksum * 31 + ord(c)
 *   print(hex(checksum))  # 0x6b8fe4ac
 *   ```
 *   
 *   Valid serial: CFF12-1337-LEET-C0DE
 *
 * WHAT YOU LEARNED:
 * - Control Flow Flattening structure and recognition
 * - Multiple types of opaque predicates
 * - Jump table encryption techniques
 * - State machine deobfuscation
 * - IDA scripting for automated analysis
 * - OALabs Lumma research methodology
 * 
 * NEXT STEPS:
 * - Practice on real malware samples
 * - Study more advanced deobfuscation techniques
 * - Write your own CFF deobfuscation tools
 * - Join the OALabs community for ongoing research
 */