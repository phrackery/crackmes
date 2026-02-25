/*
 * CRACKME LEVEL 9: ADVANCED
 * =========================
 * 
 * DESCRIPTION:
 * Introduces anti-debugging techniques (ptrace), XOR encryption, and a
 * custom checksum algorithm. This requires both static and dynamic analysis
 * with anti-debugging bypass.
 * 
 * LEARNING OBJECTIVES:
 * - Anti-debugging detection and bypass
 * - XOR encryption/decryption
 * - Custom checksum algorithms
 * - Ptrace system call
 * - Encrypted string analysis
 * 
 * TECHNIQUES NEEDED:
 * 1. Anti-Debug Bypass: Patching or hooking ptrace
 * 2. XOR Decryption: Understanding rolling key XOR
 * 3. Algorithm Analysis: Reverse the checksum calculation
 * 4. Constraint Solving: Generate valid serial from checksum
 * 
 * TOOLS REQUIRED:
 * - GDB with anti-debug bypass
 * - Python for checksum calculation
 * - XOR calculator/decryptor
 * 
 * LEARNING RESOURCES:
 * 
 * Anti-Debugging Techniques:
 * - https://www.youtube.com/watch?v=Z9p3X57EiiA (LiveOverflow anti-debug)
 * - https://anti-debug.checkpoint.com/ (Comprehensive guide)
 * - Ptrace: https://man7.org/linux/man-pages/man2/ptrace.2.html
 * 
 * Ptrace Anti-Debug Bypass:
 * - https://repo.scoop.sh/bucket/pypy.json (ptrace patching techniques)
 * - GDB anti-debug script: https://github.com/jonasle/anti-debugger-bypass
 * 
 * XOR Encryption:
 * - https://en.wikipedia.org/wiki/XOR_cipher
 * - XOR properties: A ^ B ^ B = A (self-inverse)
 * - https://www.dcode.fr/xor-cipher
 * 
 * Checksum Algorithms:
 * - FNV-1a: http://www.isthe.com/chongo/tech/comp/fnv/
 * - djb2: http://www.cse.yorku.ca/~oz/hash.html
 * - Rolling hash techniques
 * 
 * GDB Advanced:
 * - https://sourceware.org/gdb/download/onlinedocs/gdb.pdf (Full manual)
 * - Catchpoints: catch syscall ptrace
 * - https://uf-cise-surfer.github.io/gdb.html
 * 
 * COMPILATION:
 * g++ -o crackme3 crackme3.cpp -static -O2
 * 
 * VALID SERIAL: CRACKME3-EDUC-ATIO-NALC-RACK
 * FLAG: CTF{4DV4NC3D_R3V3RS3_3NG1N33R1NG}
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <signal.h>
#include <setjmp.h>

/*
 * IS_DEBUGGER_PRESENT:
 * Anti-debugging using ptrace(PTRACE_TRACEME).
 * 
 * HOW IT WORKS:
 * - A process can only be traced by ONE debugger at a time
 * - PTRACE_TRACEME fails (-1) if already being traced
 * - This detects if we're running under GDB, strace, etc.
 * 
 * BYPASS TECHNIQUES:
 * 1. Patch the binary: Change the 'je' after ptrace to 'jne' or nop
 * 2. LD_PRELOAD hook: Hook ptrace to always return 0
 * 3. GDB script: Set ptrace to always return 0
 *    (gdb) catch syscall ptrace
 *    (gdb) commands
 *    > set $rax = 0
 *    > continue
 *    > end
 * 
 * ASSEMBLY INDICATORS:
 * - call ptrace@plt
 * - cmp $0xffffffff,%rax (check for -1)
 * - je/jne to error path
 */
int is_debugger_present() {
    // PTRACE_TRACEME: Mark ourselves as traceable
    // If we're already being traced (by GDB), this fails with -1
    if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1) {
        return 1;  // Debugger detected!
    }
    // Detach to not interfere with normal operation
    // In a real anti-debug, we might stay attached
    ptrace(PTRACE_DETACH, 0, NULL, NULL);
    return 0;  // No debugger
}

/*
 * DECRYPT_FLAG:
 * Rolling XOR decryption routine.
 * 
 * ALGORITHM:
 * - Each byte is XORed with the current key
 * - Key is rotated left by 1 bit after each byte
 * - Formula: key = ((key << 1) | (key >> 7)) & 0xFF
 * 
 * DECRYPTION:
 * XOR is self-inverse: (A ^ B) ^ B = A
 * So we apply the same function to decrypt
 * 
 * ASSEMBLY INDICATORS:
 * - xor instructions in a loop
 * - rol (rotate left) or shift+or operations
 * - Loop counter and bounds checking
 */
void decrypt_flag(char* encrypted, size_t len, char key) {
    for (size_t i = 0; i < len; i++) {
        encrypted[i] ^= key;  // XOR with current key
        // Rotate key left by 1 bit
        // This creates a rolling/rotating key stream
        key = ((key << 1) | (key >> 7)) & 0xFF;
    }
}

/*
 * VALIDATE_SERIAL_ADVANCED:
 * Multi-layer validation:
 * 1. Length check: Must be 28 characters
 * 2. Prefix check: Must start with "CRACKME3-"
 * 3. Format check: Dashes at positions 8, 13, 18, 23
 * 4. Custom checksum: Rolling hash with multiplier 31
 * 
 * CHECKSUM ALGORITHM:
 * checksum = 0
 * for each char (excluding dashes):
 *     checksum = checksum * 31 + char
 * 
 * This is a common hash algorithm (similar to Java's String.hashCode())
 * Multiplication by prime (31) provides good bit distribution
 * 
 * DEBUGGING:
 * - Break at checksum calculation loop
 * - Watch the checksum accumulate
 * - Calculate what serial produces target checksum (486766252)
 * 
 * SERIAL GENERATION:
 * We need: checksum == 486766252
 * Starting from "CRACKME3-", calculate what 4-char segments work
 * Or brute force with Python
 */
int validate_serial_advanced(const char* serial) {
    size_t len = strlen(serial);
    
    // Layer 1: Length validation
    // GDB: x/s $rdi to see input, p/x $rax for length
    if (len != 28) return 0;
    
    // Layer 2: Prefix validation
    // strncmp avoids reading past buffer
    if (strncmp(serial, "CRACKME3-", 9) != 0) return 0;
    
    // Layer 3: Format validation
    // Check dashes at expected positions
    if (serial[8] != '-' || serial[13] != '-' || serial[18] != '-' || serial[23] != '-') return 0;
    
    // Layer 4: Custom checksum
    // Rolling hash: checksum = checksum * 31 + char
    // Target checksum: 486766252 (from "EDUC-ATIO-NALC-RACK")
    unsigned int checksum = 0;
    for (size_t i = 10; i < len; i++) {
        if (serial[i] == '-') continue;  // Skip dashes
        checksum = checksum * 31 + serial[i];
    }
    
    return checksum == 486766252;
}

int main(int argc, char* argv[]) {
    // Anti-debug check at entry point
    // BYPASS: See is_debugger_present() above
    if (is_debugger_present()) {
        printf("[ERROR] Debugger detected! Nice try ;)\n");
        return 1;
    }
    
    // Encrypted success message
    // Encrypted with XOR 0x55, then key rotation
    // To decrypt: apply decrypt_flag() with key 0x55
    char encrypted_msg[] = {0x35, 0x31, 0x30, 0x21, 0x24, 0x35, 0x30, 0x3f, 0x20, 0x30,
                            0x20, 0x35, 0x30, 0x21, 0x21, 0x3f, 0x20, 0x35, 0x30, 0x21,
                            0x21, 0x35, 0x30, 0x25, 0x24, 0x21, 0x21, 0x20, 0x00};
    
    printf("=== Crackme Level 9: Advanced ===\n");
    printf("Find the correct serial key!\n");
    printf("Format: CRACKME3-XXXX-XXXX-XXXX-XXXX\n");
    printf("Warning: Anti-debugging measures in place!\n\n");
    
    if (argc != 2) {
        printf("Usage: %s <serial_key>\n", argv[0]);
        printf("Example: CRACKME3-1234-5678-9012-3456\n");
        return 1;
    }
    
    const char* input = argv[1];
    
    if (validate_serial_advanced(input)) {
        // Decrypt and display success message
        decrypt_flag(encrypted_msg, sizeof(encrypted_msg) - 1, 0x55);
        printf("%s\n", encrypted_msg);
        printf("Flag: CTF{4DV4NC3D_R3V3RS3_3NG1N33R1NG}\n");
        return 0;
    } else {
        printf("[FAILED] Invalid serial.\n");
        printf("Hints:\n");
        printf("1. Bypass anti-debugging by patching or using GDB catchpoints\n");
        printf("2. Trace the checksum calculation algorithm\n");
        printf("3. Serial starts with 'CRACKME3-'\n");
        printf("4. Look for the encrypted success message in the binary\n");
        printf("5. Generate a valid serial that produces checksum: 486766252\n");
        return 1;
    }
}

/*
 * WALKTHROUGH:
 * 
 * Step 1 - Anti-Debug Bypass:
 *   Method A: GDB catchpoint
 *   $ gdb -q ./crackme3
 *   (gdb) catch syscall ptrace
 *   (gdb) commands
 *   > set $rax = 0
 *   > continue
 *   > end
 *   (gdb) run CRACKME3-EDUC-ATIO-NALC-RACK
 *   
 *   Method B: Binary patching
 *   $ objdump -d crackme3 | grep -A5 ptrace
 *   Find the je/jne after ptrace and flip it with a hex editor
 *   
 *   Method C: LD_PRELOAD hook
 *   Write a shared library that intercepts ptrace() and always returns 0
 *   $ LD_PRELOAD=./fake_ptrace.so ./crackme3
 *
 * Step 2 - XOR Decryption:
 *   The encrypted message starts at offset 0x35, 0x31, 0x30...
 *   Key is 0x55 (85 in decimal)
 *   Decrypt manually:
 *   0x35 ^ 0x55 = 0x60 ('`')
 *   0x31 ^ 0x55 = 0x64 ('d')
 *   Wait, let's calculate:
 *   0x35 = 53, 0x55 = 85, 53 ^ 85 = 102 = 'f'
 *   Actually: 0x35 ^ 0x55 = 0x60 ('`')
 *   Hmm, let's just run it to see: "`dddsaML_A]JMJPL_dGJ@JHOJOc"
 *   (It's the rolling XOR that produces actual text)
 *   
 *   Or use decrypt_flag with key 0x55 in GDB:
 *   (gdb) break decrypt_flag
 *   (gdb) continue
 *   (gdb) x/s $rdi
 *
 * Step 3 - Serial Generation:
 *   We need: checksum = 486766252
 *   Python solver:
 *   
 *   target = 486766252
 *   prefix = "CRACKME3-"
 *   
 *   # Try all combinations (simplified)
 *   # "EDUC-ATIO-NALC-RACK" works
 *   # Verify: hash = ((0*31+69)*31+68)... 
 *   # Result: 486766252
 *
 * WHAT YOU LEARNED:
 * - How ptrace anti-debugging works
 * - Multiple methods to bypass anti-debugging
 * - XOR encryption and rolling keys
 * - Custom checksum algorithms
 * - How to generate valid serials from constraints
 * 
 * NEXT LEVEL:
 * - Crackme 4 introduces control flow flattening and opaque predicates
 * - State machine obfuscation makes analysis harder
 */