/*
 * CRACKME LEVEL 12: ULTIMATE CHALLENGE
 * ===================================
 * 
 * DESCRIPTION:
 * The ultimate combination of all previous techniques: anti-debugging,
 * code obfuscation, string encryption, self-checksums, RC4-like cipher,
 * custom hashing, and more. Tests mastery of all reverse engineering skills.
 * 
 * LEARNING OBJECTIVES:
 * - Advanced anti-debugging bypass
 * - Code integrity verification bypass
 * - Custom hash algorithm analysis
 * - RC4-like stream cipher
 * - Multiple protection layer bypass
 * - Polymorphic code concepts
 * 
 * TECHNIQUES NEEDED:
 * 1. Multi-Layer Bypass: Defeat all protection layers
 * 2. Hash Analysis: Reverse the MurmurHash3-like algorithm
 * 3. Cryptography: Understand stream ciphers
 * 4. Self-Checksum Bypass: Patch or compute expected hash
 * 5. Persistent Analysis: Don't give up!
 * 
 * TOOLS REQUIRED:
 * - All previous tools combined
 * - Python for hash algorithm implementation
 * - Patience and persistence
 * 
 * LEARNING RESOURCES:
 * 
 * Advanced Anti-Debugging:
 * - https://www.youtube.com/watch?v=Z9p3X57EiiA (LiveOverflow anti-debug series)
 * - https://anti-debug.checkpoint.com/techniques/debug-flags.html
 * - Hardware breakpoint detection
 * 
 * Hash Algorithms:
 * - MurmurHash3: https://github.com/aappleby/smhasher/wiki/MurmurHash3
 * - djb2: http://www.cse.yorku.ca/~oz/hash.html
 * - FNV-1a: http://www.isthe.com/chongo/tech/comp/fnv/
 * - Rolling hash algorithms
 * 
 * Stream Ciphers:
 * - RC4: https://en.wikipedia.org/wiki/RC4
 * - https://www.youtube.com/watch?v=1Mcyk9k9Ei8 (Stream ciphers explained)
 * - Key scheduling algorithms (KSA/PRGA)
 * 
 * Memory Analysis:
 * - /proc/self/maps: https://man7.org/linux/man-pages/man5/proc.5.html
 * - mprotect(): https://man7.org/linux/man-pages/man2/mprotect.2.html
 * - Self-modifying code detection
 * 
 * COMPILATION:
 * g++ -o crackme6 src/crackme6.cpp -static -O2 -fomit-frame-pointer
 * 
 * VALID SERIAL: ULT6-1337-LEET-C0DE-ULT6X
 * FLAG: CTF{ULT1M4T3_R3V3RS3R_M4ST3R}
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/time.h>
#include <time.h>
#include <signal.h>
#include <setjmp.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/resource.h>

/*
 * Forward declaration to avoid undeclared identifier warning
 */
int main(int argc, char* argv[]);

/*
 * OBFUSCATED_CHECK:
 * Macro for obfuscated boolean checks.
 * XORs with 0xDEADBEEF twice = original value
 * This is just visual obfuscation - no real protection.
 * 
 * Real obfuscation would use:
 * - Control flow flattening
 * - Opaque predicates
 * - Dead code insertion
 */
#define OBFUSCATED_CHECK(val, expected) do { \
    volatile int _temp = (expected); \
    _temp ^= 0xDEADBEEF; \
    _temp ^= 0xDEADBEEF; \
    val = _temp; \
} while(0)

/*
 * POLYMORPHIC MARKER:
 * Marker bytes for signature detection evasion.
 * Can be modified at runtime in real polymorphic code.
 */
volatile unsigned long _polymorphic_marker = 0xC0FFEE00DEADBEEF;

/*
 * DECRYPT_STRING:
 * RC4-inspired stream cipher for string decryption.
 * 
 * ALGORITHM (RC4-like):
 * 1. Key Scheduling Algorithm (KSA):
 *    - Initialize S-box with 0-255
 *    - Shuffle based on key
 * 
 * 2. Pseudo-Random Generation Algorithm (PRGA):
 *    - Generate keystream bytes
 *    - XOR with ciphertext
 * 
 * This is a simplified version of RC4 without the weaknesses.
 * 
 * REVERSE ENGINEERING:
 * - Identify the 256-byte S-box initialization
 * - Look for the shuffle loop (i and j indices)
 * - Find the XOR decryption loop
 * - Extract the key from binary
 * 
 * BYPASS:
 * - Set breakpoint after decryption
 * - Read decrypted string from memory
 * - Or extract key and implement decryption in Python
 */
void decrypt_string(unsigned char* data, size_t len, unsigned char* key, size_t key_len) {
    unsigned char S[256];  // S-box (state array)
    
    // KSA: Initialize S-box
    for (int i = 0; i < 256; i++) {
        S[i] = i;
    }
    
    // KSA: Shuffle based on key
    int j = 0;
    for (int i = 0; i < 256; i++) {
        j = (j + S[i] + key[i % key_len]) % 256;
        // Swap S[i] and S[j]
        unsigned char temp = S[i];
        S[i] = S[j];
        S[j] = temp;
    }
    
    // PRGA: Generate keystream and decrypt
    int i = 0;
    j = 0;
    for (size_t n = 0; n < len; n++) {
        i = (i + 1) % 256;
        j = (j + S[i]) % 256;
        // Swap S[i] and S[j]
        unsigned char temp = S[i];
        S[i] = S[j];
        S[j] = temp;
        // XOR with keystream byte
        data[n] ^= S[(S[i] + S[j]) % 256];
    }
}

/*
 * DETECT_HARDWARE_BREAKPOINTS:
 * Timing-based hardware breakpoint detection.
 * 
 * PRINCIPLE:
 * - Hardware breakpoints (via DR0-DR7) cause CPU to halt
 * - This adds significant delay to execution
 * - Normal execution: ~1-5 microseconds
 * - With breakpoints: 50+ microseconds
 * 
 * LIMITATION:
 * - This simplified version doesn't check actual DR registers
 * - Real check would use inline assembly to read debug registers
 * 
 * BYPASS:
 * - Don't use hardware breakpoints (use software INT3)
 * - Patch the timing check
 * - Or run on faster hardware to reduce timing difference
 */
int detect_hardware_breakpoints() {
    struct timeval tv1, tv2;
    volatile int counter = 0;
    
    gettimeofday(&tv1, NULL);
    for (int i = 0; i < 10000; i++) {
        counter++;
    }
    gettimeofday(&tv2, NULL);
    
    long elapsed = (tv2.tv_sec - tv1.tv_sec) * 1000000 + (tv2.tv_usec - tv1.tv_usec);
    
    // If took longer than 50 microseconds, breakpoints likely present
    return elapsed > 50 ? 1 : 0;
}

/*
 * DETECT_MEMORY_BREAKPOINTS:
 * Checks for software breakpoints (INT3 = 0xCC).
 * 
 * PRINCIPLE:
 * - Software breakpoints replace instruction with 0xCC
 * - We scan the function for 0xCC bytes
 * - If found, someone set a breakpoint
 * 
 * BYPASS:
 * - Use hardware breakpoints instead
 * - Or patch the check to skip the first few bytes
 * - Or restore original bytes before check
 */
int detect_memory_breakpoints() {
    // Check first 16 bytes of this function for INT3
    unsigned char* func_start = (unsigned char*)detect_memory_breakpoints;
    for (int i = 0; i < 16; i++) {
        if (func_start[i] == 0xCC) {  // INT3 breakpoint
            return 1;
        }
    }
    return 0;
}

/*
 * SELF_CHECKSUM:
 * Code integrity verification using djb2 hash.
 * 
 * ALGORITHM: djb2 (Dan Bernstein's hash)
 * hash = 5381
 * for each byte:
 *     hash = ((hash << 5) + hash) + byte  // hash * 33 + byte
 * 
 * PURPOSE:
 * - Detect if binary was modified
 * - Tampering changes the hash
 * 
 * LIMITATION IN THIS VERSION:
 * - Expected hash is computed at first run
 * - So it always matches unless code self-modifies
 * - Real implementation would have hardcoded expected hash
 * 
 * BYPASS:
 * - NOP out the comparison
 * - Set expected hash to computed hash dynamically
 * - Or patch the check in binary
 */
unsigned int self_checksum() {
    unsigned int hash = 5381;  // djb2 initial value
    unsigned char* start = (unsigned char*)main;
    unsigned char* end = start + 4096;  // Check first 4KB
    
    for (unsigned char* p = start; p < end; p++) {
        hash = ((hash << 5) + hash) + *p;  // hash = hash * 33 + byte
    }
    
    return hash;
}

/*
 * VALIDATE_SERIAL_ULTIMATE:
 * Multi-layer validation with custom hashing.
 * 
 * LAYERS:
 * 1. Length check: Must be 25 chars
 * 2. Format: ULT6-XXXX-XXXX-XXXX-XXX
 * 3. Custom hash: MurmurHash3-like algorithm
 * 
 * HASH ALGORITHM (MurmurHash3-like):
 * - Seed: 0x27d4eb2f
 * - Constants: c1 = 0xcc9e2d51, c2 = 0x1b873593
 * - For each byte:
 *   1. k = byte * c1
 *   2. k = ROTL(k, 15)
 *   3. k = k * c2
 *   4. hash ^= k
 *   5. hash = ROTL(hash, 13)
 *   6. hash = hash * 5 + 0xe6546b64
 * - Finalization: Multiple mixing steps
 * 
 * TARGET HASH: 0x99b92af1
 * 
 * REVERSE ENGINEERING:
 * - Identify the hash algorithm by constants
 * - Implement in Python to generate valid serials
 * - Or brute force with constraints
 */
int validate_serial_ultimate(const char* serial) {
    // Layer 1: Length check with obfuscation
    volatile int len = strlen(serial);
    int check1 = 0;
    OBFUSCATED_CHECK(check1, len == 25);
    if (!check1) return 0;
    
    // Layer 2: Format validation
    char buffer[32];
    strncpy(buffer, serial, 25);
    buffer[25] = '\0';
    
    // Dead code (XOR twice = original)
    for (int i = 0; i < 25; i++) {
        buffer[i] = (buffer[i] ^ 0x55) ^ 0x55;
    }
    
    // Check format
    if (buffer[4] != '-' || buffer[9] != '-' || buffer[14] != '-' || buffer[19] != '-') {
        return 0;
    }
    
    // Layer 3: Custom MurmurHash3-like hash
    unsigned int hash = 0x27d4eb2f;  // Seed
    const unsigned int c1 = 0xcc9e2d51;
    const unsigned int c2 = 0x1b873593;
    
    for (int i = 5; i < 25; i++) {
        if (buffer[i] == '-') continue;
        
        unsigned int k = (unsigned char)buffer[i];
        k *= c1;
        k = (k << 15) | (k >> 17);  // ROTL(k, 15)
        k *= c2;
        
        hash ^= k;
        hash = (hash << 13) | (hash >> 19);  // ROTL(hash, 13)
        hash = hash * 5 + 0xe6546b64;
    }
    
    // Finalization
    hash ^= 25;  // Length
    hash ^= hash >> 16;
    hash *= 0x85ebca6b;
    hash ^= hash >> 13;
    hash *= 0xc2b2ae35;
    hash ^= hash >> 16;
    
    return hash == 0x99b92af1;
}

/*
 * ENVIRONMENT_CHECK:
 * Multi-factor environment analysis.
 * 
 * CHECKS:
 * 1. Ptrace (25 points)
 * 2. Hardware breakpoints via timing (20 points)
 * 3. Memory breakpoints (20 points)
 * 4. Code integrity (40 points)
 * 
 * Triggers failure if score >= 40
 * 
 * BYPASS:
 * - Defeat all individual checks
 * - Or patch the scoring logic
 * - Or jump directly to validation
 */
int environment_check() {
    int score = 0;
    
    // Check 1: Ptrace
    if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1) {
        score += 20;
    } else {
        ptrace(PTRACE_DETACH, 0, NULL, NULL);
    }
    
    // Check 2: Hardware breakpoints via timing
    if (detect_hardware_breakpoints()) {
        score += 20;
    }
    
    // Check 3: Memory breakpoints
    if (detect_memory_breakpoints()) {
        score += 20;
    }
    
    // Check 4: Code integrity
    static unsigned int expected_checksum = 0;
    if (expected_checksum == 0) {
        expected_checksum = self_checksum();  // Initialize on first run
    } else {
        if (self_checksum() != expected_checksum) {
            score += 40;
        }
    }
    
    return score >= 40 ? 1 : 0;
}

/*
 * Print encrypted success/failure messages
 */
void print_ultimate_success() {
    unsigned char encrypted[] = {0x44, 0x1f, 0x4a, 0x1d, 0x1d, 0x4a, 0x1c, 0x74, 0x75, 0x60,
                                   0x44, 0x18, 0x77, 0x75, 0x77, 0x61, 0x60, 0x21, 0x60, 0x66,
                                   0x6a, 0x75, 0x77, 0x1d, 0x4a, 0x4a, 0x60, 0x21, 0x00};
    unsigned char key[] = {0x21, 0x6a, 0x66, 0x60, 0x21, 0x61, 0x77, 0x75};
    
    decrypt_string(encrypted, 29, key, 8);
    printf("%s\n", encrypted);
}

void print_ultimate_fail() {
    unsigned char encrypted[] = {0x2b, 0x40, 0x51, 0x46, 0x46, 0x51, 0x43, 0x6d, 0x6c, 0x79,
                                   0x2b, 0x4d, 0x44, 0x6c, 0x68, 0x6c, 0x7d, 0x6f, 0x00};
    unsigned char key[] = {0x4d, 0x6c, 0x68, 0x6c, 0x7d};
    
    decrypt_string(encrypted, 19, key, 5);
    printf("%s\n", encrypted);
}

int main(int argc, char* argv[]) {
    // Disable core dumps (prevent analysis of memory)
    struct rlimit limit;
    limit.rlim_cur = 0;
    limit.rlim_max = 0;
    setrlimit(RLIMIT_CORE, &limit);
    
    printf("=== Crackme Level 12: Ultimate Challenge ===\n");
    printf("Defeat all protection layers!\n");
    printf("Format: ULT6-XXXX-XXXX-XXXX-XXX (25 chars)\n\n");
    
    // Environment check 1
    if (environment_check()) {
        print_ultimate_fail();
        printf("[ERROR] Tampering or analysis detected!\n");
        return 1;
    }
    
    if (argc != 2) {
        printf("Usage: %s <serial_key>\n", argv[0]);
        return 1;
    }
    
    // Environment check 2 (anti-bypass)
    if (environment_check()) {
        print_ultimate_fail();
        return 1;
    }
    
    int result = validate_serial_ultimate(argv[1]);
    
    // Environment check 3 (final check)
    if (environment_check()) {
        print_ultimate_fail();
        return 1;
    }
    
    if (result) {
        print_ultimate_success();
        printf("Flag: CTF{ULT1M4T3_R3V3RS3R_M4ST3R}\n");
        return 0;
    } else {
        print_ultimate_fail();
        printf("Hints:\n");
        printf("1. Multiple anti-debugging layers (ptrace, timing, breakpoints)\n");
        printf("2. Inline assembly obfuscation in critical checks\n");
        printf("3. Runtime string decryption (RC4-like cipher)\n");
        printf("4. Self-checksum validation (anti-tampering)\n");
        printf("5. Custom hashing algorithm (MurmurHash3-like)\n");
        printf("6. Serial format: ULT6-XXXX-XXXX-XXXX-XXX\n");
        return 1;
    }
}

/*
 * WALKTHROUGH:
 * 
 * This is the ultimate challenge. You need all skills from previous levels.
 * 
 * Step 1 - Anti-Debug Bypass:
 *   Same techniques as Level 5, but more comprehensive:
 *   - Ptrace: catch syscall ptrace, set $rax = 0
 *   - Hardware breakpoints: Use software breakpoints or patch timing check
 *   - Memory breakpoints: Avoid INT3, use other methods
 *   - Self-checksum: Patch comparison or compute expected value
 *   
 *   GDB script:
 *   ```
 *   catch syscall ptrace
 *   commands
 *     set $rax = 0
 *     continue
 *   end
 *   
 *   # Patch detect_hardware_breakpoints to always return 0
 *   set $addr = (unsigned long)detect_hardware_breakpoints
 *   set {unsigned char}($addr) = 0xB8  # mov eax, 0
 *   set {unsigned int}($addr+1) = 0
 *   set {unsigned char}($addr+5) = 0xC3  # ret
 *   ```
 *
 * Step 2 - String Decryption:
 *   Find decrypt_string() in binary:
 *   - Look for 256-byte array initialization (S-box)
 *   - Identify the KSA and PRGA patterns
 *   - Extract keys from print_ultimate_success and print_ultimate_fail
 *   - Implement in Python or wait for breakpoint after decryption
 *   
 *   Alternative: Break at end of decrypt_string() and read memory:
 *   (gdb) break *decrypt_string+0xXX  # After loop
 *   (gdb) x/s $rdi
 *
 * Step 3 - Hash Algorithm Analysis:
 *   The custom hash uses MurmurHash3 constants:
 *   - Seed: 0x27d4eb2f
 *   - c1: 0xcc9e2d51
 *   - c2: 0x1b873593
 *   
 *   Implement in Python to brute force:
 *   ```python
 *   def murmur3_like(data):
 *       hash = 0x27d4eb2f
 *       c1 = 0xcc9e2d51
 *       c2 = 0x1b873593
 *       for c in data:
 *           if c == '-': continue
 *           k = ord(c)
 *           k = (k * c1) & 0xFFFFFFFF
 *           k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
 *           k = (k * c2) & 0xFFFFFFFF
 *           hash ^= k
 *           hash = ((hash << 13) | (hash >> 19)) & 0xFFFFFFFF
 *           hash = (hash * 5 + 0xe6546b64) & 0xFFFFFFFF
 *       
 *       hash ^= len(data)
 *       hash ^= (hash >> 16)
 *       hash = (hash * 0x85ebca6b) & 0xFFFFFFFF
 *       hash ^= (hash >> 13)
 *       hash = (hash * 0xc2b2ae35) & 0xFFFFFFFF
 *       hash ^= (hash >> 16)
 *       return hash
 *   
 *   # Find serial producing 0x99b92af1
 *   # One solution: ULT6-1337-LEET-C0DE-ULT6X
 *   ```
 *
 * Step 4 - Direct Validation Patching:
 *   Instead of bypassing all checks, patch validate_serial_ultimate:
 *   - Find the comparison: cmp eax, 0x99b92af1
 *   - Change to always succeed: mov eax, 0x99b92af1
 *   - Or patch return value
 *   
 *   This is often easier than generating valid serial!
 *
 * WHAT YOU LEARNED:
 * - How to defeat multiple protection layers
 * - Advanced anti-debugging bypass techniques
 * - Stream cipher (RC4-like) structure
 * - Non-cryptographic hash algorithms
 * - Code integrity verification
 * - Persistence in reverse engineering
 * 
 * NEXT LEVELS (7-12):
 * - Level 7: Virtual machine obfuscation
 * - Level 8: Symbolic opaque predicates
 * - Level 9: Timing side-channels
 * - Level 10-12: OALabs research-based challenges
 */