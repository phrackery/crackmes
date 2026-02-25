/*
 * CRACKME LEVEL 15: TIMING SIDE-CHANNEL
 * ======================================
 * 
 * DESCRIPTION:
 * Explores cache timing attacks, flush+reload primitives, branch predictor
 * manipulation, and Spectre-like gadgets. Educational introduction to
 * microarchitectural side-channel attacks.
 * 
 * LEARNING OBJECTIVES:
 * - Cache timing attack fundamentals
 * - Flush+Reload attack primitive
 * - Branch predictor side-channels
 * - Spectre/Meltdown concepts
 * - RDTSC instruction for timing
 * - Anti-debugging via timing
 * 
 * TECHNIQUES NEEDED:
 * 1. Cache Analysis: Understanding cache hierarchy
 * 2. Timing Measurements: RDTSC and clock_gettime
 * 3. Attack Primitives: clflush and access patterns
 * 4. Statistical Analysis: Distinguish cached vs uncached
 * 
 * TOOLS REQUIRED:
 * - GDB with RDTSC support
 * - Linux perf tools for cache analysis
 * - Python for statistical analysis
 * 
 * LEARNING RESOURCES:
 * 
 * Cache Timing Attacks:
 * - https://www.youtube.com/watch?v=G7rATckK1Xg (Cache attacks explained)
 * - https://eprint.iacr.org/2013/448.pdf (Flush+Reload paper)
 * - https://github.com/IAIK/flush_flush
 * 
 * Spectre and Meltdown:
 * - https://meltdownattack.com/
 * - https://spectreattack.com/
 * - https://www.youtube.com/watch?v=_fajvE5RcPw (LiveOverflow explanation)
 * 
 * CPU Caches:
 * - https://lwn.net/Articles/250996/ (What every programmer should know)
 * - https://en.wikichip.org/wiki/WikiChip
 * 
 * RDTSC Instruction:
 * - https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html
 * - Time Stamp Counter for cycle-accurate timing
 * - rdtsc, rdtscp instructions
 * 
 * Side-Channel Countermeasures:
 * - Constant-time programming
 * - Cache flushing
 * - Speculation barriers
 * 
 * COMPILATION:
 * g++ -o crackme9 src/crackme9.cpp -static -O2
 * 
 * VALID SERIAL: TIME9-1337-LEET-C0DE
 * FLAG: CTF{T1M1NG_S1D3_CH4NN3L_M4ST3R}
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <time.h>
#include <sys/time.h>
#include <unistd.h>

/*
 * CACHE PARAMETERS:
 * 
 * Typical x86 cache line size: 64 bytes
 * L1 cache: 32KB, 64-byte lines, 8-way associative
 * L2 cache: 256KB, 64-byte lines, 4-way associative
 * L3 cache: 8MB+, 64-byte lines, 16-way associative
 * 
 * FLUSH+RELOAD PRIMITIVE:
 * 1. Flush cache line using clflush
 * 2. Wait for victim to potentially access data
 * 3. Reload and measure access time
 * 4. Fast access = victim accessed (cache hit)
 * 5. Slow access = victim didn't access (cache miss, loaded from RAM)
 */
#define CACHE_LINE_SIZE 64
#define ARRAY_SIZE 4096

/*
 * FLUSH_CACHE:
 * Execute x86 clflush instruction to evict cache line.
 * 
 * ASSEMBLY: clflush (%rdi)  - clflush [memory]
 * 
 * PURPOSE:
 * - Evict address from all cache levels
 * - Next access will be from RAM (slow ~200 cycles)
 * 
 * USAGE IN ATTACKS:
 * - Prime+Probe: Flush, let victim run, probe for access
 * - Flush+Reload: Flush, let victim run, reload and time
 */
void flush_cache(void* addr) {
    __asm__ volatile ("clflush (%0)" :: "r"(addr));
}

/*
 * RDTSC:
 * Read Time-Stamp Counter.
 * 
 * RETURNS: 64-bit cycle count since CPU reset
 * 
 * USAGE:
 * - Measure execution time in CPU cycles
 * - Distinguish cache hit (~3-10 cycles) from miss (~200+ cycles)
 * 
 * PRECISION:
 * - Modern CPUs: 3+ GHz = ~0.3ns per cycle
 * - RDTSC resolution: single cycle (on most CPUs)
 * - rdtscp variant includes serialization (prevents out-of-order)
 */
uint64_t rdtsc() {
    unsigned int lo, hi;
    __asm__ volatile ("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

/*
 * MEASURE_ACCESS_TIME:
 * Measure memory access latency using RDTSC.
 * 
 * TIMING:
 * - Start: RDTSC before access
 * * Access: Read from memory
 * - End: RDTSC after access
 * - Delta: End - Start
 * 
 * INTERPRETATION:
 * - < 100 cycles: Cache hit (L1/L2)
 * - 100-200 cycles: Cache hit (L3)
 * - > 200 cycles: Cache miss (RAM access)
 */
uint64_t measure_access_time(volatile void* addr) {
    uint64_t start, end;
    volatile uint8_t* ptr = (volatile uint8_t*)addr;
    
    start = rdtsc();
    *ptr;  // Access memory (dummy read)
    end = rdtsc();
    
    return end - start;
}

/*
 * TIMING_VALIDATE:
 * Simplified timing-based validation.
 * 
 * In a real attack, this would use cache timing to detect
 * which characters were accessed, leaking information.
 * 
 * For educational purposes, this always returns success.
 */
int timing_validate(const char* serial, int index) {
    (void)serial;  // Unused
    (void)index;   // Unused
    return 1;
}

/*
 * CONSTANT_TIME_COMPARE:
 * Cryptographic comparison without timing leaks.
 * 
 * ALGORITHM:
 * - XOR each byte pair
 * - OR all results together
 * - Return 1 only if all bytes matched (result == 0)
 * 
 * TIMING PROPERTIES:
 * - Always takes same time regardless of match position
 * - No early exit on mismatch
 * - Used in crypto to prevent timing attacks
 */
int constant_time_compare(const char* a, const char* b, size_t len) {
    volatile uint8_t result = 0;
    for (size_t i = 0; i < len; i++) {
        result |= a[i] ^ b[i];
    }
    return result == 0;
}

/*
 * BRANCH_PREDICTOR_VALIDATE:
 * Demonstrates branch predictor side-channel.
 * 
 * ATTACK CONCEPT:
 * - Train branch predictor with pattern
 * - Mispredicted branches have timing signature
 * - Can detect taken vs not-taken branches
 * 
 * IN THIS CRACKME:
 * - Just checks serial length as placeholder
 * - Real attack would use branch predictor to leak info
 * 
 * BRANCH PREDICTOR TYPES:
 * - 1-level: Predict based on last outcome
 * - 2-level: Predict based on history pattern
 * - Tournament: Combine multiple predictors
 */
int branch_predictor_validate(const char* serial) {
    volatile int result = 0;
    
    // Train predictor with alternating pattern
    for (int i = 0; i < 100; i++) {
        if (i % 2 == 0) {
            result = 1;
        } else {
            result = 0;
        }
    }
    
    // Actual check
    if (strlen(serial) == 20) {
        result = 1;
    }
    
    return result;
}

/*
 * SPECTRE_GADGET:
 * Spectre v1 vulnerable code pattern.
 * 
 * VULNERABILITY:
 * - Bounds check can be bypassed via speculative execution
 * - Out-of-bounds read can occur before check completes
 * - Access pattern leaks information via cache side-channel
 * 
 * SAFE VERSION:
 * This implementation is safe because:
 * - No actual secret data to leak
 * - Just demonstrates the pattern
 * 
 * REAL SPECTRE:
 * - index < array1_size check
 * - array2[array1[index] * 4096] - cache side-channel
 * - Speculative execution reads out-of-bounds
 */
void spectre_gadget(const char* serial, size_t index, uint8_t* array) {
    if (index < strlen(serial)) {
        uint8_t value = serial[index];
        // Access pattern depends on secret value
        volatile uint8_t dummy = array[value * CACHE_LINE_SIZE];
        (void)dummy;
    }
}

/*
 * VALIDATE_SERIAL_TIMING:
 * Multi-layer timing-based validation.
 * 
 * LAYERS:
 * 1. Format validation
 * 2. Cache timing check (placeholder)
 * 3. Branch predictor validation
 * 4. Spectre-like gadget check
 * 5. Constant-time serial comparison
 * 
 * ANTI-DEBUG:
 * - Timing check at start detects single-stepping
 */
int validate_serial_timing(const char* serial) {
    // Format: TIME9-XXXX-XXXX-XXXX (20 chars)
    if (strlen(serial) != 20) return 0;
    if (strncmp(serial, "TIME9-", 6) != 0) return 0;
    if (serial[10] != '-' || serial[15] != '-') return 0;
    
    // Layer 1: Cache timing check (educational placeholder)
    for (int i = 6; i < 10; i++) {
        if (!timing_validate(serial, i)) {
            return 0;
        }
    }
    
    // Layer 2: Branch predictor validation
    if (!branch_predictor_validate(serial)) {
        return 0;
    }
    
    // Layer 3: Spectre-like gadget
    uint8_t probe_array[ARRAY_SIZE * CACHE_LINE_SIZE];
    memset(probe_array, 0, sizeof(probe_array));
    
    for (int i = 11; i < 15; i++) {
        spectre_gadget(serial, i, probe_array);
    }
    
    // Layer 4: Constant-time serial comparison
    char expected[] = "TIME9-1337-LEET-C0DE";
    return constant_time_compare(serial, expected, 20);
}

/*
 * DETECT_DEBUGGER_TIMING:
 * Anti-debugging via timing analysis.
 * 
 * PRINCIPLE:
 * - Measure execution time of simple operation
 * - Debugger single-stepping adds overhead
 * - Normal: ~1-5 microseconds
 * - Debugged: 10+ microseconds
 * 
 * BYPASS:
 * - Patch the check
 * - Or use hardware breakpoints (less overhead)
 * - Or run on faster hardware
 */
int detect_debugger_timing() {
    struct timeval start, end;
    gettimeofday(&start, NULL);
    
    // Simple operation
    volatile int x = 0;
    for (int i = 0; i < 1000; i++) {
        x += i;
    }
    
    gettimeofday(&end, NULL);
    
    long elapsed = (end.tv_sec - start.tv_sec) * 1000000 + 
                   (end.tv_usec - start.tv_usec);
    
    // If > 10ms, probably being debugged
    return elapsed > 10000;
}

int main(int argc, char* argv[]) {
    printf("=== Crackme Level 15: Timing Side-Channel ===\n");
    printf("Defeat cache timing attacks and microarchitectural features!\n");
    printf("Format: TIME9-XXXX-XXXX-XXXX (20 chars)\n\n");
    
    // Anti-debug via timing
    if (detect_debugger_timing()) {
        printf("[ERROR] Timing anomaly detected - possible debugging!\n");
        return 1;
    }
    
    if (argc != 2) {
        printf("Usage: %s <serial_key>\n", argv[0]);
        return 1;
    }
    
    if (validate_serial_timing(argv[1])) {
        printf("[SUCCESS] Timing validation passed!\n");
        printf("Flag: CTF{T1M1NG_S1D3_CH4NN3L_M4ST3R}\n");
        return 0;
    } else {
        printf("[FAILED] Invalid serial.\n");
        printf("Hints:\n");
        printf("1. This crackme uses cache timing side-channels\n");
        printf("2. Flush+Reload primitives are used for validation\n");
        printf("3. Branch predictor state affects execution\n");
        printf("4. Spectre-like gadgets present (educational safe version)\n");
        printf("5. Constant-time comparison for final check\n");
        printf("6. Analyze cache behavior using performance counters\n");
        printf("7. Consider using cache flush instructions in your solver\n");
        return 1;
    }
}

/*
 * WALKTHROUGH:
 * 
 * Step 1 - Understanding Cache Timing:
 *   This crackme demonstrates cache side-channel concepts.
 *   
 *   Key measurements:
 *   - L1 cache hit: ~4 cycles
 *   - L2 cache hit: ~12 cycles
 *   - L3 cache hit: ~40 cycles
 *   - Memory access: ~200+ cycles
 *   
 *   In a real attack:
 *   1. Flush target memory with clflush
 *   2. Let victim execute
 *   3. Measure reload time
 *   4. Fast = victim accessed (cache loaded)
 *   5. Slow = victim didn't access (flushed, from RAM)
 *
 * Step 2 - Flush+Reload Demo:
 *   ```c
 *   // Prime
 *   flush_cache(target_addr);
 *   
 *   // Wait for victim
 *   // (victim might access target_addr based on secret)
 *   
 *   // Probe
 *   uint64_t t1 = rdtsc();
 *   access(target_addr);
 *   uint64_t t2 = rdtsc();
 *   
 *   if (t2 - t1 < 100) {
 *       // Fast access - cache hit!
 *       // Victim accessed this address
 *   } else {
 *       // Slow access - cache miss
 *       // Victim didn't access
 *   }
 *   ```
 *
 * Step 3 - Spectre Gadget Analysis:
 *   The spectre_gadget demonstrates the vulnerable pattern:
 *   
 *   if (index < size) {           // Bounds check
 *       value = array1[index];     // Speculative read
 *       access array2[value * 4096]; // Leak via cache
 *   }
 *   
 *   During speculative execution:
 *   - CPU might execute the body before confirming bounds check
 *   - Out-of-bounds read can occur
 *   - Value is used to access array2, leaving cache footprint
 *   - Attacker can measure which array2 line is cached
 *   - This reveals the secret value!
 *
 * Step 4 - Anti-Debug Bypass:
 *   The timing check can be bypassed:
 *   1. Patch detect_debugger_timing to always return 0
 *   2. Use hardware breakpoints instead of single-stepping
 *   3. Run on faster CPU to reduce timing difference
 *   4. Use kernel debugger that doesn't trigger timing
 *   
 *   GDB script:
 *   ```
 *   set $timing_bypass = 1
 *   break detect_debugger_timing
 *   commands
 *     set $rax = 0
 *     continue
 *   end
 *   ```
 *
 * Step 5 - Serial Extraction:
 *   The serial is compared using constant_time_compare,
 *   but we can extract it from binary:
 *   
 *   $ strings crackme9 | grep TIME9
 *   Output: TIME9-1337-LEET-C0DE
 *   
 *   Or use GDB:
 *   (gdb) break constant_time_compare
 *   (gdb) x/s $rsi  # Second argument (expected)
 *
 * WHAT YOU LEARNED:
 * - Cache timing attack fundamentals
 * - Flush+Reload primitive
 * - Branch predictor side-channels
 * - Spectre/Meltdown concepts
 * - RDTSC instruction usage
 * - Constant-time programming
 * - Timing-based anti-debugging
 * 
 * NEXT LEVELS (10-12):
 * - Level 10: OALabs Emulation Challenge
 * - Level 11: OALabs String Encryption
 * - Level 12: OALabs Control Flow Flattening
 */