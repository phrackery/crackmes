/*
 * CRACKME LEVEL 1: BEGINNER
 * =======================
 * 
 * DESCRIPTION:
 * This is the most basic crackme in the series. It uses a simple hardcoded
 * serial string comparison. Perfect for absolute beginners to reverse engineering.
 * 
 * LEARNING OBJECTIVES:
 * - Basic static analysis
 * - Using the 'strings' command
 * - Understanding strcmp() in assembly
 * - Hex editor basics
 * 
 * TECHNIQUES NEEDED:
 * 1. Static Analysis: No debugger needed, just inspect the binary
 * 2. String Extraction: Use `strings crackme1` to find hardcoded strings
 * 3. Hex Editor: Open binary in xxd/hexdump to find the serial
 * 
 * TOOLS REQUIRED:
 * - strings (Linux/Unix command)
 * - xxd, hexdump, or any hex editor
 * - Optional: IDA/Ghidra/Binary Ninja for disassembly
 * 
 * LEARNING RESOURCES:
 * 
 * Static Analysis Basics:
 * - https://owasp.org/www-community/Static_Code_Analysis
 * - https://www.hex-rays.com/products/ida/support/idadoc/133.shtml
 * 
 * Using 'strings' Command:
 * - `man strings` - Unix manual page
 * - https://linux.die.net/man/1/strings
 * 
 * Reverse Engineering Introduction:
 * - "Practical Reverse Engineering" by Dang et al. (Chapters 1-2)
 * - https://www.youtube.com/c/LiveOverflow (Reverse Engineering playlist)
 * 
 * x86 Assembly Basics:
 * - https://www.cheat-sheets.org/saved-copy/Intel-Architecture-Instruction-Set-Cheatsheet.pdf
 * - https://github.com/cfenollosa/os-tutorial (Assembly basics)
 * 
 * Binary Analysis Tools:
 * - Ghidra: https://ghidra-sre.org/
 * - IDA Free: https://hex-rays.com/ida-free/
 * - Binary Ninja: https://binary.ninja/
 * 
 * COMPILATION:
 * g++ -o crackme1 crackme1.cpp -static
 * 
 * VALID SERIAL: CRACKME-12345-EDU
 * FLAG: CTF{BASE1C_R3V3RS1NG}
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/*
 * VALIDATE_SERIAL:
 * This function performs a direct string comparison between the user input
 * and a hardcoded secret string. In assembly, this will compile to a call
 * to strcmp() or a byte-by-byte comparison loop.
 * 
 * ASSEMBLY ANALYSIS TIPS:
 * - Look for strcmp@plt in the PLT (Procedure Linkage Table)
 * - Or look for a comparison loop (cmp/jne instructions)
 * - The secret string will be referenced as an immediate address
 */
int validate_serial(const char* serial) {
    // The "secret" serial is stored in the binary's .rodata section
    // Use `strings crackme1` to see it immediately
    // Or use `objdump -s -j .rodata crackme1` to see the raw bytes
    const char* secret = "CRACKME-12345-EDU";
    
    // strcmp returns 0 if strings are equal
    // In assembly: call strcmp ; test eax, eax ; jne/je
    return strcmp(serial, secret) == 0;
}

int main(int argc, char* argv[]) {
    // Print banner - these strings are also visible with `strings`
    printf("=== Crackme Level 1: Beginner ===\n");
    printf("Find the correct serial key!\n\n");
    
    // Argument check
    // In C: argc is the argument count, argv is the argument vector
    // argv[0] = program name, argv[1] = first argument (serial)
    if (argc != 2) {
        printf("Usage: %s <serial_key>\n", argv[0]);
        return 1;  // Return error code
    }
    
    const char* input = argv[1];  // Get the serial from command line
    
    // Validation with clear success/failure paths
    // In assembly, look for the branch after the comparison
    if (validate_serial(input)) {
        // Success path - look for the flag string in .rodata
        printf("[SUCCESS] Correct serial!\n");
        printf("Flag: CTF{BASE1C_R3V3RS1NG}\n");
        return 0;  // Success exit code
    } else {
        // Failure path
        printf("[FAILED] Invalid serial.\n");
        printf("Hint: The serial is hardcoded in the binary. ");
        printf("Try using strings command or a hex editor.\n");
        return 1;  // Error exit code
    }
}

/*
 * WALKTHROUGH:
 * 
 * Method 1 - Using 'strings':
 *   $ strings crackme1 | grep -i crack
 *   Output: CRACKME-12345-EDU
 *   
 * Method 2 - Using objdump:
 *   $ objdump -s -j .rodata crackme1
 *   Look for the secret string in the hex dump
 *   
 * Method 3 - Using Ghidra/IDA:
 *   1. Open crackme1 in the tool
 *   2. Look at the main() function
 *   3. Find the validate_serial() call
 *   4. See the string reference to "CRACKME-12345-EDU"
 *   
 * Method 4 - Using ltrace:
 *   $ ltrace ./crackme1 test
 *   This shows library calls including strcmp with the secret!
 * 
 * WHAT YOU LEARNED:
 * - Hardcoded secrets are easily extractable
 * - The 'strings' command is your friend for initial reconnaissance
 * - All literal strings in C are stored in .rodata (read-only data)
 * - strcmp() is the standard C library function for string comparison
 * 
 * NEXT LEVEL:
 * - Crackme 2 introduces mathematical constraints (no hardcoded serial)
 * - You'll need to use a debugger to analyze the validation logic
 */