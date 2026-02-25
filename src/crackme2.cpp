/*
 * CRACKME LEVEL 2: INTERMEDIATE
 * =============================
 * 
 * DESCRIPTION:
 * This crackme introduces mathematical validation constraints instead of
 * hardcoded strings. Requires dynamic analysis with a debugger to understand
 * the validation logic.
 * 
 * LEARNING OBJECTIVES:
 * - Dynamic analysis with GDB/LLDB/x64dbg
 * - Understanding math operations in assembly
 * - Constraint solving
 * - Identifying validation patterns
 * 
 * TECHNIQUES NEEDED:
 * 1. Dynamic Analysis: Use a debugger to trace execution
 * 2. Breakpoint Setting: Set breakpoints on key comparison instructions
 * 3. Register Inspection: Watch register values during validation
 * 4. Constraint Solving: Figure out what inputs satisfy all checks
 * 
 * TOOLS REQUIRED:
 * - GDB (GNU Debugger) or LLDB
 * - x64dbg (Windows) or edb (Linux)
 * - Python (for solving constraints)
 * 
 * LEARNING RESOURCES:
 * 
 * GDB Basics:
 * - https://sourceware.org/gdb/current/onlinedocs/gdb.html
 * - `gdb -q ./crackme2` then `break main`, `run`, `step`, `print`
 * - GDB Cheat Sheet: https://darkdust.net/files/GDB%20Cheat%20Sheet.pdf
 * 
 * Dynamic Analysis:
 * - https://www.youtube.com/watch?v=H1Wp4qHhQjE (LiveOverflow GDB tutorial)
 * - https://www.cheat-sheets.org/saved-copy/gdb-cheat-sheet.pdf
 * 
 * Assembly Math Operations:
 * - ADD, SUB, MUL, DIV, XOR instructions
 * - https://www.cs.virginia.edu/~evans/cs216/guides/x86-asm.html
 * 
 * Constraint Solving:
 * - Z3 Theorem Prover: https://github.com/Z3Prover/z3
 * - https://ericpony.github.io/z3py-tutorial/guide-examples.htm
 * 
 * Reverse Engineering Tools:
 * - x64dbg: https://x64dbg.com/
 * - EDB Debugger: https://github.com/eteran/edb-debugger
 * 
 * COMPILATION:
 * g++ -o crackme2 crackme2.cpp -static
 * 
 * VALID SERIAL: FFFF-1111-ABCD-0000
 * FLAG: CTF{M4TH_M4G1C_R3V3RS1NG}
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/*
 * VALIDATE_SERIAL:
 * Four-layer mathematical validation:
 * 1. Length and format check (dashes at positions 4, 9, 14)
 * 2. Sum constraint: first 4 chars must sum to 280
 * 3. Product constraint: chars 5-8 must have c5*c6 == c7*c8
 * 4. Order constraint: chars 10-13 must be ascending
 * 5. XOR constraint: chars 15-18 must XOR to 0
 * 
 * DEBUGGING STRATEGY:
 * 1. Set breakpoint at validate_serial
 * 2. Step through each check
 * 3. Observe the comparisons (cmp instructions in assembly)
 * 4. Note what values cause success vs failure
 * 
 * ASSEMBLY INDICATORS:
 * - strlen() call at start
 * - Multiple cmp instructions for format validation
 * - add instructions accumulating sum1
 * - imul for product calculations
 * - xor instruction for checksum
 */
int validate_serial(const char* serial) {
    // Layer 1: Format validation
    // In GDB: break validate_serial, then 'x/s $rdi' to see input
    if (strlen(serial) != 19) return 0;
    if (serial[4] != '-' || serial[9] != '-' || serial[14] != '-') return 0;
    
    // Layer 2: Sum constraint
    // In assembly: movzx to load bytes, add to accumulate
    // Valid: 'F' (70) + 'F' (70) + 'F' (70) + 'F' (70) = 280
    int sum1 = serial[0] + serial[1] + serial[2] + serial[3];
    if (sum1 != 280) return 0;
    
    // Layer 3: Product constraint
    // In assembly: imul for multiplication
    // Valid: '1' (49) * '1' (49) = 2401, 'A' (65) * 'B' (66) = 4290
    // Actually: '1' (49) * '1' (49) = 2401, '1' (49) * '1' (49) = 2401
    int prod1 = serial[5] * serial[6];
    int prod2 = serial[7] * serial[8];
    if (prod1 != prod2) return 0;
    
    // Layer 4: Ascending order constraint
    // In assembly: cmp followed by jge (jump if greater/equal)
    // Valid: 'A' (65) < 'B' (66) < 'C' (67) < 'D' (68)
    if (serial[10] >= serial[11] || serial[11] >= serial[12] || serial[12] >= serial[13]) return 0;
    
    // Layer 5: XOR constraint
    // In assembly: xor instruction
    // Valid: '0' (48) ^ '0' (48) ^ '0' (48) ^ '0' (48) = 0
    int xor_result = serial[15] ^ serial[16] ^ serial[17] ^ serial[18];
    if (xor_result != 0) return 0;
    
    return 1;
}

int main(int argc, char* argv[]) {
    printf("=== Crackme Level 2: Intermediate ===\n");
    printf("Find the correct serial key!\n");
    printf("Format: XXXX-XXXX-XXXX-XXXX\n\n");
    
    if (argc != 2) {
        printf("Usage: %s <serial_key>\n", argv[0]);
        printf("Example: 1234-5678-9012-3456\n");
        return 1;
    }
    
    const char* input = argv[1];
    
    if (validate_serial(input)) {
        printf("[SUCCESS] Correct serial!\n");
        printf("Flag: CTF{M4TH_M4G1C_R3V3RS1NG}\n");
        return 0;
    } else {
        printf("[FAILED] Invalid serial.\n");
        printf("Hints:\n");
        printf("1. Use a debugger to step through the validation\n");
        printf("2. Look for comparisons and math operations\n");
        printf("3. Serial follows pattern: XXXX-XXXX-XXXX-XXXX\n");
        return 1;
    }
}

/*
 * WALKTHROUGH:
 * 
 * Method 1 - GDB Analysis:
 *   $ gdb -q ./crackme2
 *   (gdb) break validate_serial
 *   (gdb) run FFFF-1111-ABCD-0000
 *   (gdb) step        # Step through each instruction
 *   (gdb) info reg    # Check register values
 *   (gdb) print sum1  # Check local variable values
 * 
 * Method 2 - Constraint Solving with Python:
 *   # Layer 2: a + b + c + d == 280
 *   # Layer 3: e * f == g * h
 *   # Layer 4: i < j < k < l (strictly ascending)
 *   # Layer 5: m ^ n ^ o ^ p == 0
 *   
 *   # One valid solution:
 *   # FFFF-1111-ABCD-0000
 *   # 70+70+70+70=280 ✓
 *   # 49*49 == 49*49 ✓
 *   # 65<66<67<68 ✓
 *   # 48^48^48^48=0 ✓
 * 
 * Method 3 - Assembly Analysis:
 *   $ objdump -d crackme2 | less
 *   Look for:
 *   - strlen@plt call
 *   - cmp $0x13,%rax (compare length to 19)
 *   - cmpb $0x2d,0x4(%rdi) (check dash at position 4)
 *   - add, imul, xor instructions in validate_serial
 * 
 * WHAT YOU LEARNED:
 * - How to set breakpoints in GDB
 * - How to step through code execution
 * - How to inspect variables and registers
 * - Common validation patterns in software licensing
 * - How mathematical constraints work in assembly
 * 
 * NEXT LEVEL:
 * - Crackme 3 introduces anti-debugging with ptrace
 * - You'll need to bypass debugger detection
 */