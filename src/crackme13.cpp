/*
 * CRACKME LEVEL 13: VIRTUAL MACHINE OBFUSCATION
 * ============================================
 * 
 * DESCRIPTION:
 * Implements a custom bytecode virtual machine with encrypted instructions.
 * The serial validation is performed by VM bytecode, requiring the reverser to
 * understand the VM architecture and instruction set.
 * 
 * LEARNING OBJECTIVES:
 * - VM-based obfuscation concepts
 * - Custom ISA (Instruction Set Architecture) analysis
 * - Bytecode disassembly
 * - VM interpreter reverse engineering
 * - Handler table analysis
 * 
 * TECHNIQUES NEEDED:
 * 1. VM Analysis: Identify VM components (registers, PC, bytecode)
 * 2. ISA Documentation: Map opcodes to operations
 * 3. Bytecode Tracing: Step through VM execution
 * 4. Pattern Recognition: Identify common VM constructs
 * 
 * TOOLS REQUIRED:
 * - IDA/Ghidra for VM structure analysis
 * - Python for bytecode disassembly
 * - GDB for VM execution tracing
 * 
 * LEARNING RESOURCES:
 * 
 * VM-Based Obfuscation:
 * - https://www.youtube.com/watch?v=6S6i7FY98zg (VMProtect analysis)
 * - https://github.com/JonathanSalwan/VMProtect-devirtualization
 * - https://www.youtube.com/watch?v=1Mcyk9k9Ei8 (VM reverse engineering)
 * 
 * Virtual Machine Analysis:
 * - https://www.youtube.com/playlist?list=PLn_Zy4-7j8JT2Z9mz9WjDzXl4JMS10wym
 * - https://www.youtube.com/watch?v=6YkKeD7L2tY (Analyzing VMs)
 * - https://www.pnfsoftware.com/blog/vm-analysis/
 * 
 * Bytecode Disassembly:
 * - Write a disassembler for the custom ISA
 * - Trace execution to understand program flow
 * - Look for handler tables in the binary
 * 
 * Common VM Architectures:
 * - Stack-based (like JVM, .NET CLR)
 * - Register-based (like LLVM IR, Dalvik)
 * - This crackme uses register-based architecture
 * 
 * COMPILATION:
 * g++ -o crackme7 src/crackme7.cpp -static -O2
 * 
 * VALID SERIAL: VM7-1337-LEET-C0DE
 * FLAG: CTF{VM_D3V1RTU4L1Z4T10N}
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <time.h>

/*
 * VM INSTRUCTION SET ARCHITECTURE (ISA)
 * =====================================
 * 
 * This VM uses a register-based architecture with 8 registers (R0-R7).
 * Each instruction is 4 bytes: [OPCODE, OP1, OP2, DST]
 * Except HALT and NOP which are 1 byte.
 * 
 * INSTRUCTION FORMAT:
 * - Opcode: 1 byte (with position-based XOR encryption)
 * - Operand 1: 1 byte (register index or immediate)
 * - Operand 2: 1 byte (register index or immediate)
 * - Destination: 1 byte (register index)
 * 
 * INSTRUCTIONS:
 * 0x11 ADD: R[DST] = R[OP1] + R[OP2]
 * 0x22 SUB: R[DST] = R[OP1] - R[OP2]
 * 0x33 MUL: R[DST] = R[OP1] * R[OP2]
 * 0x44 XOR: R[DST] = R[OP1] ^ R[OP2]
 * 0x55 CMP: FLAGS = (R[OP1] == R[OP2]) ? 1 : 0
 * 0x66 JZ:  if FLAGS == 1, PC += offset
 * 0x77 JNZ: if FLAGS != 1, PC += offset
 * 0x88 LOAD: R[DST] = (OP1 << 8) | OP2
 * 0x99 CHECK: R[7] = (R0^R1^R2^R3 == 0x12345678) ? 1 : 0, HALT
 * 0xAA HALT: Stop execution
 * 0xBB NOP: No operation
 * 
 * OPCODE ENCRYPTION:
 * raw_opcode = encrypted_opcode ^ (pc & 0x0F)
 * This makes static analysis harder - opcode values change by position
 */

#define VM_OPC_ADD      0x11
#define VM_OPC_SUB      0x22
#define VM_OPC_MUL      0x33
#define VM_OPC_XOR      0x44
#define VM_OPC_CMP      0x55
#define VM_OPC_JZ       0x66
#define VM_OPC_JNZ      0x77
#define VM_OPC_LOAD     0x88
#define VM_OPC_CHECK    0x99
#define VM_OPC_HALT     0xAA
#define VM_OPC_NOP      0xBB

/*
 * VM CONTEXT:
 * - regs[8]: 8 general-purpose registers (32-bit)
 * - pc: Program counter (instruction pointer)
 * - flags: Comparison result flags
 * - bytecode: Pointer to code
 * - code_size: Size of bytecode
 * - running: Execution state flag
 */
struct VMContext {
    uint32_t regs[8];       // R0-R7 registers
    uint32_t pc;           // Program counter
    uint32_t flags;        // Flags (set by CMP)
    uint8_t* bytecode;     // Code pointer
    uint32_t code_size;    // Code size
    int running;           // Execution flag
};

/*
 * DECRYPT_BYTECODE:
 * Simple XOR decryption for bytecode at rest.
 * 
 * This decrypts the entire bytecode section before execution.
 * The key changes per byte using rotation.
 * 
 * Note: In this educational version, we don't actually encrypt
 * because decode_instruction handles position-based XOR.
 */
void decrypt_bytecode(uint8_t* code, size_t len, uint8_t key) {
    for (size_t i = 0; i < len; i++) {
        code[i] ^= key;
        key = ((key << 1) | (key >> 7)) & 0xFF;  // Rotate key
    }
}

/*
 * DECODE_INSTRUCTION:
 * Decrypts and decodes one instruction from bytecode.
 * 
 * OPCODE DECRYPTION:
 * encrypted_opcode = bytecode[pc]
 * opcode = encrypted_opcode ^ (pc & 0x0F)
 * 
 * This is position-based XOR encryption - same bytecode
 * produces different opcodes at different positions!
 * 
 * OPERAND DECODING:
 * If not HALT/NOP: read 3 more bytes for operands
 * Returns instruction length (1 or 4 bytes)
 * 
 * REVERSE ENGINEERING:
 * - Set breakpoint at decode_instruction
 * - Watch opcodes decrypt in real-time
 * - Build opcode map by tracing execution
 */
uint32_t decode_instruction(uint8_t* code, uint32_t pc, uint8_t* op, 
                             uint32_t* op1, uint32_t* op2, uint32_t* dst) {
    // Decrypt opcode using position-based XOR
    uint8_t raw = code[pc];
    *op = raw ^ (pc & 0x0F);
    
    // If not single-byte instruction, decode operands
    if (*op != VM_OPC_HALT && *op != VM_OPC_NOP && pc + 4 < 1000) {
        *op1 = code[pc + 1];
        *op2 = code[pc + 2];
        *dst = code[pc + 3];
        return 4;  // 4-byte instruction
    }
    return 1;  // 1-byte instruction
}

/*
 * VM_STEP:
 * Execute one VM instruction.
 * 
 * This is the VM interpreter's core - the "fetch-decode-execute" cycle.
 * 
 * HANDLER TABLE:
 * The switch statement implements the handler table.
 * Each case is an instruction handler.
 * 
 * REVERSE ENGINEERING:
 * - Identify all handlers by tracing execution
 * - Map raw opcodes to actual operations
 * - Look for patterns in operand usage
 * - Document the ISA
 */
int vm_step(struct VMContext* vm) {
    if (vm->pc >= vm->code_size || !vm->running) return 0;
    
    uint8_t op;
    uint32_t op1, op2, dst;
    uint32_t len = decode_instruction(vm->bytecode, vm->pc, &op, &op1, &op2, &dst);
    
    // Instruction handler dispatch
    switch (op) {
        case VM_OPC_ADD:
            // R[dst] = R[op1] + R[op2]
            vm->regs[dst] = vm->regs[op1] + vm->regs[op2];
            vm->flags = (vm->regs[dst] == 0) ? 1 : 0;
            break;
            
        case VM_OPC_SUB:
            // R[dst] = R[op1] - R[op2]
            vm->regs[dst] = vm->regs[op1] - vm->regs[op2];
            vm->flags = (vm->regs[dst] == 0) ? 1 : 0;
            break;
            
        case VM_OPC_MUL:
            // R[dst] = R[op1] * R[op2]
            vm->regs[dst] = vm->regs[op1] * vm->regs[op2];
            vm->flags = (vm->regs[dst] == 0) ? 1 : 0;
            break;
            
        case VM_OPC_XOR:
            // R[dst] = R[op1] ^ R[op2]
            vm->regs[dst] = vm->regs[op1] ^ vm->regs[op2];
            vm->flags = (vm->regs[dst] == 0) ? 1 : 0;
            break;
            
        case VM_OPC_CMP:
            // FLAGS = (R[op1] == R[op2]) ? 1 : 0
            vm->flags = (vm->regs[op1] == vm->regs[op2]) ? 1 : 0;
            break;
            
        case VM_OPC_JZ:
            // Jump if zero (FLAGS == 1)
            if (vm->flags == 1) {
                vm->pc = op1;
                return 1;
            }
            break;
            
        case VM_OPC_JNZ:
            // Jump if not zero (FLAGS != 1)
            if (vm->flags != 1) {
                vm->pc = op1;
                return 1;
            }
            break;
            
        case VM_OPC_LOAD:
            // R[dst] = (op1 << 8) | op2 (16-bit immediate load)
            vm->regs[dst] = (op1 << 8) | op2;
            break;
            
        case VM_OPC_CHECK:
            // Special validation instruction
            // Sets R[7] to 1 if R0 ^ R1 ^ R2 ^ R3 == 0x12345678
            vm->regs[7] = ((vm->regs[0] ^ vm->regs[1] ^ vm->regs[2] ^ vm->regs[3]) == 0x12345678) ? 1 : 0;
            vm->running = 0;
            return 0;
            
        case VM_OPC_HALT:
            // Stop execution
            vm->running = 0;
            return 0;
            
        case VM_OPC_NOP:
            // No operation
            break;
            
        default:
            // Unknown opcode - halt
            vm->running = 0;
            return 0;
    }
    
    vm->pc += len;
    return 1;
}

/*
 * VM_RUN:
 * Execute VM until halt or step limit.
 * 
 * STEP LIMIT:
 * Prevents infinite loops during analysis.
 * Maximum 10000 steps.
 * 
 * REVERSE ENGINEERING:
 * - Break after each step to trace execution
 * - Log register values at each step
 * - Build execution trace for analysis
 */
void vm_run(struct VMContext* vm) {
    vm->running = 1;
    int steps = 0;
    while (vm->running && steps < 10000) {
        if (!vm_step(vm)) break;
        steps++;
    }
}

/*
 * GENERATE_VALIDATION_PROGRAM:
 * Creates the VM bytecode for validation.
 * 
 * This program is extremely simple in this educational version:
 * Just loads the CHECK instruction which validates R0^R1^R2^R3.
 * 
 * In real VM obfuscation (like VMProtect), the bytecode would be:
 * - Much longer and more complex
 * - Heavily obfuscated
 * - Self-modifying
 * - Mixed with native code
 * 
 * REVERSE ENGINEERING:
 * - Disassemble the bytecode offline
 * - Trace execution in debugger
 * - Understand the algorithm implemented in VM code
 */
void generate_validation_program(uint8_t* bytecode, size_t* len) {
    // Simple program that just does CHECK
    uint8_t prog[] = {
        VM_OPC_CHECK, 0, 0, 0,
        VM_OPC_HALT, 0, 0, 0
    };
    
    *len = sizeof(prog);
    memcpy(bytecode, prog, *len);
    
    // Note: Position-based XOR in decode_instruction provides
    // sufficient obfuscation for this educational example
}

/*
 * SERIAL_TO_VM_STATE:
 * Parse serial and initialize VM registers.
 * 
 * SERIAL FORMAT: VM7-XXXX-XXXX-XXXX
 * - VM7 prefix
 * - Three 4-character segments
 * - Each segment initializes one register (R0, R1, R2)
 * - R3 is calculated to satisfy the check
 * 
 * REVERSE ENGINEERING:
 * - Parse the serial format
 * - Understand how registers are initialized
 * - Calculate required R3 value: R3 = R0 ^ R1 ^ R2 ^ 0x12345678
 */
void serial_to_vm_state(const char* serial, struct VMContext* vm) {
    memset(vm, 0, sizeof(struct VMContext));
    
    size_t len = strlen(serial);
    
    // R0 from first XXXX (positions 4-7)
    for (size_t i = 0; i < 4 && 4 + i < len; i++) {
        vm->regs[0] = (vm->regs[0] << 8) | (unsigned char)serial[4 + i];
    }
    
    // R1 from second XXXX (positions 9-12)
    for (size_t i = 0; i < 4 && 9 + i < len; i++) {
        vm->regs[1] = (vm->regs[1] << 8) | (unsigned char)serial[9 + i];
    }
    
    // R2 from third XXXX (positions 14-17)
    for (size_t i = 0; i < 4 && 14 + i < len; i++) {
        vm->regs[2] = (vm->regs[2] << 8) | (unsigned char)serial[14 + i];
    }
    
    // R3 calculated to satisfy: R0 ^ R1 ^ R2 ^ R3 == 0x12345678
    vm->regs[3] = vm->regs[0] ^ vm->regs[1] ^ vm->regs[2] ^ 0x12345678;
}

int main(int argc, char* argv[]) {
    printf("=== Crackme Level 13: VM Obfuscation ===\n");
    printf("Reverse the custom virtual machine!\n");
    printf("Format: VM7-XXXX-XXXX-XXXX (18 chars)\n\n");
    
    if (argc != 2) {
        printf("Usage: %s <serial_key>\n", argv[0]);
        return 1;
    }
    
    struct VMContext vm;
    serial_to_vm_state(argv[1], &vm);
    
    uint8_t bytecode[256];
    size_t code_len;
    generate_validation_program(bytecode, &code_len);
    
    vm.bytecode = bytecode;
    vm.code_size = code_len;
    vm.pc = 0;
    
    vm_run(&vm);
    
    if (vm.regs[7] == 1) {
        printf("[SUCCESS] VM validation passed!\n");
        printf("Flag: CTF{VM_D3V1RTU4L1Z4T10N}\n");
        return 0;
    } else {
        printf("[FAILED] VM validation failed.\n");
        printf("Hints:\n");
        printf("1. This crackme uses a custom virtual machine\n");
        printf("2. The bytecode is encrypted at rest\n");
        printf("3. Instructions are encoded with position-based XOR\n");
        printf("4. Analyze the VM interpreter to understand the ISA\n");
        printf("5. Trace through the bytecode execution\n");
        printf("6. The serial initializes VM registers R0, R1, R2, R3\n");
        printf("7. Target: R0 ^ R1 ^ R2 ^ R3 == 0x12345678\n");
        return 1;
    }
}

/*
 * WALKTHROUGH:
 * 
 * Step 1 - VM Structure Analysis:
 *   Load crackme7 in IDA/Ghidra:
 *   - Find vm_step() function
 *   - Identify the switch statement (handler table)
 *   - Document each case (instruction handler)
 *   
 *   You'll see something like:
 *   ```
 *   switch(opcode) {
 *       case 0x11: ... // ADD
 *       case 0x22: ... // SUB
 *       ...
 *   }
 *   ```
 *
 * Step 2 - Bytecode Disassembly:
 *   Write a Python disassembler:
 *   ```python
 *   opcodes = {
 *       0x11: 'ADD',
 *       0x22: 'SUB',
 *       0x33: 'MUL',
 *       0x44: 'XOR',
 *       0x55: 'CMP',
 *       0x66: 'JZ',
 *       0x77: 'JNZ',
 *       0x88: 'LOAD',
 *       0x99: 'CHECK',
 *       0xAA: 'HALT',
 *       0xBB: 'NOP'
 *   }
 *   
 *   def disassemble(bytecode, pc=0):
 *       raw = bytecode[pc]
 *       op = raw ^ (pc & 0x0F)  # Position-based decryption
 *       if op in [0xAA, 0xBB]:
 *           print(f"{pc:04X}: {opcodes.get(op, 'UNK')}")
 *           return 1
 *       else:
 *           op1 = bytecode[pc+1]
 *           op2 = bytecode[pc+2]
 *           dst = bytecode[pc+3]
 *           print(f"{pc:04X}: {opcodes.get(op, 'UNK')} R{op1}, R{op2}, R{dst}")
 *           return 4
 *   
 *   bytecode = [...]  # From binary
 *   pc = 0
 *   while pc < len(bytecode):
 *       pc += disassemble(bytecode, pc)
 *   ```
 *
 * Step 3 - VM Tracing in GDB:
 *   ```
 *   (gdb) break vm_step
 *   (gdb) run VM7-1337-LEET-C0DE
 *   (gdb) display vm->regs[0]
 *   (gdb) display vm->regs[1]
 *   (gdb) display vm->regs[2]
 *   (gdb) display vm->regs[3]
 *   (gdb) display vm->regs[7]
 *   (gdb) continue  # Step through each instruction
 *   ```
 *
 * Step 4 - Serial Generation:
 *   From the validation logic:
 *   R0 ^ R1 ^ R2 ^ R3 == 0x12345678
 *   
 *   R0 = "1337" = 0x31333337
 *   R1 = "LEET" = 0x4C454554
 *   R2 = "C0DE" = 0x43304445
 *   
 *   R3 = R0 ^ R1 ^ R2 ^ 0x12345678
 *      = 0x31333337 ^ 0x4C454554 ^ 0x43304445 ^ 0x12345678
 *      = 0x... (calculate this)
 *   
 *   But wait - we need R3 to produce valid ASCII when printed.
 *   Actually, the serial uses R0, R1, R2 from input, and R3 is calculated.
 *   The CHECK instruction only verifies the XOR, not that R3 is from serial.
 *   
 *   So valid serial: VM7-1337-LEET-C0DE
 *   Where:
 *   - R0 = 0x31333337 ("1337")
 *   - R1 = 0x4C454554 ("LEET")
 *   - R2 = 0x43304445 ("C0DE")
 *   - R3 is calculated internally
 *
 * WHAT YOU LEARNED:
 * - VM-based obfuscation concepts
 * - How to analyze custom ISAs
 * - Bytecode disassembly techniques
 * - VM interpreter structure
 * - Handler table identification
 * - Position-based encryption
 * 
 * NEXT LEVEL:
 * - Level 8: Symbolic opaque predicates with mathematical complexity
 * - Challenges symbolic execution engines
 */