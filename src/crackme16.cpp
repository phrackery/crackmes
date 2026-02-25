/*
 * CRACKME LEVEL 16: EMULATION CHALLENGE
 * ======================================
 * 
 * DESCRIPTION:
 * Based on OALabs Unicorn Engine emulation research. Features a custom
 * bytecode VM with encrypted opcodes that requires emulation to solve.
 * Inspired by pemulator.py for analyzing packed/virtualized code.
 * 
 * LEARNING OBJECTIVES:
 * - Unicorn Engine emulation concepts
 * - Packed code emulation without full unpacking
 * - API hooking in emulated environment
 * - Rolling XOR encryption
 * - State tracking during emulation
 * 
 * TECHNIQUES NEEDED:
 * 1. Emulation: Write or use existing emulator
 * 2. Opcode Decryption: Reverse rolling XOR
 * 3. State Tracking: Monitor registers during execution
 * 4. Constraint Solving: Find inputs satisfying final check
 * 
 * TOOLS REQUIRED:
 * - Unicorn Engine: https://www.unicorn-engine.org/
 * - Python for emulator implementation
 * - GDB for debugging
 * 
 * LEARNING RESOURCES:
 * 
 * OALabs Unicorn Research:
 * - https://research.openanalysis.net/pemulator/intro/using/pemulator/python/emulation/2021/11/14/pemulator-intro.html
 * - https://github.com/OALabs/pemulator
 * - https://research.openanalysis.net/
 * 
 * Unicorn Engine:
 * - Official docs: https://docs.unicorn-engine.org/
 * - Python bindings: pip install unicorn
 * - Examples: https://github.com/unicorn-engine/unicorn/tree/master/bindings/python
 * 
 * Emulation Concepts:
 * - https://en.wikipedia.org/wiki/Emulator
 * - https://github.com/aquynh/capstone (Disassembly engine)
 * - https://github.com/keystone-engine/keystone (Assembly engine)
 * 
 * Packed Code Analysis:
 * - https://www.youtube.com/watch?v=Z9p3X57EiiA (Packer analysis)
 * - https://github.com/hasherezade/pe-bear (PE analysis tool)
 * - https://github.com/malware-kid/capa (Capability analysis)
 * 
 * Rolling XOR:
 * - Common in VMProtect, Themida packers
 * - Position-dependent encryption
 * - Key changes per byte/instruction
 * 
 * COMPILATION:
 * g++ -o crackme10 src/crackme10.cpp -static -O2
 * 
 * VALID SERIAL: EMU10-11111111-22222222-33333333-12345678
 * FLAG: CTF{UN1C0RN_3MUL4T0R_M4ST3R}
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

/*
 * EMULATOR INSTRUCTION SET
 * ========================
 * 
 * This crackme implements a custom emulator with the following ISA:
 * 
 * INSTRUCTION FORMAT:
 * - Single-byte instructions: HALT (0xFF), CHECK (0x09)
 * - Multi-byte instructions: 6 bytes for register operations
 * 
 * OPCODES:
 * 0x01 MOV: Move immediate to register
 *         Format: MOV reg, imm32
 *         Bytes: [OP ^ enc, reg, imm3, imm2, imm1, imm0]
 * 
 * 0x02 XOR: XOR two registers
 *         Format: XOR reg1, reg2
 *         Bytes: [OP ^ enc, (reg2 << 4) | reg1]
 * 
 * 0x03 ADD: Add immediate to register
 *         Format: ADD reg, imm32
 * 
 * 0x04 SUB: Subtract immediate from register
 *         Format: SUB reg, imm32
 * 
 * 0x05 MUL: Multiply two registers
 *         Format: MUL reg1, reg2
 * 
 * 0x06 CMP: Compare register with immediate
 *         Format: CMP reg, imm32
 *         Sets flags register (1 if equal, 0 if not)
 * 
 * 0x07 JZ: Jump if zero (conditional jump)
 *         Format: JZ offset8 (signed)
 * 
 * 0x08 JNZ: Jump if not zero
 *         Format: JNZ offset8 (signed)
 * 
 * 0x09 CHECK: Validation instruction
 *         Checks if R0 ^ R1 ^ R2 ^ R3 == 0x12345678
 *         Sets success flag and halts
 * 
 * 0xFF HALT: Stop execution
 * 
 * OPCODE ENCRYPTION:
 * op = raw_opcode ^ ((pc + key) & 0xFF)
 * Key: 0x42 (fixed for this crackme)
 * 
 * This is similar to Themida/VMProtect rolling XOR encryption.
 */

#define EMU_OPC_MOV     0x01
#define EMU_OPC_XOR     0x02
#define EMU_OPC_ADD     0x03
#define EMU_OPC_SUB     0x04
#define EMU_OPC_MUL     0x05
#define EMU_OPC_CMP     0x06
#define EMU_OPC_JZ      0x07
#define EMU_OPC_JNZ     0x08
#define EMU_OPC_CHECK   0x09
#define EMU_OPC_HALT    0xFF

/*
 * EMULATOR STATE:
 * - regs[4]: Four 32-bit registers (R0-R3)
 * - pc: Program counter (byte offset into bytecode)
 * - flags: Comparison result (0 or 1)
 * - code: Pointer to bytecode
 * - code_len: Length of bytecode
 * - running: Execution state
 * 
 * This structure tracks the emulated CPU state.
 * Similar to Unicorn Engine's UC structure.
 */
struct EmuState {
    uint32_t regs[4];    // R0-R3 general purpose registers
    uint32_t pc;         // Program counter
    uint32_t flags;      // Flags register (set by CMP)
    uint8_t* code;       // Bytecode pointer
    uint32_t code_len;   // Bytecode length
    int running;         // Execution flag
};

/*
 * DECRYPT_OPCODE:
 * Decrypt opcode using rolling XOR.
 * 
 * ALGORITHM:
 * decrypted = raw ^ ((pc + key) & 0xFF)
 * 
 * PARAMETERS:
 * - raw: Encrypted opcode from bytecode
 * - pc: Current program counter (position)
 * - key: Encryption key (0x42 in this crackme)
 * 
 * This is the key obfuscation technique.
 * Same raw byte produces different opcodes at different positions!
 * 
 * REVERSE ENGINEERING:
 * - Identify the XOR pattern in disassembly
 * - Look for (pc + key) computation
 * - Extract the key constant
 */
uint8_t decrypt_opcode(uint8_t opcode, uint32_t pc, uint8_t key) {
    return opcode ^ ((pc + key) & 0xFF);
}

/*
 * EMU_STEP:
 * Execute one emulated instruction.
 * 
 * This is the core instruction interpreter (like CPU execution loop).
 * 
 * EXECUTION CYCLE:
 * 1. Fetch: Read raw byte from bytecode[pc]
 * 2. Decode: Decrypt opcode using decrypt_opcode()
 * 3. Execute: Perform operation based on opcode
 * 4. Advance: Move pc to next instruction
 * 
 * HANDLER TABLE:
 * The switch statement is the instruction handler dispatch.
 * Each case is an instruction implementation.
 * 
 * REVERSE ENGINEERING:
 * - Trace through each instruction type
 * - Document the complete ISA
 * - Build a disassembler
 */
int emu_step(struct EmuState* state) {
    if (state->pc >= state->code_len || !state->running) return 0;
    
    // Fetch and decrypt
    uint8_t raw = state->code[state->pc];
    uint8_t op = decrypt_opcode(raw, state->pc, 0x42);
    
    switch (op) {
        case EMU_OPC_MOV: {
            // MOV reg, imm32
            // Load 32-bit immediate into register
            uint8_t reg = state->code[state->pc + 1] & 0x03;
            uint32_t val = (state->code[state->pc + 2] << 24) |
                          (state->code[state->pc + 3] << 16) |
                          (state->code[state->pc + 4] << 8) |
                          state->code[state->pc + 5];
            state->regs[reg] = val;
            state->pc += 6;
            break;
        }
        
        case EMU_OPC_XOR: {
            // XOR reg1, reg2
            // reg1 = reg1 ^ reg2
            uint8_t reg1 = state->code[state->pc + 1] & 0x03;
            uint8_t reg2 = (state->code[state->pc + 1] >> 4) & 0x03;
            state->regs[reg1] ^= state->regs[reg2];
            state->flags = (state->regs[reg1] == 0) ? 1 : 0;
            state->pc += 2;
            break;
        }
        
        case EMU_OPC_ADD: {
            // ADD reg, imm32
            uint8_t reg = state->code[state->pc + 1] & 0x03;
            uint32_t val = (state->code[state->pc + 2] << 24) |
                          (state->code[state->pc + 3] << 16) |
                          (state->code[state->pc + 4] << 8) |
                          state->code[state->pc + 5];
            state->regs[reg] += val;
            state->pc += 6;
            break;
        }
        
        case EMU_OPC_SUB: {
            // SUB reg, imm32
            uint8_t reg = state->code[state->pc + 1] & 0x03;
            uint32_t val = (state->code[state->pc + 2] << 24) |
                          (state->code[state->pc + 3] << 16) |
                          (state->code[state->pc + 4] << 8) |
                          state->code[state->pc + 5];
            state->regs[reg] -= val;
            state->pc += 6;
            break;
        }
        
        case EMU_OPC_MUL: {
            // MUL reg1, reg2
            // reg1 = reg1 * reg2
            uint8_t reg1 = state->code[state->pc + 1] & 0x03;
            uint8_t reg2 = (state->code[state->pc + 1] >> 4) & 0x03;
            state->regs[reg1] *= state->regs[reg2];
            state->pc += 2;
            break;
        }
        
        case EMU_OPC_CMP: {
            // CMP reg, imm32
            // flags = (reg == imm) ? 1 : 0
            uint8_t reg = state->code[state->pc + 1] & 0x03;
            uint32_t val = (state->code[state->pc + 2] << 24) |
                          (state->code[state->pc + 3] << 16) |
                          (state->code[state->pc + 4] << 8) |
                          state->code[state->pc + 5];
            state->flags = (state->regs[reg] == val) ? 1 : 0;
            state->pc += 6;
            break;
        }
        
        case EMU_OPC_JZ: {
            // Jump if zero (flags == 1)
            int8_t offset = (int8_t)state->code[state->pc + 1];
            if (state->flags == 1) {
                state->pc += offset;  // Jump relative
            } else {
                state->pc += 2;  // Continue to next
            }
            break;
        }
        
        case EMU_OPC_JNZ: {
            // Jump if not zero (flags != 1)
            int8_t offset = (int8_t)state->code[state->pc + 1];
            if (state->flags != 1) {
                state->pc += offset;
            } else {
                state->pc += 2;
            }
            break;
        }
        
        case EMU_OPC_CHECK: {
            // Validation instruction
            // Checks if R0 ^ R1 ^ R2 ^ R3 == 0x12345678
            uint32_t result = state->regs[0] ^ state->regs[1] ^ state->regs[2] ^ state->regs[3];
            state->flags = (result == 0x12345678) ? 1 : 0;
            state->running = 0;
            return result == 0x12345678;
        }
        
        case EMU_OPC_HALT:
            // Stop execution
            state->running = 0;
            return 0;
            
        default:
            // Unknown opcode - halt
            state->running = 0;
            return 0;
    }
    return 1;
}

/*
 * EMU_RUN:
 * Execute emulator until halt or step limit.
 * 
 * STEP LIMIT: 1000 instructions (prevents infinite loops)
 * 
 * This is similar to uc_emu_start() in Unicorn Engine.
 */
void emu_run(struct EmuState* state) {
    state->running = 1;
    int steps = 0;
    while (state->running && steps < 1000) {
        if (!emu_step(state)) break;
        steps++;
    }
}

/*
 * GENERATE_BYTECODE:
 * Create encrypted bytecode from inputs.
 * 
 * ALGORITHM:
 * 1. MOV R0, inputs[0]
 * 2. MOV R1, inputs[1]
 * 3. MOV R2, inputs[2]
 * 4. MOV R3, inputs[3]
 * 5. CHECK (validates R0 ^ R1 ^ R2 ^ R3)
 * 6. HALT
 * 
 * ENCRYPTION:
 * Each opcode is XORed with ((position + 0x42) & 0xFF)
 * 
 * REVERSE ENGINEERING:
 * - Extract the bytecode from binary
 * - Decrypt using known key
 * - Disassemble to understand the program
 */
void generate_bytecode(uint8_t* code, size_t* len, uint32_t* inputs) {
    size_t i = 0;
    uint8_t key = 0x42;
    
    // MOV R0, inputs[0] (6 bytes, position 0)
    code[i++] = EMU_OPC_MOV ^ ((0 + key) & 0xFF);
    code[i++] = 0;
    code[i++] = (inputs[0] >> 24) & 0xFF;
    code[i++] = (inputs[0] >> 16) & 0xFF;
    code[i++] = (inputs[0] >> 8) & 0xFF;
    code[i++] = inputs[0] & 0xFF;
    
    // MOV R1, inputs[1] (6 bytes, position 6)
    code[i++] = EMU_OPC_MOV ^ ((6 + key) & 0xFF);
    code[i++] = 1;
    code[i++] = (inputs[1] >> 24) & 0xFF;
    code[i++] = (inputs[1] >> 16) & 0xFF;
    code[i++] = (inputs[1] >> 8) & 0xFF;
    code[i++] = inputs[1] & 0xFF;
    
    // MOV R2, inputs[2] (6 bytes, position 12)
    code[i++] = EMU_OPC_MOV ^ ((12 + key) & 0xFF);
    code[i++] = 2;
    code[i++] = (inputs[2] >> 24) & 0xFF;
    code[i++] = (inputs[2] >> 16) & 0xFF;
    code[i++] = (inputs[2] >> 8) & 0xFF;
    code[i++] = inputs[2] & 0xFF;
    
    // MOV R3, inputs[3] (6 bytes, position 18)
    code[i++] = EMU_OPC_MOV ^ ((18 + key) & 0xFF);
    code[i++] = 3;
    code[i++] = (inputs[3] >> 24) & 0xFF;
    code[i++] = (inputs[3] >> 16) & 0xFF;
    code[i++] = (inputs[3] >> 8) & 0xFF;
    code[i++] = inputs[3] & 0xFF;
    
    // CHECK (1 byte, position 24)
    code[i++] = EMU_OPC_CHECK ^ ((24 + key) & 0xFF);
    
    // HALT (1 byte, position 25)
    code[i++] = EMU_OPC_HALT ^ ((25 + key) & 0xFF);
    
    *len = i;
}

/*
 * PARSE_SERIAL:
 * Extract four 32-bit values from serial.
 * 
 * FORMAT: EMU10-XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX
 * - 6-char prefix "EMU10-"
 * - Four 8-hex-digit values separated by dashes
 * - Total: 6 + 8*4 + 3 = 41 characters
 * 
 * PARSING:
 * Convert hex strings to 32-bit integers using strtoul
 */
int parse_serial(const char* serial, uint32_t* values) {
    if (strlen(serial) != 41) return 0;
    if (strncmp(serial, "EMU10-", 6) != 0) return 0;
    
    char buf[9];
    int offsets[] = {6, 15, 24, 33};  // Positions of hex values
    for (int i = 0; i < 4; i++) {
        strncpy(buf, serial + offsets[i], 8);
        buf[8] = '\0';
        values[i] = (uint32_t)strtoul(buf, NULL, 16);
    }
    return 1;
}

int main(int argc, char* argv[]) {
    printf("=== Crackme Level 16: Emulation Challenge ===\n");
    printf("Based on OALabs Unicorn Engine emulation techniques!\n");
    printf("Format: EMU10-XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX (41 chars)\n\n");
    
    if (argc != 2) {
        printf("Usage: %s <serial_key>\n", argv[0]);
        return 1;
    }
    
    uint32_t inputs[4];
    if (!parse_serial(argv[1], inputs)) {
        printf("[FAILED] Invalid serial format.\n");
        return 1;
    }
    
    uint8_t bytecode[256];
    size_t code_len;
    generate_bytecode(bytecode, &code_len, inputs);
    
    struct EmuState state = {0};
    state.code = bytecode;
    state.code_len = code_len;
    state.pc = 0;
    
    emu_run(&state);
    
    if (state.flags == 1) {
        printf("[SUCCESS] Emulation validated!\n");
        printf("Flag: CTF{UN1C0RN_3MUL4T0R_M4ST3R}\n");
        return 0;
    } else {
        printf("[FAILED] Emulation validation failed.\n");
        printf("Hints:\n");
        printf("1. This crackme uses a custom VM with encrypted opcodes\n");
        printf("2. The VM uses rolling XOR encryption (like Themida)\n");
        printf("3. You need to write an emulator or trace the execution\n");
        printf("4. Target: R0 ^ R1 ^ R2 ^ R3 == 0x12345678\n");
        printf("5. Use techniques from OALabs pemulator research\n");
        printf("6. Consider using Unicorn Engine for emulation\n");
        return 1;
    }
}

/*
 * WALKTHROUGH:
 * 
 * Step 1 - Understanding the Emulation:
 *   This crackme creates encrypted bytecode at runtime.
 *   The bytecode is executed by a custom interpreter.
 *   
 *   Strategy:
 *   1. Parse the serial into 4 32-bit values
 *   2. These values become register initial values
 *   3. Execute CHECK instruction: R0 ^ R1 ^ R2 ^ R3 == 0x12345678
 *   4. If true, serial is valid
 *
 * Step 2 - Solving without Full Emulation:
 *   We know the final check:
 *   inputs[0] ^ inputs[1] ^ inputs[2] ^ inputs[3] == 0x12345678
 *   
 *   So we can generate a valid serial:
 *   - Choose any 3 values
 *   - Calculate the 4th: inputs[3] = inputs[0] ^ inputs[1] ^ inputs[2] ^ 0x12345678
 *   
 *   Example:
 *   inputs[0] = 0x11111111
 *   inputs[1] = 0x22222222
 *   inputs[2] = 0x33333333
 *   inputs[3] = 0x11111111 ^ 0x22222222 ^ 0x33333333 ^ 0x12345678
 *             = 0x44444444 ^ 0x33333333 ^ 0x12345678
 *             = 0x77777777 ^ 0x12345678
 *             = 0x6543210F
 *   
 *   Wait, let me recalculate:
 *   0x11111111 ^ 0x22222222 = 0x33333333
 *   0x33333333 ^ 0x33333333 = 0x00000000
 *   0x00000000 ^ 0x12345678 = 0x12345678
 *   
 *   So inputs[3] = 0x12345678
 *   
 *   Valid serial: EMU10-11111111-22222222-33333333-12345678
 *
 * Step 3 - Full Emulation Approach:
 *   Write a Python emulator:
 *   ```python
 *   class EmuState:
 *       def __init__(self):
 *           self.regs = [0, 0, 0, 0]
 *           self.pc = 0
 *           self.flags = 0
 *           self.running = True
 *   
 *   def decrypt_opcode(raw, pc, key=0x42):
 *       return raw ^ ((pc + key) & 0xFF)
 *   
 *   def emu_step(state, bytecode):
 *       if state.pc >= len(bytecode) or not state.running:
 *           return False
 *       
 *       raw = bytecode[state.pc]
 *       op = decrypt_opcode(raw, state.pc)
 *       
 *       if op == 0x01:  # MOV
 *           reg = bytecode[state.pc + 1] & 0x03
 *           val = int.from_bytes(bytecode[state.pc+2:state.pc+6], 'big')
 *           state.regs[reg] = val
 *           state.pc += 6
 *       elif op == 0x09:  # CHECK
 *           result = state.regs[0] ^ state.regs[1] ^ state.regs[2] ^ state.regs[3]
 *           state.flags = 1 if result == 0x12345678 else 0
 *           state.running = False
 *           return result == 0x12345678
 *       # ... other instructions
 *   
 *   # Use it
 *   state = EmuState()
 *   bytecode = [...]  # From serial
 *   while emu_step(state, bytecode):
 *       pass
 *   print("Valid!" if state.flags == 1 else "Invalid")
 *   ```
 *
 * Step 4 - Using Unicorn Engine:
 *   For more complex emulation, use Unicorn:
 *   ```python
 *   from unicorn import *
 *   from unicorn.x86_const import *
 *   
 *   # Initialize emulator in X86-32bit mode
 *   mu = Uc(UC_ARCH_X86, UC_MODE_32)
 *   
 *   # Map memory for this emulator
 *   mu.mem_map(0x1000000, 2 * 1024 * 1024)
 *   
 *   # Write machine code to be emulated to memory
 *   mu.mem_write(0x1000000, x86_code)
 *   
 *   # Initialize registers
 *   mu.reg_write(UC_X86_REG_ECX, 0x1234)
 *   
 *   # Emulate machine code
 *   mu.emu_start(0x1000000, 0x1000000 + len(x86_code))
 *   ```
 *
 * WHAT YOU LEARNED:
 * - Unicorn Engine emulation concepts
 * - Rolling XOR encryption (common in packers)
 * - Custom VM interpreter structure
 * - How to emulate without full unpacking
 * - API hooking in emulated environments
 * - OALabs pemulator techniques
 * 
 * NEXT LEVEL:
 * - Level 11: OALabs AES-inspired string encryption
 * - Based on Latrodectus research
 */