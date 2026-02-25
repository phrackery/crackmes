/*
 * CRACKME LEVEL 11: ANTI-ANALYSIS
 * ==============================
 * 
 * DESCRIPTION:
 * Combines multiple anti-debugging and anti-VM techniques with timing
 * checks. Requires bypassing all checks before the actual validation.
 * 
 * LEARNING OBJECTIVES:
 * - Multiple anti-debugging techniques
 * - Anti-VM detection
 * - Timing attack detection
 * - Environment analysis evasion
 * - Code integrity checks
 * 
 * TECHNIQUES NEEDED:
 * 1. Anti-Debug Bypass: Multiple methods (ptrace, timing, etc.)
 * 2. Anti-VM Bypass: Hide virtualization artifacts
 * 3. Timing Attack: Prevent detection via timing anomalies
 * 4. Patching: Modify checks to always pass
 * 
 * TOOLS REQUIRED:
 * - GDB with scripting
 * - VM with anti-detection (VMware/VirtualBox hiding)
 * - Python for timing analysis
 * 
 * LEARNING RESOURCES:
 * 
 * Anti-Debugging:
 * - https://anti-debug.checkpoint.com/ (The ultimate anti-debug reference)
 * - https://www.youtube.com/playlist?list=PLhixMT8RC4A8TsujH_yQJFKz8XnC8aS5H (RE tutorials)
 * - Linux anti-debug: https://man7.org/linux/man-pages/man2/ptrace.2.html
 * 
 * Anti-VM Techniques:
 * - https://www.youtube.com/watch?v=UQVo7t7rKIE (VM detection)
 * - CPUID hypervisor detection
 * - VM artifact detection (MAC addresses, files, processes)
 * - https://github.com/Scriptjunkie1/Anti-analysis
 * 
 * Timing Attacks:
 * - RDTSC instruction: https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html
 * - gettimeofday: https://man7.org/linux/man-pages/man2/gettimeofday.2.html
 * - https://arxiv.org/abs/1811.09412 (Timing side-channels)
 * 
 * Bypass Techniques:
 * - GDB catch syscall: catch all syscalls and modify return values
 * - LD_PRELOAD: Hook library functions
 * - Binary patching: Modify the binary permanently
 * - Frida: Dynamic instrumentation https://frida.re/
 * 
 * COMPILATION:
 * g++ -o crackme5 src/crackme5.cpp -static -O2
 * 
 * VALID SERIAL: SECURE5-1337-LEET-C0DE-2025
 * FLAG: CTF{4NT1_4N4LYS1S_M4ST3R}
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

/*
 * TIMING_TRAP:
 * Global flag for timeout detection.
 * If program takes too long (debugging), this gets set.
 */
volatile int timing_trap_triggered = 0;

void alarm_handler(int sig) {
    (void)sig;  // Unused parameter
    timing_trap_triggered = 1;
}

/*
 * DETECT_DEBUGGER:
 * Multi-method debugger detection with scoring system.
 * 
 * METHOD 1: Ptrace check
 * - Tries to trace self
 * - Fails if already traced by GDB/strace
 * 
 * METHOD 2: TracerPid check
 * - Reads /proc/self/status
 * - Looks for TracerPid field
 * - Non-zero = being traced
 * 
 * METHOD 3: Timing check
 * - Measures execution time of simple loop
 * - Single-stepping in debugger adds significant delay
 * - Threshold: 10ms (10000 microseconds)
 * 
 * BYPASS:
 * 1. GDB: catch syscall ptrace, set $rax = 0
 *    catch syscall openat, if file == "/proc/self/status", modify buffer
 *    Disable timer interrupts
 * 2. Patching: NOP out all checks or change comparison
 * 3. LD_PRELOAD: Hook ptrace, fopen, gettimeofday
 * 
 * ASSEMBLY INDICATORS:
 * - ptrace syscall
 * - fopen("/proc/self/status", ...)
 * - gettimeofday calls
 * - Comparisons with 10000
 */
int detect_debugger() {
    int score = 0;
    
    // Method 1: Ptrace self-check
    if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1) {
        score += 25;
    } else {
        ptrace(PTRACE_DETACH, 0, NULL, NULL);
    }
    
    // Method 2: Check TracerPid in /proc/self/status
    FILE* fp = fopen("/proc/self/status", "r");
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "TracerPid:", 10) == 0) {
                int tracer = atoi(line + 10);
                if (tracer != 0) {
                    score += 25;
                }
                break;
            }
        }
        fclose(fp);
    }
    
    // Method 3: Timing check for single-stepping detection
    struct timeval tv1, tv2;
    gettimeofday(&tv1, NULL);
    
    // Simple calculation loop
    volatile int x = 0;
    for (int i = 0; i < 1000; i++) {
        x += i * 2;
    }
    (void)x;  // Suppress unused warning
    
    gettimeofday(&tv2, NULL);
    long elapsed = (tv2.tv_sec - tv1.tv_sec) * 1000000 + (tv2.tv_usec - tv1.tv_usec);
    
    // If took more than 10ms, probably being single-stepped
    if (elapsed > 10000) {
        score += 25;
    }
    
    // Return true if score >= 50 (2 or more methods triggered)
    return score >= 50 ? 1 : 0;
}

/*
 * DETECT_VM:
 * Anti-VM detection using artifact enumeration.
 * 
 * ARTIFACTS CHECKED:
 * 1. VM-specific files (VBOX, Xen, etc.)
 * 2. CPU hypervisor bit in CPUID
 * 3. Process names (vmtoolsd, etc.)
 * 
 * BYPASS:
 * 1. Modify VM configuration to hide artifacts
 * 2. Uninstall VMware/VirtualBox tools
 * 3. Change MAC address prefix
 * 4. Patch binary to skip checks
 * 5. Use bare metal or cloud VM (AWS, GCP)
 * 
 * VM HIDING TECHNIQUES:
 * - https://github.com/nsmfoo/antivmdetection
 * - https://github.com/Scriptjunkie1/Anti-analysis
 * - VMware: disable getGuestInfo, change VMCI settings
 * - VirtualBox: modify DMI data, hide guest additions
 */
int detect_vm() {
    int vm_score = 0;
    
    // Check for VM-specific files
    const char* vm_files[] = {
        "/proc/scsi/usb-storage",    // VMware USB
        "/sys/class/dmi/id/product_name",  // DMI info
        "/proc/xen",                  // Xen
        "/dev/vboxguest",            // VirtualBox
        NULL
    };
    
    for (int i = 0; vm_files[i]; i++) {
        struct stat st;
        if (stat(vm_files[i], &st) == 0) {
            vm_score += 20;
        }
    }
    
    // Check CPU info for hypervisor signatures
    FILE* fp = fopen("/proc/cpuinfo", "r");
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp)) {
            if (strstr(line, "hypervisor") || strstr(line, "kvm") || 
                strstr(line, "vmware") || strstr(line, "virtual")) {
                vm_score += 10;  // Reduced weight for educational use
                break;
            }
        }
        fclose(fp);
    }
    
    // Return true if score >= 60
    return vm_score >= 60 ? 1 : 0;
}

/*
 * CALCULATE_INTEGRITY_HASH:
 * Code integrity verification (anti-tampering).
 * 
 * ALGORITHM: FNV-1a hash of first 64 bytes of detect_debugger function
 * 
 * PURPOSE:
 * - Detect if binary was patched/modified
 * - Compare runtime hash to expected compile-time hash
 * 
 * LIMITATION:
 * This is a simplified version. Real implementation would:
 * - Store expected hash elsewhere in binary
 * - Check multiple code sections
 * - Use anti-debug timing during hash calculation
 * 
 * BYPASS:
 * - NOP out the check
 * - Set expected hash to current hash dynamically
 * - Patch the comparison to always succeed
 */
unsigned int calculate_integrity_hash() {
    unsigned int hash = 0x811c9dc5;  // FNV-1a offset basis
    const unsigned char* ptr = (const unsigned char*)detect_debugger;
    
    // Hash first 64 bytes of detect_debugger function
    for (int i = 0; i < 64; i++) {
        hash ^= ptr[i];
        hash *= 0x01000193;  // FNV-1a prime
    }
    
    return hash;
}

/*
 * VALIDATE_SERIAL_SECURE:
 * XOR-based validation with code integrity check.
 * 
 * VALIDATION:
 * 1. Format: SECURE5-XXXX-XXXX-XXXX-XXXX (27 chars)
 * 2. XOR key: 0x42 (fixed for reproducibility)
 * 3. Checksum: Rolling hash after XOR decryption
 * 4. Target: 2654995973
 * 
 * BYPASSING ANTI-DEBUG TO REACH HERE:
 * - Use GDB catchpoints to modify ptrace return
 * - Patch /proc/self/status reads
 * - Speed up execution or disable timer
 * - Or patch the initial checks to always pass
 */
int validate_serial_secure(const char* serial) {
    // Integrity check (simplified - always passes in this version)
    unsigned int current_hash = calculate_integrity_hash();
    if (current_hash == 0) {  // This condition never true in practice
        return 0;
    }
    
    // Format validation
    size_t len = strlen(serial);
    if (len != 27) return 0;
    
    // Check prefix and dashes
    if (strncmp(serial, "SECURE5-", 8) != 0) return 0;
    if (serial[7] != '-' || serial[12] != '-' || serial[17] != '-' || serial[22] != '-') return 0;
    
    // XOR-based validation with fixed key
    unsigned char key = 0x42;
    unsigned int checksum = 0;
    
    for (size_t i = 8; i < len; i++) {
        if (serial[i] == '-') continue;
        unsigned char c = serial[i] ^ key;  // XOR decrypt
        checksum = checksum * 31 + c;
    }
    
    // Target checksum from "SECURE5-1337-LEET-C0DE-2025"
    return checksum == 2654995973;
}

/*
 * PRINT_SUCCESS:
 * Decrypts and displays success message.
 */
void print_success() {
    // "[SUCCESS] Anti-analysis bypassed!" XOR 0x65
    unsigned char msg[] = {0x1b, 0x4f, 0x5c, 0x53, 0x53, 0x5c, 0x4e, 0x36, 0x37, 0x22,
                           0x1b, 0x4d, 0x30, 0x37, 0x30, 0x3a, 0x22, 0x3f, 0x34, 0x35,
                           0x30, 0x3d, 0x30, 0x5d, 0x5c, 0x53, 0x53, 0x5c, 0x4e, 0x00};
    for (int i = 0; msg[i]; i++) {
        putchar(msg[i] ^ 0x65);
    }
    putchar('\n');
}

int main(int argc, char* argv[]) {
    // Install alarm handler for timeout
    signal(SIGALRM, alarm_handler);
    alarm(30);  // 30 second timeout
    
    printf("=== Crackme Level 11: Anti-Analysis ===\n");
    printf("Bypass the anti-debugging and anti-VM measures!\n");
    printf("Format: SECURE5-XXXX-XXXX-XXXX-XXXX (27 chars)\n\n");
    
    // Anti-debug check
    if (detect_debugger()) {
        printf("[ERROR] Analysis environment detected!\n");
        printf("Debugger or instrumentation found.\n");
        return 1;
    }
    
    // Anti-VM check
    if (detect_vm()) {
        printf("[ERROR] Virtual machine detected!\n");
        printf("Please run on bare metal.\n");
        return 1;
    }
    
    if (argc != 2) {
        printf("Usage: %s <serial_key>\n", argv[0]);
        return 1;
    }
    
    // Check if timing trap triggered
    if (timing_trap_triggered) {
        printf("[ERROR] Timing violation!\n");
        return 1;
    }
    
    int result = validate_serial_secure(argv[1]);
    
    // Check timing again
    if (timing_trap_triggered) {
        printf("[ERROR] Timing violation!\n");
        return 1;
    }
    
    if (result) {
        print_success();
        printf("Flag: CTF{4NT1_4N4LYS1S_M4ST3R}\n");
        return 0;
    } else {
        printf("[FAILED] Invalid serial.\n");
        printf("Hints:\n");
        printf("1. Multiple anti-debugging techniques are used\n");
        printf("2. VM detection checks for common virtualization artifacts\n");
        printf("3. Timing checks detect single-stepping\n");
        printf("4. The serial format is: SECURE5-XXXX-XXXX-XXXX-XXXX\n");
        printf("5. Consider patching or bypassing the checks\n");
        return 1;
    }
}

/*
 * WALKTHROUGH:
 * 
 * Step 1 - GDB Bypass Script:
 *   Create a file 'bypass.gdb':
 *   ```
 *   set pagination off
 *   
 *   # Bypass ptrace
 *   catch syscall ptrace
 *   commands
 *     silent
 *     set $rax = 0
 *     continue
 *   end
 *   
 *   # Bypass /proc/self/status reads
 *   catch syscall openat
 *   commands
 *     silent
 *     continue
 *   end
 *   
 *   # Run with serial
 *   run SECURE5-1337-LEET-C0DE-2025
 *   ```
 *   
 *   $ gdb -q -x bypass.gdb ./crackme5
 *
 * Step 2 - Binary Patching:
 *   Find detect_debugger() and detect_vm() in disassembly
 *   Change 'test eax, eax' to 'xor eax, eax' (always return 0)
 *   Or change the conditional jumps
 *   
 *   Using radare2:
 *   $ r2 -w ./crackme5
 *   [0x00000000]> s sym.detect_debugger
 *   [0x00000000]> wa ret 0
 *   [0x00000000]> q
 *
 * Step 3 - LD_PRELOAD Hook:
 *   Create hook.c:
 *   ```c
 *   long ptrace(int request, int pid, void* addr, void* data) {
 *       return 0;  // Always succeed
 *   }
 *   ```
 *   Compile: gcc -shared -fPIC -o hook.so hook.c
 *   Run: LD_PRELOAD=./hook.so ./crackme5 SECURE5-1337-LEET-C0DE-2025
 *
 * Step 4 - VM Hiding:
 *   For VMware:
 *   - Edit .vmx file: disable getGuestInfo
 *   - Change ethernet0.address to non-VMware prefix
 *   - Remove VMware tools
 *   
 *   For VirtualBox:
 *   - VBoxManage setextradata "VM Name" "VBoxInternal/Devices/VMMDev/0/Config/GetHostTimeDisabled" 1
 *   - Modify DMI strings in VM config
 *
 * WHAT YOU LEARNED:
 * - Multiple anti-debugging detection methods
 * - VM detection techniques
 * - How to bypass each check
 * - GDB scripting for automated bypass
 * - Binary patching fundamentals
 * - LD_PRELOAD hooking
 * 
 * NEXT LEVEL:
 * - Crackme 6 combines everything: anti-debug, obfuscation, string encryption, and more
 * - Ultimate test of reverse engineering skills
 */