// DWRoot: syscall wrappers + entry point for splicehelper (GCC-compatible,
// replaces clang-only __attribute__((naked)) functions).
    .text
    .global mysyscall1
    .global mysyscall3
    .global mysyscall6
    .global _start

mysyscall1:
    mov x8, x1
    svc 0
    ret

mysyscall3:
    mov x8, x3
    svc 0
    ret

mysyscall6:
    mov x8, x6
    svc 0
    ret

_start:
    mov x0, sp
    .extern start_c
    b start_c
