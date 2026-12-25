/* v1.1 x64 Stub bootstrap.
 * Saves all caller-saved GPRs so the original entry point receives the same
 * volatile-register state as the Loader passed to the shell entry.
 * Metadata is located by RIP-relative LEA; the tail is a Builder-patched
 * direct rel32 jump to the original OEP.
 */
    .text
    .globl stub_entry
stub_entry:
    pushq   %rax
    pushq   %rcx
    leaq    0xeff7(%rip), %rcx        /* entry+2+7+0xeff7 = stub_base + 0x10000 */
    pushq   %rdx
    pushq   %r8
    pushq   %r9
    pushq   %r10
    pushq   %r11
    subq    $32, %rsp                 /* shadow space; 7 pushes already align 16 */
    call    stub_main
    addq    $32, %rsp
    popq    %r11
    popq    %r10
    popq    %r9
    popq    %r8
    popq    %rdx
    popq    %rcx
    popq    %rax
    jmp     stub_tail_jump

    .globl stub_tail_jump
stub_tail_jump:
    .byte   0xE9
    .long   0x4A4D4853                /* placeholder E9 53 48 4D 4A ("SHJM") */
