/* x86 (PE32) Stub entry. The stub image is relocated by the Builder to the
 * shell section RVA; this entry uses absolute (relocatable) references but no
 * call/pop EIP thunk. Builder fills stub_metadata_va with the metadata VA. */
    .text
    .globl _stub_entry
_stub_entry:
    pushal
    pushfl
    movl _stub_metadata_va, %eax
    pushl %eax
    call _stub_main
    addl $4, %esp
    popfl
    popal
    jmp _stub_tail_jump

    .globl _stub_tail_jump
_stub_tail_jump:
    .byte 0xE9
    .long 0x4A4D4853

    .data
    .align 4
    .globl _stub_metadata_va
_stub_metadata_va:
    .long 0x4D455441
