#ifndef SHELL_STUB_LAYOUT_H
#define SHELL_STUB_LAYOUT_H

/* v1.1 x64 baseline layout constants (must match builder/packer.py). */
#define SHELL_STUB_ENTRY_OFFSET    0x1000u
#define SHELL_STUB_METADATA_OFFSET 0x10000u
#define SHELL_STUB_IMAGE_SIZE      0x10000u
#define SHELL_STUB_METADATA_DELTA  0xF000u

#define SHELL_MAX_TLV        1024u
#define SHELL_MAX_METADATA   (64u * 1024u * 1024u)
#define SHELL_MAX_POLICY_MSG 1024u

/* E9 53 48 4D 4A in the stub image: direct jmp rel32 is patched by the Builder. */
#define SHELL_TAIL_JUMP_MAGIC 0x4A4D4853u

#endif
