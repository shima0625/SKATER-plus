ENTRY(hook_entry)
SECTIONS { . = 0x72F680; .text : { KEEP(*(.text.entry)) *(.text*) *(.rodata*) } /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) } }
