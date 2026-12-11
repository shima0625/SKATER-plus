.syntax unified
.cpu mpcore
.thumb
.section .text.entry,"ax",%progbits
.global hook_entry
.type hook_entry,%function
.thumb_func
hook_entry:
    push {r4, lr}
    adr r2, base_anchor
    ldr r4, linked_anchor
    subs r2, r2, r4
    adr r3, compat_script
    bl hook_body
    pop {r4, pc}
.global hook_header_entry
.type hook_header_entry,%function
.thumb_func
hook_header_entry:
    push {r4, lr}
    adr r3, base_anchor
    ldr r4, linked_anchor
    subs r3, r3, r4
    bl hook_header_body
    pop {r4, pc}
.balign 4
base_anchor:
    nop
    nop
linked_anchor:
    .word base_anchor
.balign 4
compat_script:
    .incbin "compat-script.js"
    .byte 0
.balign 4
.size hook_entry, .-hook_entry
