.syntax unified
.arm
.text
.p2align 2
.global DllEntryA32
.type DllEntryA32,%function
DllEntryA32:
.long 0xE59FC000 /* ldr r12,[pc,#0] */
.long 0xE12FFF1C /* bx r12 */
.long WceDllMain
.size DllEntryA32, .-DllEntryA32
