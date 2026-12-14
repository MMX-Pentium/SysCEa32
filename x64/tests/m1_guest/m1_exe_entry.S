.syntax unified
.arm
.text
.p2align 2
.global WinMainCRTStartup
.global WinMainA32Entry
.type WinMainA32Entry,%function
WinMainCRTStartup:
WinMainA32Entry:
.long 0xE59FC000 /* ldr r12,[pc,#0] */
.long 0xE12FFF1C /* bx r12 */
.long WceWinMain
.size WinMainA32Entry, .-WinMainA32Entry

.p2align 2
.global __aeabi_memcpy
.global __aeabi_memcpy4
.global __aeabi_memcpy8
.type __aeabi_memcpy,%function
.type __aeabi_memcpy4,%function
.type __aeabi_memcpy8,%function
__aeabi_memcpy:
__aeabi_memcpy4:
__aeabi_memcpy8:
    b memcpy

.global __aeabi_memclr
.global __aeabi_memclr4
.global __aeabi_memclr8
.type __aeabi_memclr,%function
.type __aeabi_memclr4,%function
.type __aeabi_memclr8,%function
__aeabi_memclr:
__aeabi_memclr4:
__aeabi_memclr8:
    mov r2, r1
    mov r1, #0
    b memset

.global __aeabi_memset
.global __aeabi_memset4
.global __aeabi_memset8
.type __aeabi_memset,%function
.type __aeabi_memset4,%function
.type __aeabi_memset8,%function
__aeabi_memset:
__aeabi_memset4:
__aeabi_memset8:
    mov r3, r1
    mov r1, r2
    mov r2, r3
    b memset
