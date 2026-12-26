#include <linux/linkage.h>
#include <asm/nospec-branch.h>
#include <asm/percpu.h>
#include <asm/unwind_hints.h>
#include "profile.generated.h"

/*
 * Kernel IBT stays on, so the module has no indirect branch to kernel code: that would need an
 * ENDBR at the target, and the kernel has none in the middle of a function and seals unused ones.
 */

/* The module writes the direct jmp back into the hooked function here. */
.macro CONTINUE index
.Lcontinue\index:
	ANNOTATE_NOENDBR
	.fill 5, 1, 0xcc
	ud2
.endm

/* Calls a kernel function: `target` is the argument after the forwarded ones, entered with RET. */
.macro KERNEL_CALL name, target
SYM_FUNC_START(\name)
	push \target
	UNWIND_HINT_FUNC
	RET
SYM_FUNC_END(\name)
.endm

.section .noinstr.text, "ax"
KERNEL_CALL xcr0_call_arch_prctl, %rsi
KERNEL_CALL xcr0_call_copy_thread, %rdx
KERNEL_CALL xcr0_call_task, %rsi
KERNEL_CALL xcr0_call_rcu, %rsi
KERNEL_CALL xcr0_call_ret_from_fork, %r8
KERNEL_CALL xcr0_call_lookup, %rsi
KERNEL_CALL xcr0_call_text_poke_single, %r8
KERNEL_CALL xcr0_call_text_poke, %rcx
KERNEL_CALL xcr0_call_text_poke_custom, %r8
KERNEL_CALL xcr0_call_text_sync, %rdi

SYM_CODE_START(xcr0_probe_original)
	UNWIND_HINT_FUNC
	ENDBR
	XCR0_PROLOGUE_IRQENTRY_ENTER
	CONTINUE 0
SYM_CODE_END(xcr0_probe_original)

SYM_CODE_START(xcr0_probe_original_syscall)
	UNWIND_HINT_FUNC
	ENDBR
	XCR0_PROLOGUE_DO_SYSCALL_64
	CONTINUE 1
SYM_CODE_END(xcr0_probe_original_syscall)

SYM_CODE_START(xcr0_probe_original_exit)
	UNWIND_HINT_FUNC
	ENDBR
	XCR0_PROLOGUE_IRQENTRY_EXIT
	CONTINUE 2
SYM_CODE_END(xcr0_probe_original_exit)

SYM_CODE_START(xcr0_probe_original_nmi_enter)
	UNWIND_HINT_FUNC
	ENDBR
	XCR0_PROLOGUE_IRQENTRY_NMI_ENTER
	CONTINUE 3
SYM_CODE_END(xcr0_probe_original_nmi_enter)

SYM_CODE_START(xcr0_probe_original_nmi_exit)
	UNWIND_HINT_FUNC
	ENDBR
	XCR0_PROLOGUE_IRQENTRY_NMI_EXIT
	CONTINUE 4
SYM_CODE_END(xcr0_probe_original_nmi_exit)

SYM_CODE_START(xcr0_probe_original_debug)
	UNWIND_HINT_FUNC
	ENDBR
	XCR0_PROLOGUE_NOIST_EXC_DEBUG
	CONTINUE 5
SYM_CODE_END(xcr0_probe_original_debug)

SYM_CODE_START(xcr0_probe_original_breakpoint)
	UNWIND_HINT_FUNC
	ENDBR
	XCR0_PROLOGUE_EXC_INT3
	CONTINUE 6
SYM_CODE_END(xcr0_probe_original_breakpoint)

SYM_CODE_START(xcr0_probe_original_int80)
	UNWIND_HINT_FUNC
	ENDBR
	XCR0_PROLOGUE_DO_INT80_EMULATION
	CONTINUE 7
SYM_CODE_END(xcr0_probe_original_int80)

SYM_CODE_START(xcr0_probe_original_fast32)
	UNWIND_HINT_FUNC
	ENDBR
	XCR0_PROLOGUE_DO_FAST_SYSCALL_32
	CONTINUE 8
SYM_CODE_END(xcr0_probe_original_fast32)

SYM_CODE_START(xcr0_probe_original_mce)
	UNWIND_HINT_FUNC
	ENDBR
	XCR0_PROLOGUE_NOIST_EXC_MACHINE_CHECK
	CONTINUE 9
SYM_CODE_END(xcr0_probe_original_mce)

SYM_CODE_START(xcr0_probe_original_fred_debug)
	UNWIND_HINT_FUNC
	ENDBR
	XCR0_PROLOGUE_FRED_EXC_DEBUG
	CONTINUE 10
SYM_CODE_END(xcr0_probe_original_fred_debug)

SYM_CODE_START(xcr0_probe_original_fred_int80)
	UNWIND_HINT_FUNC
	ENDBR
	XCR0_PROLOGUE_FRED_INT80_EMULATION
	CONTINUE 11
SYM_CODE_END(xcr0_probe_original_fred_int80)

SYM_CODE_START(xcr0_probe_original_fred_mce)
	UNWIND_HINT_FUNC
	ENDBR
	XCR0_PROLOGUE_FRED_EXC_MACHINE_CHECK
	CONTINUE 12
SYM_CODE_END(xcr0_probe_original_fred_mce)

.section .rodata
SYM_DATA_START(xcr0_probe_jumps)
.irp index, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12
	.quad .Lcontinue\index
.endr
SYM_DATA_END(xcr0_probe_jumps)
