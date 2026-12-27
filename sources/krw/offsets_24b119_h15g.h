#ifndef KRW_REMOTECALL_OFFSETS_24B119_H15G_H
#define KRW_REMOTECALL_OFFSETS_24B119_H15G_H

#include <stdint.h>

/*
 * iPhone15,4 / iOS 27.2 (24B119), A16 / H15G, 39-bit arm64e kernel VA
 * (static base 0xfffffff00700c000).
 *
 * Globals verified directly in our exact 24B119 kernelcache by instruction
 * xrefs:
 *   - allproc: 4 xrefs; matching the proc-list insertion code shape from
 *     the A16 24A446 layout gives static 0xfffffff00afa0240.
 *   - pid_hash_descriptor: 4 xrefs; proc_find at 0xfffffff00a927568 loads it
 *     from 0xfffffff00afdf1e8.
 * Struct layouts are the A16 39-bit layout validated read-only on device by
 * Stage 4 (self + SpringBoard chains passed). On 24B119 the task pointer is
 * resolved through proc_ro (proc+0x18 -> proc_ro+0x8); the direct
 * proc+0x768 slot reads zero. Always prefer proc_ro->pr_task for targets.
 */
#define RC24B119_ALLPROC_STATIC             0xfffffff00afa0240ULL
#define RC24B119_PID_HASH_DESCRIPTOR_STATIC 0xfffffff00afdf1e8ULL

/* 39-bit arm64e canonical kernel pointer reconstruction */
#define RC24B119_KPTR_MASK                  0x0000007FFFFFFFFFULL
#define RC24B119_KPTR_HIGH                  0xFFFFFF8000000000ULL

/* struct proc (A16 39-bit layout; p_pid confirmed by proc_find disassembly) */
#define RC24B119_PROC_LIST_NEXT             0x000
#define RC24B119_PROC_PROC_RO               0x018
#define RC24B119_PROC_PID                   0x060
#define RC24B119_PROC_NAME                  0x56D
#define RC24B119_PROC_TASK                  0x768 /* reads 0 on 24B119: use proc_ro->pr_task */

/* struct proc_ro */
#define RC24B119_PROC_RO_TASK               0x008
#define RC24B119_PROC_RO_UCRED              0x030

/* struct task */
#define RC24B119_TASK_MAP                   0x028
#define RC24B119_TASK_THREADS               0x050
#define RC24B119_TASK_ITK_SPACE             0x310
#define RC24B119_TASK_BSD_INFO_RO           0x318
#define RC24B119_TASK_EXC_GUARD             0x614

/* struct thread / thread_ro / machine_thread */
#define RC24B119_THREAD_TASK_THREADS        0x400
#define RC24B119_THREAD_T_TRO               0x410
#define RC24B119_THREAD_OPTIONS             0x0C8
#define RC24B119_THREAD_AST                 0x42C
#define RC24B119_THREAD_MUTEX               0x430
#define RC24B119_THREAD_MUTEX_DATA          0x438
#define RC24B119_THREAD_CTID                0x4E8
#define RC24B119_THREAD_MACHINE_FLAGS       0x100
#define RC24B119_THREAD_CPU_DATA            0x1B8
#define RC24B119_THREAD_KSTACKPTR           0x150
#define RC24B119_THREAD_EXC_OSREASON        0x3B0
#define RC24B119_THREAD_EXC_TYPE            0x3B4
#define RC24B119_THREAD_EXC_CODE            0x3B8
#define RC24B119_THREAD_EXC_SUBCODE         0x3C0
#define RC24B119_THREAD_RO_OWNER            0x000
#define RC24B119_THREAD_RO_PROC             0x018
#define RC24B119_THREAD_RO_TASK             0x028
#define RC24B119_THREAD_RO_EXC_ACTIONS      0x030

/* struct cpu_data */
#define RC24B119_CPU_DATA_ACTIVE_THREAD     0x030
#define RC24B119_CPU_DATA_PENDING_AST       0x04C

/* IPC object path (SMR table) */
#define RC24B119_IPC_SPACE_TABLE            0x048
#define RC24B119_IPC_ENTRY_OBJECT           0x000
#define RC24B119_IPC_ENTRY_SIZE             0x018
#define RC24B119_IPC_PORT_KOBJECT           0x050

#endif
