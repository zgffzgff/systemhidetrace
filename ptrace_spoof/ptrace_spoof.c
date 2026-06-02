#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/syscalls.h>
#include <linux/ptrace.h>
#include <linux/uaccess.h>
#include <asm/debugreg.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Reverse Engineering");
MODULE_DESCRIPTION("ptrace_spoof - 欺骗ptrace反调试检测");
MODULE_VERSION("0.1");

// 保存原始的ptrace系统调用地址
static asmlinkage long (*original_ptrace)(struct pt_regs *regs);

// 处理调试寄存器读取时返回全零
static void spoof_debugregs(struct task_struct *task, unsigned long *data)
{
    // DR0-DR7 全部返回0
    int i;
    for (i = 0; i < 8; i++) {
        data[i] = 0;
    }
}

asmlinkage long hooked_ptrace(struct pt_regs *regs)
{
    long request = regs->di;
    pid_t pid = regs->si;
    void *addr = (void *)regs->dx;
    void *data = (void *)regs->cx;
    unsigned long __user *user_data = (unsigned long __user *)data;
    unsigned long kdata[8];
    int ret;

    // 处理获取调试寄存器的请求
    if (request == PTRACE_PEEKUSR) {
        // 检查是否是读取调试寄存器区域 (x86_64 上是 offset 从 DR0 到 DR7)
#ifdef __x86_64__
        unsigned long offset = (unsigned long)addr;
        if (offset >= offsetof(struct user_struct, u_debugreg) &&
            offset < offsetof(struct user_struct, u_debugreg) + 8 * sizeof(unsigned long)) {
            // 原ptrace会读取真实调试寄存器，我们在这里替换为全零
            ret = original_ptrace(regs);
            if (ret == 0) {
                // 内核已经读取了值，我们修改后写回用户空间
                if (copy_from_user(kdata, user_data, sizeof(kdata)) != 0) {
                    return -EFAULT;
                }
                spoof_debugregs(current->group_leader, kdata);
                if (copy_to_user(user_data, kdata, sizeof(kdata)) != 0) {
                    return -EFAULT;
                }
                return 0;
            }
        }
#endif
    }

    // 处理PTRACE_TRACEME检测
    if (request == PTRACE_TRACEME) {
        // 假装成功，实际已经被我们hook了，欺骗检测
        return 0;
    }

    // 其他请求交给原始ptrace处理
    return original_ptrace(regs);
}

static int __init ptrace_spoof_init(void)
{
    // 这里需要根据实际系统获取ptrace的地址
    // 简单起见，我们通过kallsyms查找
    original_ptrace = (void *)kallsyms_lookup_name("sys_ptrace");
    if (!original_ptrace) {
        pr_err("ptrace_spoof: can't find sys_ptrace\n");
        return -1;
    }

    // 替换syscall表（这里简化实现，实际需要处理CR0写保护等问题）
    // 实际生产环境需要更安全的替换方式
    #ifdef CONFIG_X86_64
    write_cr0(read_cr0() & ~0x10000);
    *(unsigned long *)&original_ptrace = (unsigned long)original_ptrace;
    ((unsigned long *)__this_module.text)(original_ptrace) = (unsigned long)hooked_ptrace;
    write_cr0(read_cr0() | 0x10000);
    #endif

    pr_info("ptrace_spoof module loaded\n");
    return 0;
}

static void __exit ptrace_spoof_exit(void)
{
    // 恢复原始ptrace
    #ifdef CONFIG_X86_64
    write_cr0(read_cr0() & ~0x10000);
    ((unsigned long *)__this_module.text)(original_ptrace) = (unsigned long)original_ptrace;
    write_cr0(read_cr0() | 0x10000);
    #endif
    pr_info("ptrace_spoof module unloaded\n");
}

module_init(ptrace_spoof_init);
module_exit(ptrace_spoof_exit);