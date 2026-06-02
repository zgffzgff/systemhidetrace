#include <stdio.h>
#include <stdlib.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>

/*
 * 检测调试寄存器状态的示例程序
 * 用来测试 ptrace_spoof 模块是否生效
 */

int main() {
    unsigned long debugregs[8];
    int i;
    int has_breakpoint = 0;

    printf("=== 调试寄存器检测程序 ===\n");
    printf("PID: %d\n\n", getpid());

    // 尝试检测是否被ptrace追踪
    if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1) {
        printf("[!] ptrace(PTRACE_TRACEME) 检测失败，已经被追踪！\n");
        printf("[!] errno: %d - %s\n", errno, strerror(errno));
        return 1;
    } else {
        printf("[+] ptrace(PTRACE_TRACEME) 检测通过，看起来没有被追踪\n");
    }

    printf("\n开始读取调试寄存器 DR0-DR7:\n");
    
    // 读取每个调试寄存器
    for (i = 0; i < 8; i++) {
        debugregs[i] = ptrace(PTRACE_PEEKUSR, 0, (void *)(offsetof(struct user, u_debugreg) + i * sizeof(unsigned long)), NULL);
        printf("DR%d: 0x%lx\n", i, debugregs[i]);
        if (debugregs[i] != 0) {
            has_breakpoint = 1;
        }
    }

    printf("\n检测结果:\n");
    if (has_breakpoint) {
        printf("[!] 检测到非零调试寄存器，说明设置了硬件断点/正在被调试！\n");
    } else {
        printf("[+] 所有调试寄存器都是零，没有检测到调试\n");
    }

    return 0;
}