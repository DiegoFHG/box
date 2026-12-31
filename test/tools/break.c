// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Makes a thread of another process ask Linux to start a program, as code that has taken over gVisor would.
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
int main(int n, char **a) {
	pid_t t = atoi(a[1]); int st; struct user_regs_struct r; (void)n;
	if (ptrace(PTRACE_SEIZE, t, 0, 0) || ptrace(PTRACE_INTERRUPT, t, 0, 0)) return perror("attach"), 1;
	waitpid(t, &st, __WALL);
	ptrace(PTRACE_GETREGS, t, 0, &r);
	if ((ptrace(PTRACE_PEEKTEXT, t, r.rip - 2, 0) & 0xffff) != 0x050f) return puts("not in a system call"), 2;
	r.rip -= 2; r.rax = atoi(a[2]); r.orig_rax = -1; r.rdi = r.rsi = r.rdx = 0;
	ptrace(PTRACE_SETREGS, t, 0, &r);
	ptrace(PTRACE_CONT, t, 0, 0);
	waitpid(t, &st, __WALL);
	if (WIFSIGNALED(st)) printf("killed by signal %d\n", WTERMSIG(st)); else printf("status %x\n", st);
}
