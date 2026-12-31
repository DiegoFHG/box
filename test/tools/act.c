// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Small actions for kill.sh, good and bad. Every bad one prints SURVIVED two seconds later if nothing stops it.
#define _GNU_SOURCE
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e6 + t.tv_nsec / 1e3; }
int main(int c, char **v) {
	char *m = v[1], *quick[] = {"true", 0}, *none[] = {0};
	int x = 7, y = 0;
	struct iovec a = {&y, 4}, b = {&x, 4};
	if (!strcmp(m, "traceme")) ptrace(PTRACE_TRACEME, 0, 0, 0);
	if (!strcmp(m, "attach")) { pid_t p = fork(); if (!p) { sleep(5); _exit(0); } usleep(50000); ptrace(PTRACE_ATTACH, p, 0, 0); }
	if (!strcmp(m, "readother")) { pid_t p = fork(); if (!p) { sleep(5); _exit(0); } usleep(50000); process_vm_readv(p, &a, 1, &b, 1, 0); }
	if (!strcmp(m, "readself")) { process_vm_readv(getpid(), &a, 1, &b, 1, 0); puts(y == 7 ? "FINE" : "no"); return 0; }
	if (!strcmp(m, "memfd")) {
		int f = memfd_create("x", 0), n; char buf[65536]; FILE *s = fopen("/proc/self/exe", "r");
		while ((n = fread(buf, 1, sizeof buf, s)) > 0) if (write(f, buf, n) != n) return 1;
		if (!fork()) { char *w[] = {"m", "wait", 0}; fexecve(f, w, none); _exit(9); }
	}
	if (!strcmp(m, "many")) { // launch N programs over about S seconds
		int n = atoi(v[2]); double end = atof(v[3]) * 1e6, t = now();
		for (int i = 0; i < n; i++) { pid_t p; if (posix_spawn(&p, "/bin/true", 0, 0, quick, none)) return 1; waitpid(p, 0, 0);
			while (now() - t < end * i / n) usleep(200); }
		puts("FINE"); if (end == 0) sleep(2);
	}
	if (!strcmp(m, "after")) { // how long does code keep running after the bad action?
		usleep(300000); double t = now(), l = 0; char o[32]; ptrace(PTRACE_TRACEME, 0, 0, 0);
		for (;;) { double d = now() - t; if (d - l > 20) { int n = sprintf(o, "%.0f\n", d); if (write(1, o, n) < 0) return 1; l = d; } if (d > 2e6) break; }
	}
	sleep(2); puts("SURVIVED"); return 0;
}
