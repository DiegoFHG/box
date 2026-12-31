// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Copies of a saved function continue from the same memory, so they would also share the state of
// OpenSSL's random number generator, and with it their keys. OpenSSL starts afresh when it sees that it
// is in a new process, which it learns from getpid. This library answers OpenSSL, and nobody else, with
// a number that also depends on the sandbox's name, and every copy has a name of its own.
//
// It uses no C library of its own, so it works with glibc and with musl. Only for x86-64.
#include <link.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <sys/utsname.h>

extern int dl_iterate_phdr(int (*)(struct dl_phdr_info *, size_t, void *), void *) __attribute__((weak));

static long call(long n, long a) {
	long r;
	__asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a) : "rcx", "r11", "memory");
	return r;
}

struct look { uintptr_t at; int found, openssl; };

static int contains(const unsigned char *p, size_t n, const char *word) {
	size_t w = 0;
	while (word[w]) w++;
	for (size_t i = 0; i + w <= n; i++) {
		size_t k = 0;
		while (k < w && p[i + k] == (unsigned char)word[k]) k++;
		if (k == w) return 1;
	}
	return 0;
}

static int visit(struct dl_phdr_info *o, size_t size, void *arg) {
	struct look *l = arg;
	(void)size;
	for (int i = 0; i < o->dlpi_phnum; i++) {
		const ElfW(Phdr) *p = &o->dlpi_phdr[i];
		if (p->p_type == PT_LOAD && l->at - (o->dlpi_addr + p->p_vaddr) < p->p_memsz) l->found = 1;
	}
	if (!l->found) return 0;
	for (int i = 0; i < o->dlpi_phnum && !l->openssl; i++) {
		const ElfW(Phdr) *p = &o->dlpi_phdr[i];
		if (p->p_type == PT_LOAD && (p->p_flags & PF_R) && !(p->p_flags & PF_W)) {
			const unsigned char *b = (const unsigned char *)(o->dlpi_addr + p->p_vaddr);
			l->openssl = contains(b, p->p_filesz, "OpenSSL NIST SP 800-90A DRBG") || contains(b, p->p_filesz, "LibreSSL ");
		}
	}
	return 1;
}

// What is known about the places that call getpid: the address, with the lowest bit of the answer beside it.
#define KNOWN 64
static struct { _Atomic uintptr_t at; _Atomic int openssl; } known[KNOWN];

static int from_openssl(uintptr_t at) {
	if (!dl_iterate_phdr) return 0;
	size_t slot = (at >> 2) % KNOWN;
	for (int i = 0; i < KNOWN; i++, slot = (slot + 1) % KNOWN) {
		uintptr_t have = known[slot].at;
		if (have == at && known[slot].openssl) return known[slot].openssl - 1;
		if (!have) break;
	}
	struct look l = {at, 0, 0};
	dl_iterate_phdr(visit, &l);
	uintptr_t none = 0;
	if (__atomic_compare_exchange_n((uintptr_t *)&known[slot].at, &none, at, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
		known[slot].openssl = l.openssl + 1;
	return l.openssl;
}

__attribute__((visibility("default"), noinline)) int getpid(void) {
	int pid = (int)call(SYS_getpid, 0);
	if (!from_openssl((uintptr_t)__builtin_return_address(0))) return pid;
	struct utsname u;
	if (call(SYS_uname, (long)&u)) return pid;
	uint32_t h = 2166136261u ^ (uint32_t)pid;
	for (int i = 0; i < (int)sizeof u.nodename && u.nodename[i]; i++) h = (h ^ (unsigned char)u.nodename[i]) * 16777619u;
	return (int)(h & 0x7fffffff);
}
