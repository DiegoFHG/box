// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// A memory allocator that box places inside Alpine-based sandboxes, through LD_PRELOAD.
//
// Alpine's C library, musl, returns memory to the kernel and asks for it again all the time. In gVisor
// each of those requests, and each first use of a new page, costs about ten times what it does on plain
// Linux. This library keeps what it was given and takes new memory in larger pieces.
//
// It runs with the program, on the untrusted side, and has no part in protecting the server. It calls
// the kernel directly and needs no C library, so one file works in every image.
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/syscall.h>

#define API __attribute__((visibility("default")))
#define WEAK __attribute__((weak))
#define PAGE 4096ul

enum {
	ARENAS = 8,        // so that threads rarely wait for each other
	CLASSES = 64,      // block sizes: 16 to 64 in steps of 16, then four per doubling
	WHOLE = 1000,      // a block with a mapping of its own
	SHIFTED = 1001,    // stands before memory with a special alignment, and points back to its block
};
#define LARGEST (512ul << 10) // anything bigger gets a mapping of its own
#define FIRST_PIECE (128ul << 10)
#define MOST_PIECE (4ul << 20)
#define KEEP (32ul << 20) // unused mappings to keep, in total
#define SLOTS 64

// Every block starts with this, and the program's memory follows it.
typedef struct {
	uint32_t kind; // a class, or one of the two above
	uint32_t arena;
	uint64_t size; // of a whole mapping, or the way back
} head;
_Static_assert(sizeof(head) == 16, "keeps memory aligned to 16");

typedef struct {
	int lock;
	char *next, *end; // what is left of the latest piece
	size_t piece;
	void *unused[CLASSES];
} __attribute__((aligned(64))) arena;

static arena arenas[ARENAS];
static struct {
	int lock;
	size_t total;
	head *at[SLOTS];
} kept;

extern int *__errno_location(void) WEAK;
extern int pthread_atfork(void (*)(void), void (*)(void), void (*)(void)) WEAK;

static long ask(long n, long a, long b, long c, long d, long e, long f) {
#if defined(__x86_64__)
	long r;
	register long r10 asm("r10") = d, r8 asm("r8") = e, r9 asm("r9") = f;
	asm volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
	return r;
#else
#error "only for x86-64 so far"
#endif
}

static void *map(size_t n, int flags) {
	long r = ask(SYS_mmap, 0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | flags, -1, 0);
	return r < 0 && r > -4096 ? 0 : (void *)r;
}

static void take(int *l) {
	for (int i = 0; __atomic_exchange_n(l, 1, __ATOMIC_ACQUIRE); i++) {
		if (i < 100)
			__builtin_ia32_pause();
		else
			ask(SYS_sched_yield, 0, 0, 0, 0, 0, 0);
	}
}
static void give(int *l) { __atomic_store_n(l, 0, __ATOMIC_RELEASE); }

void *memset(void *d, int c, size_t n) {
	void *a = d;
	asm volatile("rep stosb" : "+D"(a), "+c"(n) : "a"(c) : "memory");
	return d;
}
void *memcpy(void *d, const void *s, size_t n) {
	void *a = d;
	asm volatile("rep movsb" : "+D"(a), "+S"(s), "+c"(n) : : "memory");
	return d;
}

static void *none(void) {
	if (__errno_location)
		*__errno_location() = ENOMEM;
	return 0;
}

static int class_of(size_t n) {
	if (n <= 64)
		return n ? (n + 15) / 16 - 1 : 0;
	int b = 63 - __builtin_clzl(n - 1);
	return 4 + (b - 6) * 4 + (((n - 1) >> (b - 2)) & 3);
}
static size_t class_size(int c) {
	return c < 4 ? (c + 1) * 16ul : (size_t)(5 + (c & 3)) << (c / 4 + 3);
}

static arena *mine(void) {
	uintptr_t t;
	asm("mov %%fs:0, %0" : "=r"(t)); // differs for each thread
	return &arenas[((t >> 12) * 0x9E3779B97F4A7C15ul) >> 61];
}

static void *whole(size_t n, int *zero) {
	size_t size = (n + sizeof(head) + PAGE - 1) & -PAGE;
	head *h = 0;
	take(&kept.lock);
	int best = -1;
	for (int i = 0; i < SLOTS; i++)
		if (kept.at[i] && kept.at[i]->size >= size && kept.at[i]->size <= size + size / 4 &&
		    (best < 0 || kept.at[i]->size < kept.at[best]->size))
			best = i;
	if (best >= 0) {
		h = kept.at[best];
		kept.at[best] = 0;
		kept.total -= h->size;
	}
	give(&kept.lock);
	if (!h) {
		if (!(h = map(size, 0)))
			return none();
		*zero = 1;
		h->kind = WHOLE;
		h->size = size;
	}
	return h + 1;
}

static void drop_whole(head *h) {
	if (h->size <= KEEP / 4) {
		take(&kept.lock);
		if (kept.total + h->size <= KEEP)
			for (int i = 0; i < SLOTS; i++)
				if (!kept.at[i]) {
					kept.at[i] = h;
					kept.total += h->size;
					give(&kept.lock);
					return;
				}
		give(&kept.lock);
	}
	ask(SYS_munmap, (long)h, h->size, 0, 0, 0, 0);
}

static void *get(size_t n, int *zero) {
	if (n > PTRDIFF_MAX - 2 * PAGE)
		return none();
	if (n > LARGEST)
		return whole(n, zero);
	int c = class_of(n);
	size_t size = class_size(c) + sizeof(head);
	arena *a = mine();
	take(&a->lock);
	void *p = a->unused[c];
	if (p) {
		a->unused[c] = *(void **)p;
		give(&a->lock);
		return p;
	}
	if ((size_t)(a->end - a->next) < size) {
		size_t piece = a->piece ? a->piece : FIRST_PIECE;
		while (piece < size)
			piece *= 2;
		char *m = map(piece, MAP_POPULATE); // all pages in one request
		if (!m) {
			give(&a->lock);
			return none();
		}
		a->next = m;
		a->end = m + piece;
		a->piece = piece < MOST_PIECE ? piece * 2 : piece;
	}
	head *h = (head *)a->next;
	a->next += size;
	give(&a->lock);
	h->kind = c;
	h->arena = a - arenas;
	*zero = 1;
	return h + 1;
}

static head *head_of(void *p) {
	head *h = (head *)p - 1;
	return h->kind == SHIFTED ? (head *)((char *)h - h->size) : h;
}

static size_t room(void *p) {
	head *h = head_of(p);
	char *end = h->kind == WHOLE ? (char *)h + h->size : (char *)(h + 1) + class_size(h->kind);
	return end - (char *)p;
}

API void *malloc(size_t n) {
	int zero = 0;
	return get(n, &zero);
}

API void free(void *p) {
	if (!p)
		return;
	head *h = head_of(p);
	if (h->kind == WHOLE) {
		drop_whole(h);
		return;
	}
	arena *a = &arenas[h->arena];
	void **b = (void **)(h + 1);
	take(&a->lock);
	*b = a->unused[h->kind];
	a->unused[h->kind] = b;
	give(&a->lock);
}

API void *calloc(size_t a, size_t b) {
	size_t n;
	if (__builtin_mul_overflow(a, b, &n))
		return none();
	int zero = 0;
	void *p = get(n, &zero);
	return p && !zero ? memset(p, 0, n) : p;
}

API void *realloc(void *p, size_t n) {
	if (!p)
		return malloc(n);
	size_t old = room(p);
	if (n <= old && (n >= old / 4 || old <= 64))
		return p;
	head *h = (head *)p - 1;
	if (h->kind == WHOLE && n > LARGEST && n < PTRDIFF_MAX - 2 * PAGE) { // the kernel moves it without copying
		size_t size = (n + n / 8 + sizeof(head) + PAGE - 1) & -PAGE;
		long r = ask(SYS_mremap, (long)h, h->size, size, MREMAP_MAYMOVE, 0, 0);
		if (r > 0 || r < -4095) {
			h = (head *)r;
			h->size = size;
			return h + 1;
		}
	}
	void *q = malloc(n);
	if (q) {
		memcpy(q, p, old < n ? old : n);
		free(p);
	}
	return q;
}

API void *memalign(size_t align, size_t n) {
	if (align & (align - 1)) {
		if (__errno_location)
			*__errno_location() = EINVAL;
		return 0;
	}
	if (align <= 16)
		return malloc(n);
	if (align > PTRDIFF_MAX / 4 || n > PTRDIFF_MAX / 4)
		return none();
	char *p = malloc(n + align);
	if (!p)
		return 0;
	char *q = (char *)(((uintptr_t)p + align - 1) & -align);
	if (q != p) {
		head *h = (head *)q - 1;
		size_t back = (char *)h - (char *)head_of(p);
		h->kind = SHIFTED;
		h->size = back;
	}
	return q;
}
API void *aligned_alloc(size_t align, size_t n) { return memalign(align, n); }
API int posix_memalign(void **out, size_t align, size_t n) {
	if (align < sizeof(void *) || align & (align - 1))
		return EINVAL;
	int before = __errno_location ? *__errno_location() : 0;
	void *p = memalign(align, n);
	if (__errno_location)
		*__errno_location() = before;
	if (!p)
		return ENOMEM;
	*out = p;
	return 0;
}
API void *valloc(size_t n) { return memalign(PAGE, n); }
API void *pvalloc(size_t n) { return memalign(PAGE, (n + PAGE - 1) & -PAGE); }
API size_t malloc_usable_size(void *p) { return p ? room(p) : 0; }

// A copy of a program with threads has only one of them, so nobody may hold a lock at that moment.
static void before_fork(void) {
	for (int i = 0; i < ARENAS; i++)
		take(&arenas[i].lock);
	take(&kept.lock);
}
static void after_fork(void) {
	give(&kept.lock);
	for (int i = 0; i < ARENAS; i++)
		give(&arenas[i].lock);
}
__attribute__((constructor)) static void start(void) {
	if (pthread_atfork)
		pthread_atfork(before_fork, after_fork, after_fork);
}
