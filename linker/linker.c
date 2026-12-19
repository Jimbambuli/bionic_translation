/*
 * Copyright (C) 2008, 2009 The Android Open Source Project
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *  * Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *  * Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in
 *    the documentation and/or other materials provided with the
 *    distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
 * OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED
 * AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT
 * OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#if LINKER_DEBUG
#define LINKER_DEBUG_PRINTF(...) PRINT(__VA_ARGS__)
#else
#define LINKER_DEBUG_PRINTF(...)
#endif

#include <linux/auxvec.h>

#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdnoreturn.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fnmatch.h>
#include <link.h>
#include <stddef.h>

#include <pthread.h>

#include <sys/mman.h>
#include <sys/param.h>
#include <sys/auxv.h>

#include <libgen.h>
/* we need to link against libunwind anyway, might as well use it */
#define UNW_LOCAL_ONLY
#include <libunwind.h>

/* eglGetProcAddress to import funny extensions that Android exports but Mesa sometimes doesn't */
#include <EGL/egl.h>

/* sigsetjmp may or may not be a macro; we can't wrap it, so we need to substitute it for the system version when linking */
#include <setjmp.h>

/* special private C library header - see Android.mk */
#include "bionic_tls.h"

#include "strlcpy.h"

#include "../wrapper/wrapper.h"

#include "config.h"
#include "linker.h"
#include "linker_debug.h"
#include "linker_environ.h"
#include "linker_tls.h"
#include "linker_format.h"
#include "linker_relocs.h"
#include "linker_sleb128.h"

#define ALLOW_SYMBOLS_FROM_MAIN 1
#define SO_MAX 128

/* the app's lib dir and data dirs, "<apk>!/lib/<abi>" of the APK and each split APK (LoadedApk.makePaths()), the
 * lib dirs of other packages whose code the app loads */
#define LDPATH_BUFSIZE	  8192
#define LDPATH_MAX	  64

#define LDPRELOAD_BUFSIZE 512
#define LDPRELOAD_MAX	  8

#ifdef __LP64__
#define ELF_R_SYM   ELF64_R_SYM
#define ELF_R_TYPE  ELF64_R_TYPE
#define ELF_ST_BIND ELF64_ST_BIND
#define ELF_ST_TYPE ELF64_ST_TYPE
#else
#define ELF_R_SYM   ELF32_R_SYM
#define ELF_R_TYPE  ELF32_R_TYPE
#define ELF_ST_BIND ELF32_ST_BIND
#define ELF_ST_TYPE ELF32_ST_TYPE
#endif

/* >>> IMPORTANT NOTE - READ ME BEFORE MODIFYING <<<
 *
 * Do NOT use malloc() and friends or pthread_*() code here.
 * Don't use printf() either; it's caused mysterious memory
 * corruption in the past.
 * The linker runs before we bring up libc and it's easiest
 * to make sure it does not depend on any complex libc features
 *
 * open issues / todo:
 *
 * - are we doing everything we should for ARM_COPY relocations?
 * - cleaner error reporting
 * - after linking, set as much stuff as possible to READONLY
 *   and NOEXEC
 * - PAGE_SIZE and PAGE_MASK are the page size of the running kernel
 *   (linker.h), not the kernel headers' constants
 * - allocate space for soinfo structs dynamically instead of
 *   having a hard limit (64)
 */

static int apkenv_link_image(soinfo *si, unsigned wr_offset);

size_t apkenv_page_size(void)
{
	static size_t page_size;
	if (!page_size)
		page_size = getauxval(AT_PAGESZ);
	return page_size;
}

static int apkenv_socount = 0;
static soinfo apkenv_sopool[SO_MAX];
static soinfo *apkenv_freelist = NULL;
static soinfo *apkenv_solist = &apkenv_libdl_info;
static soinfo *apkenv_sonext = &apkenv_libdl_info;
#if ALLOW_SYMBOLS_FROM_MAIN
static soinfo *apkenv_somain; /* main process, always the one after apkenv_libdl_info */
#endif

bool do_we_have_this_handle(void *handle)
{
	soinfo *si;
	for (si = apkenv_solist; si != NULL; si = si->next) {
		if (si == handle)
			return true;
	}

	return false;
}

static inline int apkenv_validate_soinfo(soinfo *si)
{
	return (si >= apkenv_sopool && si < apkenv_sopool + SO_MAX) ||
	       si == &apkenv_libdl_info;
}

static char apkenv_ldpaths_buf[LDPATH_BUFSIZE];
static const char *apkenv_ldpaths[LDPATH_MAX + 1];

/* set by bionic_android_dlopen_ext for the next library it loads, under apkenv_dl_lock */
void *apkenv_dlext_reserved_addr;
size_t apkenv_dlext_reserved_size;
bool apkenv_dlext_reserved_hint;

static const char *apkenv_ldpreload_names[LDPRELOAD_MAX + 1];

static soinfo *apkenv_preloads[LDPRELOAD_MAX + 1];

#if LINKER_DEBUG
int apkenv_debug_verbosity = 0;
#endif

static int apkenv_pid;

/* This boolean is set if the program being loaded is setuid */
static int apkenv_program_is_setuid;

#if STATS
struct _link_stats apkenv_linker_stats;
#endif

#if COUNT_PAGES
uint32_t apkenv_bitmask[4096];
#endif

#ifndef PT_ARM_EXIDX
#define PT_ARM_EXIDX 0x70000001 /* .ARM.exidx segment */
#endif

static char apkenv_tmp_err_buf[768];
static char apkenv___linker_dl_err_buf[768];
#define DL_ERR(fmt, x...)                                                                     \
	do {                                                                                  \
		format_buffer(apkenv___linker_dl_err_buf, sizeof(apkenv___linker_dl_err_buf), \
			      "%s[%d]: " fmt, __func__, __LINE__, ##x);                       \
		DEBUG("dl_err filled:" fmt "\n", ##x);                                                         \
	} while (0)

const char *apkenv_linker_get_error(void)
{
	return (const char *)&apkenv___linker_dl_err_buf[0];
}

enum {
	WRAPPER_DYNHOOK,
	WRAPPER_THUMB_INJECTION,
	WRAPPER_UNHOOKED,
	WRAPPER_ARM_INJECTION,
};

/*
 * This function is an empty stub where GDB locates a breakpoint to get notified
 * about linker activity.
 */
// extern void __attribute__((noinline)) rtld_db_dlactivity(void);

// static struct r_debug _r_debug = {1, NULL, &rtld_db_dlactivity,
//                                   RT_CONSISTENT, 0};
/* apkenv */
// this will be filled by the main executable (either to &_r_debug, or to the address taken from DT_DEBUG)
struct r_debug *_r_debug_ptr;

#define rtld_db_dlactivity() ((void (*)(void))_r_debug_ptr->r_brk)()

static struct link_map *apkenv_r_debug_head, *apkenv_r_debug_tail;

static pthread_mutex_t apkenv__r_debug_lock = PTHREAD_MUTEX_INITIALIZER;

static void apkenv_insert_soinfo_into_debug_map(soinfo *info)
{
	struct link_map *map;

	/* Copy the necessary fields into the debug structure.
	 */
	map = &(info->linkmap);
	map->l_addr = info->base;
	map->l_name = info->fullpath;
	map->l_ld = (void *)info->dynamic;

	/* Stick the new library at the end of the list.
	 * gdb tends to care more about libc than it does
	 * about leaf libraries, and ordering it this way
	 * reduces the back-and-forth over the wire.
	 */
	if (apkenv_r_debug_tail) {
		apkenv_r_debug_tail->l_next = map;
		map->l_prev = apkenv_r_debug_tail;
		map->l_next = 0;
	} else {
		/* apkenv: for sending to gdb */
		apkenv_r_debug_head = map;
		map->l_prev = 0;
		map->l_next = 0;
	}
	apkenv_r_debug_tail = map;
}

static void apkenv_remove_soinfo_from_debug_map(soinfo *info)
{
	struct link_map *map = &(info->linkmap);

	if (apkenv_r_debug_tail == map)
		apkenv_r_debug_tail = map->l_prev;

	if (map->l_prev)
		map->l_prev->l_next = map->l_next;
	if (map->l_next)
		map->l_next->l_prev = map->l_prev;
}

void apkenv_notify_gdb_of_libraries(void);

static void apkenv_notify_gdb_of_load(soinfo *info)
{
	if (info->flags & FLAG_EXE) {
		// GDB already knows about the main executable
		return;
	}

	pthread_mutex_lock(&apkenv__r_debug_lock);

	_r_debug_ptr->r_state = RT_ADD;
	rtld_db_dlactivity();

	apkenv_insert_soinfo_into_debug_map(info);

	_r_debug_ptr->r_state = RT_CONSISTENT;
	rtld_db_dlactivity();

	apkenv_notify_gdb_of_libraries();
	pthread_mutex_unlock(&apkenv__r_debug_lock);
}

static void apkenv_notify_gdb_of_unload(soinfo *info)
{
	if (info->flags & FLAG_EXE) {
		// GDB already knows about the main executable
		return;
	}

	pthread_mutex_lock(&apkenv__r_debug_lock);

	_r_debug_ptr->r_state = RT_DELETE;
	rtld_db_dlactivity();

	apkenv_remove_soinfo_from_debug_map(info);

	_r_debug_ptr->r_state = RT_CONSISTENT;
	rtld_db_dlactivity();

	apkenv_notify_gdb_of_libraries();
	pthread_mutex_unlock(&apkenv__r_debug_lock);
}

void apkenv_notify_gdb_of_libraries(void)
{
	struct link_map *tmap = _r_debug_ptr->r_map;
	while (tmap->l_next != NULL)
		tmap = tmap->l_next;

	_r_debug_ptr->r_state = RT_ADD;
	rtld_db_dlactivity();

	/* append android libs before notifying gdb */
	tmap->l_next = apkenv_r_debug_head;
	apkenv_r_debug_head->l_prev = tmap;

	_r_debug_ptr->r_state = RT_CONSISTENT;
	rtld_db_dlactivity();

	/* restore so that ld-linux doesn't freak out */
	tmap->l_next = NULL;
}

static soinfo *apkenv_alloc_info(const char *name)
{
	soinfo *si;

	if (strlen(name) >= SOINFO_NAME_LEN) {
		DL_ERR("%5d library name %s too long", apkenv_pid, name);
		return NULL;
	}

	/* The apkenv_freelist is populated when we call apkenv_free_info(), which in turn is
	   done only by dlclose(), which is not likely to be used.
	*/
	if (!apkenv_freelist) {
		if (apkenv_socount == SO_MAX) {
			DL_ERR("%5d too many libraries when loading %s", apkenv_pid, name);
			return NULL;
		}
		apkenv_freelist = apkenv_sopool + apkenv_socount++;
		apkenv_freelist->next = NULL;
	}

	si = apkenv_freelist;
	apkenv_freelist = apkenv_freelist->next;

	/* Make sure we get a clean block of soinfo */
	memset(si, 0, sizeof(soinfo));
	apkenv_strlcpy((char *)si->name, name, sizeof(si->name));
	apkenv_sonext->next = si;
	si->next = NULL;
	si->refcount = 0;
	apkenv_sonext = si;

	TRACE("%5d name %s: allocated soinfo @ %p\n", apkenv_pid, name, si);
	return si;
}

static void apkenv_free_info(soinfo *si)
{
	soinfo *prev = NULL, *trav;

	TRACE("%5d name %s: freeing soinfo @ %p\n", apkenv_pid, si->name, si);

	while (si->tls_index_list != NULL) {
		struct tls_index_list *prev = si->tls_index_list;
		si->tls_index_list = si->tls_index_list->next;
		free(prev);
	}

	for (trav = apkenv_solist; trav != NULL; trav = trav->next) {
		if (trav == si)
			break;
		prev = trav;
	}
	if (trav == NULL) {
		/* si was not ni apkenv_solist */
		DL_ERR("%5d name %s is not in apkenv_solist!", apkenv_pid, si->name);
		return;
	}

	/* prev will never be NULL, because the first entry in apkenv_solist is
	   always the static apkenv_libdl_info.
	*/
	prev->next = si->next;
	if (si == apkenv_sonext)
		apkenv_sonext = prev;
	si->next = apkenv_freelist;
	apkenv_freelist = si;
}

/* For a given PC, find the .so that it belongs to.
 * Returns the base address of the .ARM.exidx section
 * for that .so, and the number of 8-byte entries
 * in that section (via *pcount).
 *
 * Intended to be called by libc's __gnu_Unwind_Find_exidx().
 *
 * This function is exposed via dlfcn.c and libdl.so.
 */
#if defined(__arm__)
_Unwind_Ptr bionic_dl_unwind_find_exidx(_Unwind_Ptr pc, int *pcount)
{
	soinfo *si;
	intptr_t addr = (intptr_t)pc;
	for (si = apkenv_solist; si != 0; si = si->next) {
		if ((addr >= si->base) && (addr < (si->base + si->size))) {
			*pcount = si->ARM_exidx_count;
			return (_Unwind_Ptr)(si->base + (uint64_t)si->ARM_exidx);
		}
	}
	*pcount = 0;
	return NULL;
}
#endif

/* Here, we only have to provide a callback to iterate across all the
 * loaded libraries. gcc_eh does the rest. We also use this ourselves,
 * so compile this even on 32bit arm */
int bionic_dl_iterate_phdr(int (*cb)(struct dl_phdr_info *info, size_t size, void *data),
			   void *data)
{
	soinfo *si;
	struct dl_phdr_info dl_info;
	int rv = 0;
	for (si = apkenv_solist; si != NULL; si = si->next) {
		dl_info.dlpi_addr = si->linkmap.l_addr;
		dl_info.dlpi_name = si->linkmap.l_name;
		dl_info.dlpi_phdr = (void *)si->phdr;
		dl_info.dlpi_phnum = si->phnum;
		if ((rv = cb(&dl_info, sizeof(struct dl_phdr_info), data)) != 0)
			break;
	}
	if (rv)
		return rv;
	else
		return dl_iterate_phdr(cb, data);
}

static inline bool is_gnu_hash(soinfo *si)
{
	return (si->flags & FLAG_GNU_HASH);
}

static uint32_t apkenv_sysvhash(struct symbol_name *symbol_name)
{
	if(!symbol_name->has_sysv_hash) {
		const unsigned char *name = (const unsigned char *)symbol_name->name;
		uint32_t h = 0, g;

		while (*name) {
			h = (h << 4) + *name++;
			g = h & 0xf0000000;
			h ^= g;
			h ^= g >> 24;
		}

		symbol_name->sysv_hash = h;
	}

	return symbol_name->sysv_hash;
}

static uint32_t apkenv_gnuhash(struct symbol_name *symbol_name)
{
	if(!symbol_name->has_gnu_hash) {
		uint32_t h = 5381;
		const unsigned char* name = (const unsigned char *)(symbol_name->name);
		while (*name != 0) {
			h += (h << 5) + *name++; // h*33 + c = h + h * 32 + c = h + h << 5 + c
		}

		symbol_name->gnu_hash = h;
	}

	return symbol_name->gnu_hash;
}

static bool is_symbol_global_and_defined(const soinfo *si, const ElfW(Sym) *s) {
	/* only concern ourselves with global and weak symbol definitions */
	if (ELF_ST_BIND(s->st_info) == STB_GLOBAL ||
	    ELF_ST_BIND(s->st_info) == STB_WEAK) {
		return s->st_shndx != SHN_UNDEF;
	} else if (ELF_ST_BIND(s->st_info) != STB_LOCAL) {
		WARN("unexpected ST_BIND value: %d for '%s' in '%s'",
		     ELF_ST_BIND(s->st_info), si->strtab + s->st_name, si->name);
	}

	return false;
}

static ElfW(Sym) * apkenv__elf_lookup_sysv(soinfo *si, struct symbol_name *symbol_name)
{
	const char *name = symbol_name->name;
	uint32_t hash = apkenv_sysvhash(symbol_name);

	TRACE_TYPE(LOOKUP, "SEARCH %s in %s@%p h=%x(elf) %zd",
	           name, si->name, (void *)si->base, hash, hash % si->nbucket);

	for (uint32_t n = si->bucket[hash % si->nbucket]; n != 0; n = si->chain[n]) {
		ElfW(Sym) *s = si->symtab + n;
		if (!strcmp(si->strtab + s->st_name, name) && is_symbol_global_and_defined(si, s)) {
			TRACE_TYPE(LOOKUP, "FOUND %s in %s (%p) %zd",
			           name, si->name, (void *)(s->st_value), (size_t)(s->st_size));
			return s;
		}
	}

	TRACE_TYPE(LOOKUP, "NOT FOUND %s in %s@%p h=%x(elf) %zd",
	           symbol_name->name, si->name, (void *)si->base, hash, hash % si->nbucket);

	return NULL;
}

static ElfW(Sym) * apkenv__elf_lookup_gnu(soinfo *si, struct symbol_name *symbol_name)
{
	const char *name = symbol_name->name;
	uint32_t hash = apkenv_gnuhash(symbol_name);
	uint32_t h2 = hash >> si->gnu_shift2;
	uint32_t bloom_mask_bits = sizeof(ElfW(Addr))*8;
	uint32_t word_num = (hash / bloom_mask_bits) & si->gnu_maskwords;
	ElfW(Addr) bloom_word = si->gnu_bloom_filter[word_num];

	TRACE_TYPE(LOOKUP, "SEARCH %s in %s@%p h=%x(gnu) %zd",
	           name, si->name, (void *)si->base, hash, hash % si->nbucket);

	// test against bloom filter
	if ((1 & (bloom_word >> (hash % bloom_mask_bits)) & (bloom_word >> (h2 % bloom_mask_bits))) == 0)
		return NULL;

	// bloom test says "probably yes"...
	uint32_t n = si->bucket[hash % si->nbucket];
	if (n == 0)
		return NULL;

	do {
		ElfW(Sym)* s = si->symtab + n;
		if (((si->chain[n] ^ hash) >> 1) == 0 &&
		    strcmp(si->strtab + s->st_name, name) == 0 &&
		    is_symbol_global_and_defined(si, s)) {
			TRACE_TYPE(LOOKUP, "FOUND %s in %s (%p) %zd",
			           name, si->name, (void *)(s->st_value), (size_t)(s->st_size));
			return s;
		}
	} while ((si->chain[n++] & 1) == 0);

	TRACE_TYPE(LOOKUP, "NOT FOUND %s in %s@%p h=%x(gnu) %zd",
	           symbol_name->name, si->name, (void *)si->base, hash, hash % si->nbucket);

	return NULL;
}

static ElfW(Sym) * apkenv__elf_lookup(soinfo *si, struct symbol_name *symbol_name)
{
	return is_gnu_hash(si) ? apkenv__elf_lookup_gnu(si, symbol_name) : apkenv__elf_lookup_sysv(si, symbol_name);
}

const char *apkenv_last_library_used = NULL;

static ElfW(Sym) *
    apkenv__do_lookup(soinfo *si, const char *name, ElfW(Addr) * base)
{
	struct symbol_name symbol_name = { .name = name };
	ElfW(Sym) * s;
	soinfo *lsi = si;
	int i;

	/* Look for symbols in the local scope (the object who is
	 * searching). This happens with C++ templates on i386 for some
	 * reason.
	 *
	 * Notes on weak symbols:
	 * The ELF specs are ambigious about treatment of weak definitions in
	 * dynamic linking.  Some systems return the first definition found
	 * and some the first non-weak definition.   This is system dependent.
	 * Here we return the first definition found for simplicity.  */

	s = apkenv__elf_lookup(si, &symbol_name);
	if (s != NULL)
		goto done;

	/* Next, look for it in the apkenv_preloads list */
	for (i = 0; apkenv_preloads[i] != NULL; i++) {
		lsi = apkenv_preloads[i];
		s = apkenv__elf_lookup(lsi, &symbol_name);
		if (s != NULL)
			goto done;
	}

	for (ElfW(Dyn) *d = si->dynamic; d->d_tag != DT_NULL; d++) {
		if (d->d_tag == DT_NEEDED) {
			lsi = (soinfo *)d->d_un.d_val;
			if (!apkenv_validate_soinfo(lsi)) {
				DL_ERR("%5d bad DT_NEEDED pointer in %s",
				       apkenv_pid, si->name);
				return NULL;
			}

			DEBUG("%5d %s: looking up %s in %s\n",
			      apkenv_pid, si->name, name, lsi->name);
			s = apkenv__elf_lookup(lsi, &symbol_name);
			if ((s != NULL) && (s->st_shndx != SHN_UNDEF))
				goto done;
		}
	}

#if ALLOW_SYMBOLS_FROM_MAIN
	/* If we are resolving relocations while dlopen()ing a library, it's OK for
	 * the library to resolve a symbol that's defined in the executable itself,
	 * although this is rare and is generally a bad idea.
	 */
	if (apkenv_somain) {
		lsi = apkenv_somain;
		DEBUG("%5d %s: looking up %s in executable %s\n",
		      apkenv_pid, si->name, name, lsi->name);
		s = apkenv__elf_lookup(lsi, &symbol_name);
	}
#endif

done:
	if (s != NULL) {
		TRACE_TYPE(LOOKUP, "%5d si %s sym %s s->st_value = 0x%016lx, "
				   "found in %s, base = 0x%016lx\n",
			   apkenv_pid, si->name, name, s->st_value, lsi->name, lsi->base);
		apkenv_last_library_used = lsi->name;
		*base = lsi->base;
		return s;
	}

	return NULL;
}

/* Returns the index of si in the soinfo pool, or -1 if si isn't a soinfo at
   all. The libdl pseudo-soinfo gets the extra slot SO_MAX.
 */
static inline int apkenv_soinfo_slot(soinfo *si)
{
	if (si >= apkenv_sopool && si < apkenv_sopool + SO_MAX)
		return (int)(si - apkenv_sopool);
	else if (si == &apkenv_libdl_info)
		return SO_MAX;
	else
		return -1;
}

/* This is used by dl_sym().  It performs symbol lookup only within the
   specified soinfo object and its dependencies in breadth first order.
 */
ElfW(Sym) * apkenv_lookup_in_library(soinfo **found, const char *name)
{
	soinfo *queue[SO_MAX + 1];
	bool visited[SO_MAX + 1] = { false };
	size_t head = 0;
	size_t tail = 0;

	int root = apkenv_soinfo_slot(*found);
	if (root < 0)
		return NULL;

	visited[root] = true;
	queue[tail++] = *found;

	while (head < tail) {
		soinfo *si = queue[head++];
		ElfW(Sym) *s = apkenv__elf_lookup(si, &(struct symbol_name){ .name = name });
		if (s) {
			*found = si;
			return s;
		}

		if (si->dynamic) {
			for (ElfW(Dyn) *d = si->dynamic; d->d_tag != DT_NULL; d++) {
				if (d->d_tag == DT_NEEDED) {
					soinfo *lsi = (soinfo *)d->d_un.d_val;
					int slot = apkenv_soinfo_slot(lsi);
					if (slot < 0) {
						DL_ERR("%5d bad DT_NEEDED pointer in %s", apkenv_pid, si->name);
					} else if (!visited[slot]) {
						visited[slot] = true;
						queue[tail++] = lsi;
					}
				}
			}
		}
	}

	return NULL;
}

/* This is used by dl_sym().  It performs a global symbol lookup.
 */
ElfW(Sym) * apkenv_lookup(const char *name, soinfo **found, soinfo *start)
{
	struct symbol_name symbol_name = { .name = name };
	ElfW(Sym) *s = NULL;
	soinfo *si;

	if (start == NULL) {
		start = apkenv_solist;
	}

	for (si = start; (s == NULL) && (si != NULL); si = si->next) {
		if (si->flags & FLAG_ERROR)
			continue;
		s = apkenv__elf_lookup(si, &symbol_name);
		if (s != NULL) {
			*found = si;
			break;
		}
	}

	if (s != NULL) {
		TRACE_TYPE(LOOKUP, "%5d %s s->st_value = 0x%016lx, "
				   "si->base = 0x%016lx\n",
			   apkenv_pid, name, s->st_value, si->base);
		return s;
	}

	return NULL;
}

soinfo *apkenv_find_containing_library(const void *addr)
{
	soinfo *si;

	for (si = apkenv_solist; si != NULL; si = si->next) {
		if ((intptr_t)addr >= si->base && (intptr_t)addr - si->base < si->size) {
			return si;
		}
	}

	return NULL;
}

static bool symbol_matches_soaddr(const ElfW(Sym)* sym, ElfW(Addr) soaddr) {
	return sym->st_shndx != SHN_UNDEF &&
	       soaddr >= sym->st_value &&
	       soaddr < sym->st_value + sym->st_size;
}

ElfW(Sym) * apkenv_find_containing_symbol_sysv(const void *addr, soinfo *si)
{
	ElfW(Addr) soaddr = (ElfW(Addr))(addr) - si->base;

	/* Search the library's symbol table for any defined symbol which
	 * contains this address */
	for (size_t i = 0; i < si->nchain; i++) {
		ElfW(Sym) *sym = &si->symtab[i];

		if (symbol_matches_soaddr(sym, soaddr)) {
			return sym;
		}
	}

	return NULL;
}

ElfW(Sym) * apkenv_find_containing_symbol_gnu(const void *addr, soinfo *si)
{
	ElfW(Addr) soaddr = (ElfW(Addr))(addr) - si->base;

	for (size_t i = 0; i < si->nbucket; ++i) {
		uint32_t n = si->bucket[i];

		if (n == 0) {
			continue;
		}

		do {
			ElfW(Sym)* sym = si->symtab + n;
			if (symbol_matches_soaddr(sym, soaddr)) {
				return sym;
			}
		} while ((si->chain[n++] & 1) == 0);
	}

	return NULL;
}

ElfW(Sym) * apkenv_find_containing_symbol(const void *addr, soinfo *si)
{
	return is_gnu_hash(si) ? apkenv_find_containing_symbol_gnu(addr, si) : apkenv_find_containing_symbol_sysv(addr, si);
}

#if 0
static void dump(soinfo *si)
{
	ElfW(Sym) *s = si->symtab;
	unsigned n;

	for(n = 0; n < si->nchain; n++) {
		TRACE("%5d %04d> %016lx: %02x %04x %016lx %016lx %s\n", apkenv_pid, n, s,
		       s->st_info, s->st_shndx, s->st_value, s->st_size,
		       si->strtab + s->st_name);
		s++;
	}
}
#endif

#define SOPATH_MAX 8

static const char *apkenv_sopaths[SOPATH_MAX + 1] = {
	"/vendor/lib",
	"/system/lib",
	/* APKENV_PREFIX "/lib/" APKENV_TARGET "/bionic/", */
#ifdef APKENV_LOCAL_BIONIC_PATH
	APKENV_LOCAL_BIONIC_PATH,
#endif
};

int apkenv_add_sopath(const char *path)
{
	int i;
	for (i = 0; i < SOPATH_MAX; i++) {
		if (apkenv_sopaths[i] == NULL) {
			apkenv_sopaths[i] = path;
			return 0;
		}

		if (strcmp(path, apkenv_sopaths[i]) == 0)
			return 0;
	}

	ERROR("too many apkenv_sopaths\n");
	return -1;
}

/* bionic's kZipFileSeparator: "<zip file>!/<entry>" names a library stored in a zip file (an APK) */
#define ZIP_FILE_SEPARATOR "!/"

static uint32_t apkenv_le16(const uint8_t *p)
{
	return p[0] | (uint32_t)p[1] << 8;
}

static uint32_t apkenv_le32(const uint8_t *p)
{
	return apkenv_le16(p) | apkenv_le16(p + 2) << 16;
}

/* libziparchive's OpenArchiveFd() and FindEntry(): the entry @entry_name in the central directory of the zip
 * file @fd, its compression method, and the offset and size of its data. Zip64 archives are not read. */
static int apkenv_zip_find_entry(int fd, const char *entry_name, uint32_t *method, off_t *offset, off_t *size)
{
	enum { EOCD_LEN = 22, CDE_LEN = 46, LFH_LEN = 30, MAX_COMMENT_LEN = 0xffff };
	struct stat st;
	uint8_t *tail = NULL, *cd = NULL;
	int ret = -1;

	if (fstat(fd, &st) < 0 || st.st_size < EOCD_LEN)
		return -1;
	/* the end of central directory record ends the file, followed only by the archive comment */
	off_t tail_len = MIN(st.st_size, (off_t)EOCD_LEN + MAX_COMMENT_LEN);
	if (!(tail = malloc(tail_len)) || pread(fd, tail, tail_len, st.st_size - tail_len) != tail_len)
		goto out;
	const uint8_t *eocd = NULL;
	for (off_t i = tail_len - EOCD_LEN; i >= 0; i--) {
		if (apkenv_le32(tail + i) == 0x06054b50) {
			eocd = tail + i;
			break;
		}
	}
	if (!eocd)
		goto out;
	uint32_t entries = apkenv_le16(eocd + 10);
	uint32_t cd_size = apkenv_le32(eocd + 12);
	uint32_t cd_offset = apkenv_le32(eocd + 16);
	if (entries == 0xffff || cd_size == 0xffffffff || cd_offset == 0xffffffff) {
		WARN("zip64 archive not supported: entry '%s'\n", entry_name);
		goto out;
	}
	if ((off_t)cd_offset + cd_size > st.st_size)
		goto out;
	if (!(cd = malloc(cd_size ? cd_size : 1)) || pread(fd, cd, cd_size, cd_offset) != (ssize_t)cd_size)
		goto out;

	size_t name_len = strlen(entry_name);
	const uint8_t *p = cd, *end = cd + cd_size;
	for (uint32_t i = 0; i < entries && p + CDE_LEN <= end && apkenv_le32(p) == 0x02014b50; i++) {
		uint32_t file_name_len = apkenv_le16(p + 28);
		const uint8_t *next = p + CDE_LEN + file_name_len + apkenv_le16(p + 30) + apkenv_le16(p + 32);
		if (next > end)
			break;
		if (file_name_len == name_len && !memcmp(p + CDE_LEN, entry_name, name_len)) {
			/* the data follows the local file header, whose name and extra field may differ in length */
			uint8_t lfh[LFH_LEN];
			off_t lfh_offset = apkenv_le32(p + 42);
			if (pread(fd, lfh, LFH_LEN, lfh_offset) != LFH_LEN || apkenv_le32(lfh) != 0x04034b50)
				break;
			*method = apkenv_le16(p + 10);
			*offset = lfh_offset + LFH_LEN + apkenv_le16(lfh + 26) + apkenv_le16(lfh + 28);
			*size = apkenv_le32(p + 24);
			ret = (*offset + *size <= st.st_size) ? 0 : -1;
			break;
		}
		p = next;
	}
out:
	free(cd);
	free(tail);
	return ret;
}

/* bionic's open_library_in_zipfile(): "<zip file>!/<entry>" is loaded from the zip file if the entry is stored
 * (not compressed) at a page-aligned offset, as the extractNativeLibs="false" packaging guarantees */
static int apkenv_open_library_in_zipfile(const char *path, off_t *file_offset, off_t *file_size)
{
	const char *separator = strstr(path, ZIP_FILE_SEPARATOR);
	char buf[512];
	uint32_t method;
	off_t offset, size;
	int fd;

	if (!separator)
		return -1;
	if (apkenv_strlcpy(buf, path, sizeof(buf)) >= sizeof(buf)) {
		WARN("ignoring very long library path: %s\n", path);
		return -1;
	}
	buf[separator - path] = '\0';

	const char *zip_path = buf;
	const char *file_path = &buf[separator - path + 2];
	if ((fd = open(zip_path, O_RDONLY | O_CLOEXEC)) < 0)
		return -1;
	if (apkenv_zip_find_entry(fd, file_path, &method, &offset, &size) != 0) {
		close(fd);
		return -1;
	}
	/* kCompressStored */
	if (method != 0 || (offset % PAGE_SIZE) != 0) {
		TRACE("[ %5d '%s' is not stored page-aligned in the zip file (method %u, offset 0x%lx) ]\n",
		      apkenv_pid, path, method, (long)offset);
		close(fd);
		return -1;
	}
	*file_offset = offset;
	*file_size = size;
	return fd;
}

/* bionic's open_library_at_path(): a path with "!/" names a library in a zip file, else a file */
static int apkenv_open_library_at_path(const char *path, off_t *file_offset, off_t *file_size)
{
	struct stat filestat;
	int fd = -1;

	TRACE("[ %5d apkenv_open_library_at_path called with %s ]\n", apkenv_pid, path);

	if (strstr(path, ZIP_FILE_SEPARATOR))
		fd = apkenv_open_library_in_zipfile(path, file_offset, file_size);

	if (fd < 0 && (stat(path, &filestat) >= 0) && S_ISREG(filestat.st_mode)) {
		if ((fd = open(path, O_RDONLY)) >= 0) {
			*file_offset = 0;
			*file_size = filestat.st_size;
		}
	}

	return fd;
}

/* realpath() of a directory; of one in a zip file ("<zip file>!/lib/x86_64") that of the zip file, as bionic's
 * realpath of a library in a zip file is the zip file's followed by the "!/" part */
static char *apkenv_realpath_dir(const char *dir)
{
	const char *separator = strstr(dir, ZIP_FILE_SEPARATOR);
	if (!separator)
		return realpath(dir, NULL);

	char *zip_path = strndup(dir, separator - dir);
	char *zip_realpath = zip_path ? realpath(zip_path, NULL) : NULL;
	free(zip_path);
	if (!zip_realpath)
		return NULL;
	char *ret = malloc(strlen(zip_realpath) + strlen(separator) + 1);
	if (ret) {
		strcpy(ret, zip_realpath);
		strcat(ret, separator);
	}
	free(zip_realpath);
	return ret;
}

static int apkenv_open_library(const char *name, char *fullpath, off_t *file_offset, off_t *file_size)
{
	int fd;
	char buf[512];
	const char **path;
	int n;

	char *path_normalized_name;
	char *tmp_name;

	TRACE("[ %5d opening %s ]\n", apkenv_pid, name);

	if (name == 0)
		return -1;
	if (strlen(name) > 256)
		return -1;

	strcpy(fullpath, name);

	tmp_name = strdup(name);
	path_normalized_name = apkenv_realpath_dir(dirname(tmp_name));
	free(tmp_name);

	for (path = apkenv_ldpaths; *path; path++) {
		char *ldpath_normalized = NULL;
		const char *wildcard = strpbrk(*path, "*");
		if (wildcard) {
			char *prefix = strndup(*path, wildcard - *path);
			char *resolved_prefix = realpath(prefix, NULL);
			free(prefix);
			if (resolved_prefix) {
				ldpath_normalized = malloc(strlen(resolved_prefix) + strlen(wildcard) + 1);
				strcpy(ldpath_normalized, resolved_prefix);
				strcat(ldpath_normalized, wildcard);
				free(resolved_prefix);
			}
		} else {
			ldpath_normalized = apkenv_realpath_dir(*path);
		}
		if (!ldpath_normalized)
			ldpath_normalized = strdup(*path);
		if (path_normalized_name && ldpath_normalized) {
			TRACE("[ %5d comparing '%s' against '%s' to see if the libary is in BIONIC_LD_LIBRARY_PATH ]\n", apkenv_pid, path_normalized_name, ldpath_normalized);
			if (!fnmatch(ldpath_normalized, path_normalized_name, 0)) {
				if ((fd = apkenv_open_library_at_path(name, file_offset, file_size)) >= 0) {
					free(ldpath_normalized);
					free(path_normalized_name);
					return fd;
				}
			}
			free(ldpath_normalized);
		} else {
			WARN("realpath returned NULL: can't compare path_normalized_name('%s') vs ldpath_normalized('%s')\n", path_normalized_name, ldpath_normalized);
		}

		n = format_buffer(buf, sizeof(buf), "%s/%s", *path, name);
		if (n < 0 || n >= (int)sizeof(buf)) {
			WARN("Ignoring very long library path: %s/%s\n", *path, name);
			continue;
		}
		if ((fd = apkenv_open_library_at_path(buf, file_offset, file_size)) >= 0) {
			strcpy(fullpath, buf);
			if (path_normalized_name)
				free(path_normalized_name);
			return fd;
		}
	}

	free(path_normalized_name);

	for (path = apkenv_sopaths; *path; path++) {
		n = format_buffer(buf, sizeof(buf), "%s/%s", *path, name);
		if (n < 0 || n >= (int)sizeof(buf)) {
			WARN("Ignoring very long library path: %s/%s\n", *path, name);
			continue;
		}
		if ((fd = apkenv_open_library_at_path(buf, file_offset, file_size)) >= 0) {
			strcpy(fullpath, buf);
			return fd;
		}
	}

	return -1;
}

typedef struct {
	long mmap_addr;
	char tag[4]; /* 'P', 'R', 'E', ' ' */
} prelink_info_t;

/* Returns the requested base address if the library is prelinked,
 * and 0 otherwise.  */
static unsigned long
apkenv_is_prelinked(int fd, const char *name, off_t file_end)
{
	prelink_info_t info;

	if (file_end < (off_t)sizeof(info) || pread(fd, &info, sizeof(info), file_end - sizeof(info)) != sizeof(info)) {
		WARN("Could not read prelink_info_t structure for `%s`\n", name);
		return 0;
	}

	if (strncmp(info.tag, "PRE ", 4)) {
		WARN("`%s` is not a prelinked library\n", name);
		return 0;
	}

	return (unsigned long)info.mmap_addr;
}

/* apkenv_verify_elf_object
 *      Verifies if the object @ base is a valid ELF object
 *
 * Args:
 *
 * Returns:
 *       0 on success
 *      -1 if no valid ELF object is found @ base.
 */
static int
apkenv_verify_elf_object(void *base, const char *name)
{
	ElfW(Ehdr) *hdr = (ElfW(Ehdr) *)base;

	if (hdr->e_ident[EI_MAG0] != ELFMAG0)
		return -1;
	if (hdr->e_ident[EI_MAG1] != ELFMAG1)
		return -1;
	if (hdr->e_ident[EI_MAG2] != ELFMAG2)
		return -1;
	if (hdr->e_ident[EI_MAG3] != ELFMAG3)
		return -1;

	/* TODO: make this proper for aarch64 / x86_64 */
	/*#ifdef ANDROID_ARM_LINKER
	    if (hdr->e_machine != EM_ARM) return -1;
	#elif defined(ANDROID_X86_LINKER)
	    if (hdr->e_machine != EM_386) return -1;
	#endif*/
	return 0;
}

/* 16 KiB app compat mode (bionic linker_phdr.cpp and linker_phdr_16kib_compat.cpp, Android 16).
 *
 * A library whose segments are aligned to less than the page size (p_align 4096, built for 4 KiB
 * pages) cannot be mapped from its file on a kernel with larger pages, e.g. the 16 KiB of aarch64
 * kernels such as Asahi Linux's. bionic loads such a library in compat mode: the segments are read
 * into an anonymous mapping that is read-write until the library is linked; then the code (with
 * the RELRO data, if it directly follows the code) becomes read-only and executable. The load bias
 * is shifted so that this boundary falls on a page boundary; if code and data are interleaved,
 * everything stays read-write-executable. Android 16 enables the mode for apps whose libraries are
 * not aligned to 16 KiB; ATL uses it for every such library. */

/* CheckProgramHeaderAlignment() and FixMinAlignFor16KiB(): the smallest alignment of the PT_LOAD
 * segments, and of the end of RELRO if it lies inside a larger first data segment. */
static size_t apkenv_min_load_align(const ElfW(Ehdr) *ehdr)
{
	const ElfW(Phdr) *phdr_table = (const ElfW(Phdr) *)((const unsigned char *)ehdr + ehdr->e_phoff);
	const ElfW(Phdr) *relro = NULL;
	size_t min_align = PAGE_SIZE;
	int relro_count = 0;

	for (int i = 0; i < ehdr->e_phnum; i++) {
		const ElfW(Phdr) *phdr = &phdr_table[i];
		if (phdr->p_type == PT_GNU_RELRO) {
			relro = phdr;
			relro_count++;
		}
		if (phdr->p_type != PT_LOAD || !powerof2(phdr->p_align))
			continue;
		if (phdr->p_align > 1 && phdr->p_align < min_align)
			min_align = phdr->p_align;
	}
	if (relro_count != 1)
		return min_align;
	for (int i = 0; i < ehdr->e_phnum; i++) {
		const ElfW(Phdr) *phdr = &phdr_table[i];
		if (phdr->p_type != PT_LOAD || phdr->p_vaddr != relro->p_vaddr)
			continue;
		if (phdr->p_memsz <= relro->p_memsz)
			break;
		ElfW(Addr) relro_end = relro->p_vaddr + relro->p_memsz;
		size_t relro_align = relro_end & -relro_end;
		if (relro_align >= COMPAT_PAGE_SIZE && relro_align < min_align)
			min_align = relro_align;
		break;
	}
	return min_align;
}

static bool apkenv_needs_16kib_compat(const ElfW(Ehdr) *ehdr)
{
	return PAGE_SIZE > COMPAT_PAGE_SIZE && apkenv_min_load_align(ehdr) < PAGE_SIZE;
}

/* IsEligibleForRXRWAppCompat(): the address (in the library's layout) where the read-write part
 * begins: the end of RELRO if RELRO is the start of the first RW segment, else the start of that
 * segment. False if there is more than one RELRO, the RW segments are not adjacent or RX segments
 * come after RW ones: then the library stays RWX. */
static bool apkenv_compat_rx_rw_boundary(const ElfW(Phdr) *phdr_table, int phnum, ElfW(Addr) *vaddr)
{
	const ElfW(Phdr) *relro = NULL, *last_rx = NULL, *last_rw = NULL, *first_rw = NULL;

	for (int i = 0; i < phnum; i++) {
		if (phdr_table[i].p_type != PT_GNU_RELRO)
			continue;
		if (relro)
			return false;
		relro = &phdr_table[i];
	}
	for (int i = 0; i < phnum; i++) {
		const ElfW(Phdr) *curr = &phdr_table[i];
		const ElfW(Phdr) *prev = i > 0 ? &phdr_table[i - 1] : NULL;
		if (curr->p_type != PT_LOAD)
			continue;
		if ((curr->p_flags & (PF_R | PF_W)) == (PF_R | PF_W)) {
			if (!first_rw)
				first_rw = curr;
			if (last_rw && last_rw != prev)
				return false;
			last_rw = curr;
		} else if ((curr->p_flags & (PF_R | PF_X)) == (PF_R | PF_X)) {
			if (!last_rx || last_rx > last_rw)
				last_rx = curr;
			else
				return false;
		}
	}
	if (!first_rw)
		return false;
	if (!relro) {
		*vaddr = first_rw->p_vaddr & ~(ElfW(Addr))(COMPAT_PAGE_SIZE - 1);
		return true;
	}
	if (first_rw->p_vaddr != relro->p_vaddr)
		return false;
	*vaddr = (relro->p_vaddr + relro->p_memsz + COMPAT_PAGE_SIZE - 1) & ~(ElfW(Addr))(COMPAT_PAGE_SIZE - 1);
	return true;
}

/* apkenv_get_lib_extents
 *      Retrieves the base (*base) address where the ELF object should be
 *      mapped and its overall memory size (*total_sz).
 *
 * Args:
 *      fd: Opened file descriptor for the library
 *      name: The name of the library
 *      _hdr: Pointer to the header page of the library
 *      total_sz: Total size of the memory that should be allocated for
 *                this library
 *
 * Returns:
 *      -1 if there was an error while trying to get the lib extents.
 *         The possible reasons are:
 *             - Could not determine if the library was prelinked.
 *             - The library provided is not a valid ELF object
 *       0 if the library did not request a specific base offset (normal
 *         for non-prelinked libs)
 *     > 0 if the library requests a specific address to be mapped to.
 *         This indicates a pre-linked library.
 */
static intptr_t
apkenv_get_lib_extents(int fd, const char *name, void *__hdr, off_t file_end, size_t *total_sz)
{
	intptr_t req_base;
	intptr_t min_vaddr = 0xffffffff;
	intptr_t max_vaddr = 0;
	unsigned char *_hdr = (unsigned char *)__hdr;
	ElfW(Ehdr) *ehdr = (ElfW(Ehdr) *)_hdr;
	ElfW(Phdr) * phdr;
	int cnt;

	TRACE("[ %5d Computing extents for '%s'. ]\n", apkenv_pid, name);
	if (apkenv_verify_elf_object(_hdr, name) < 0) {
		DL_ERR("%5d - %s is not a valid ELF object", apkenv_pid, name);
		return (intptr_t)-1;
	}

	req_base = (intptr_t)apkenv_is_prelinked(fd, name, file_end);
	if (req_base == (intptr_t)-1)
		return -1;
	else if (req_base != 0) {
		TRACE("[ %5d - Prelinked library '%s' requesting base @ 0x%016lx ]\n",
		      apkenv_pid, name, req_base);
	} else {
		TRACE("[ %5d - Non-prelinked library '%s' found. ]\n", apkenv_pid, name);
	}

	phdr = (ElfW(Phdr) *)(_hdr + ehdr->e_phoff);

	/* find the min/max p_vaddrs from all the PT_LOAD segments so we can
	 * get the range. */
	for (cnt = 0; cnt < ehdr->e_phnum; ++cnt, ++phdr) {
		if (phdr->p_type == PT_LOAD) {
			if ((phdr->p_vaddr + phdr->p_memsz) > max_vaddr)
				max_vaddr = phdr->p_vaddr + phdr->p_memsz;
			if (phdr->p_vaddr < min_vaddr)
				min_vaddr = phdr->p_vaddr;
		}
	}

	if ((min_vaddr == 0xffffffff) && (max_vaddr == 0)) {
		DL_ERR("%5d - No loadable segments found in %s.", apkenv_pid, name);
		return (intptr_t)-1;
	}

	/* truncate min_vaddr down to page boundary */
	min_vaddr &= ~PAGE_MASK;

	/* round max_vaddr up to the next page */
	max_vaddr = (max_vaddr + PAGE_SIZE - 1) & ~PAGE_MASK;

	*total_sz = (max_vaddr - min_vaddr);
	/* ReserveAddressSpace(): room to move the code/data boundary onto a page boundary */
	if (apkenv_needs_16kib_compat(ehdr))
		*total_sz += PAGE_SIZE;
	return (intptr_t)req_base;
}

/* apkenv_reserve_mem_region
 *
 *     This function reserves a chunk of memory to be used for mapping in
 *     a prelinked shared library. We reserve the entire memory region here, and
 *     then the rest of the linker will relocate the individual loadable
 *     segments into the correct locations within this memory range.
 *
 * Args:
 *     si->base: The requested base of the allocation.
 *     si->size: The size of the allocation.
 *
 * Returns:
 *     -1 on failure, and 0 on success.  On success, si->base will contain
 *     the virtual address at which the library will be mapped.
 */

static int apkenv_reserve_mem_region(soinfo *si)
{
	void *base = mmap((void *)si->base, si->size, PROT_NONE,
			  MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (base == MAP_FAILED) {
		DL_ERR("%5d can NOT map (%sprelinked) library '%s' at 0x%016lx "
		       "as requested, will try general pool: %d (%s)",
		       apkenv_pid, (si->base ? "" : "non-"), si->name, si->base,
		       errno, strerror(errno));
		return -1;
	} else if (base != (void *)si->base) {
		DL_ERR("OOPS: %5d %sprelinked library '%s' mapped at 0x%016lx, "
		       "not at 0x%016lx",
		       apkenv_pid, (si->base ? "" : "non-"),
		       si->name, (intptr_t)base, si->base);
		munmap(base, si->size);
		return -1;
	}
	return 0;
}

static int apkenv_alloc_mem_region(soinfo *si)
{
	if (si->base) {
		/* Attempt to mmap a prelinked library. */
		return apkenv_reserve_mem_region(si);
	}

	/* This is not a prelinked library, so we use the kernel's default
	   allocator.
	*/

	void *base = mmap(NULL, si->size, PROT_NONE,
			  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (base == MAP_FAILED) {
		DL_ERR("%5d mmap of library '%s' failed: %d (%s)\n",
		       apkenv_pid, si->name,
		       errno, strerror(errno));
		goto err;
	}
	si->base = (intptr_t)base;
	PRINT("%5d mapped library '%s' to %016lx via kernel allocator.\n",
	      apkenv_pid, si->name, si->base);
	return 0;

err:
	DL_ERR("OOPS: %5d cannot map library '%s'. no vspace available.",
	       apkenv_pid, si->name);
	return -1;
}

#define MAYBE_MAP_FLAG(x, from, to) (((x) & (from)) ? (to) : 0)
#define PFLAGS_TO_PROT(x)	    (MAYBE_MAP_FLAG((x), PF_X, PROT_EXEC) | \
			   MAYBE_MAP_FLAG((x), PF_R, PROT_READ) |           \
			   MAYBE_MAP_FLAG((x), PF_W, PROT_WRITE))
/* apkenv_load_segments
 *
 *     This function loads all the loadable (PT_LOAD) segments into memory
 *     at their appropriate memory offsets off the base address.
 *
 * Args:
 *     fd: Open file descriptor to the library to load.
 *     header: Pointer to a header page that contains the ELF header.
 *             This is needed since we haven't mapped in the real file yet.
 *     si: ptr to soinfo struct describing the shared object.
 *
 * Returns:
 *     0 on success, -1 on failure.
 */
static int
apkenv_load_segments(int fd, off_t file_offset, void *header, soinfo *si)
{
	ElfW(Ehdr) *ehdr = (ElfW(Ehdr) *)header;
	ElfW(Phdr) *phdr = (ElfW(Phdr) *)((unsigned char *)header + ehdr->e_phoff);
	ElfW(Addr) base = (ElfW(Addr))si->base;
	int cnt;
	size_t len;
	ElfW(Addr) tmp;
	unsigned char *pbase;
	unsigned char *extra_base;
	size_t extra_len;
	size_t mapped_end = 0;

	si->wrprotect_start = 0xffffffff;
	si->wrprotect_end = 0;

	bool compat = apkenv_needs_16kib_compat(ehdr);
	if (compat) {
		/* Setup16KiBAppCompat(), ReserveAddressSpace(): the reservation is read-write, the
		 * segments are read into it (CompatMapSegment()); .bss is already zero. */
		ElfW(Addr) rx_rw_boundary;
		si->flags |= FLAG_16K_COMPAT;
		if (apkenv_compat_rx_rw_boundary(phdr, ehdr->e_phnum, &rx_rw_boundary)) {
			base += (PAGE_SIZE - (rx_rw_boundary & PAGE_MASK)) & PAGE_MASK;
			si->base = base;
		} else {
			si->flags |= FLAG_16K_COMPAT_RWX;
			WARN("%5d \"%s\": RX|RW compat loading failed, falling back to RWX compat\n",
			     apkenv_pid, si->name);
		}
		if (mprotect((void *)(si->base & ~PAGE_MASK), si->size, PROT_READ | PROT_WRITE) < 0) {
			DL_ERR("%5d \"%s\": compat loading: mprotect failed: %s", apkenv_pid, si->name, strerror(errno));
			goto fail;
		}
	}

	TRACE("[ %5d - Begin loading segments for '%s' @ 0x%016lx ]\n",
	      apkenv_pid, si->name, (intptr_t)si->base);
	/* Now go through all the PT_LOAD segments and map them into memory
	 * at the appropriate locations. */
	for (cnt = 0; cnt < ehdr->e_phnum; ++cnt, ++phdr) {
		if (phdr->p_type == PT_LOAD && compat) {
			DEBUG_DUMP_PHDR(phdr, "PT_LOAD", apkenv_pid);
			ElfW(Addr) offset = phdr->p_offset & ~(ElfW(Addr))(COMPAT_PAGE_SIZE - 1);
			len = phdr->p_offset + phdr->p_filesz - offset;
			tmp = base + (phdr->p_vaddr & ~(ElfW(Addr))(COMPAT_PAGE_SIZE - 1));
			if (len != 0 && pread(fd, (void *)tmp, len, file_offset + offset) != (ssize_t)len) {
				DL_ERR("%5d Compat loading: \"%s\" failed to read LOAD segment %d: %s",
				       apkenv_pid, si->name, cnt, strerror(errno));
				goto fail;
			}
			/* as for mapped segments below: what has to fit is where the segment ends in the reservation
			 * (which starts at the page below the shifted base) */
			if (base + phdr->p_vaddr + phdr->p_memsz - (si->base & ~PAGE_MASK) > mapped_end)
				mapped_end = base + phdr->p_vaddr + phdr->p_memsz - (si->base & ~PAGE_MASK);
		} else if (phdr->p_type == PT_LOAD) {
			DEBUG_DUMP_PHDR(phdr, "PT_LOAD", apkenv_pid);
			/* we want to map in the segment on a page boundary */
			tmp = base + (phdr->p_vaddr & (~PAGE_MASK));
			/* add the # of bytes we masked off above to the total length. */
			len = phdr->p_filesz + (phdr->p_vaddr & PAGE_MASK);

			TRACE("[ %d - Trying to load segment from '%s' @ 0x%016lx "
			      "(0x%016lx). p_vaddr=0x%016lx p_offset=0x%016lx ]\n",
			      apkenv_pid, si->name,
			      tmp, len, phdr->p_vaddr, phdr->p_offset);
			if (len != 0) {
				pbase = mmap((void *)tmp, len, PFLAGS_TO_PROT(phdr->p_flags),
					     MAP_PRIVATE | MAP_FIXED, fd,
					     file_offset + (phdr->p_offset & (~PAGE_MASK)));
				if (pbase == MAP_FAILED) {
					DL_ERR("%d failed to map segment from '%s' @ 0x%016lx (0x%016lx). "
					       "p_vaddr=0x%016lx p_offset=0x%016lx",
					       apkenv_pid, si->name,
					       tmp, len, phdr->p_vaddr, phdr->p_offset);
					goto fail;
				}

				/* If 'len' didn't end on page boundary, and it's a writable
				 * segment, zero-fill the rest. */
				if ((len & PAGE_MASK) && (phdr->p_flags & PF_W))
					memset((void *)(pbase + len), 0, PAGE_SIZE - (len & PAGE_MASK));
			}
			/* Check to see if we need to extend the map for this segment to
			 * cover the diff between filesz and memsz (i.e. for bss).
			 *
			 *  base           _+---------------------+  page boundary
			 *                  .                     .
			 *                  |                     |
			 *                  .                     .
			 *  pbase          _+---------------------+  page boundary
			 *                  |                     |
			 *                  .                     .
			 *  base + p_vaddr _|                     |
			 *                  . \          \        .
			 *                  . | filesz   |        .
			 *  pbase + len    _| /          |        |
			 *     <0 pad>      .            .        .
			 *  extra_base     _+------------|--------+  page boundary
			 *               /  .            .        .
			 *               |  .            .        .
			 *               |  +------------|--------+  page boundary
			 *  extra_len->  |  |            |        |
			 *               |  .            | memsz  .
			 *               |  .            |        .
			 *               \ _|            /        |
			 *                  .                     .
			 *                  |                     |
			 *                 _+---------------------+  page boundary
			 */
			if (len != 0)
				tmp = (ElfW(Addr))(((intptr_t)pbase + len + PAGE_SIZE - 1) & (~PAGE_MASK));

			if (tmp < (base + phdr->p_vaddr + phdr->p_memsz)) {
				extra_len = base + phdr->p_vaddr + phdr->p_memsz - tmp;
				TRACE("[ %5d - Need to extend segment from '%s' @ 0x%016lx "
				      "(0x%016lx) ]\n",
				      apkenv_pid, si->name, tmp, extra_len);
				/* map in the extra page(s) as anonymous into the range.
				 * This is probably not necessary as we already mapped in
				 * the entire region previously, but we just want to be
				 * sure. This will also set the right flags on the region
				 * (though we can probably accomplish the same thing with
				 * mprotect).
				 */
				extra_base = mmap((void *)tmp, extra_len,
						  PFLAGS_TO_PROT(phdr->p_flags),
						  MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS,
						  -1, 0);
				if (extra_base == MAP_FAILED) {
					DL_ERR("[ %5d - failed to extend segment from '%s' @ 0x%016lx"
					       " (0x%016lx) ]",
					       apkenv_pid, si->name, tmp,
					       extra_len);
					goto fail;
				}
				/* TODO: Check if we need to memset-0 this region.
				 * Anonymous mappings are zero-filled copy-on-writes, so we
				 * shouldn't need to. */
				TRACE("[ %5d - Segment from '%s' extended @ 0x%016lx "
				      "(0x%016lx)\n",
				      apkenv_pid, si->name, (uint64_t)extra_base,
				      extra_len);
			}

			if (len == 0)
				pbase = extra_base;

			/* set the len here to show the full extent of the segment we
			 * just loaded, mostly for debugging */
			len = (((intptr_t)base + phdr->p_vaddr + phdr->p_memsz +
				PAGE_SIZE - 1) &
			       (~PAGE_MASK)) -
			      (intptr_t)pbase;
			TRACE("[ %5d - Successfully loaded segment from '%s' @ 0x%016lx "
			      "(0x%016lx). p_vaddr=0x%016lx p_offset=0x%016lx\n",
			      apkenv_pid, si->name,
			      (uint64_t)pbase, len, phdr->p_vaddr, phdr->p_offset);
			/* segments may share a page (one ends and the next begins in it), so their page-rounded lengths
			 * add up to more than the region: what has to fit is where the last one ends */
			if ((intptr_t)pbase + len - base > mapped_end)
				mapped_end = (intptr_t)pbase + len - base;
			/* Make the section writable just in case we'll have to write to
			 * it during relocation (i.e. text segment). However, we will
			 * remember what range of addresses should be write protected.
			 *
			 */
			if (!(phdr->p_flags & PF_W)) {
				if ((intptr_t)pbase < si->wrprotect_start)
					si->wrprotect_start = (intptr_t)pbase;
				if (((intptr_t)pbase + len) > si->wrprotect_end)
					si->wrprotect_end = (intptr_t)pbase + len;
				mprotect(pbase, len,
					 PFLAGS_TO_PROT(phdr->p_flags) | PROT_WRITE);
			}
		} else if (phdr->p_type == PT_DYNAMIC) {
			DEBUG_DUMP_PHDR(phdr, "PT_DYNAMIC", apkenv_pid);
			/* this segment contains the dynamic linking information */
			si->dynamic = (ElfW(Dyn) *)(base + phdr->p_vaddr);
		} else if (phdr->p_type == PT_GNU_RELRO) {
			if ((phdr->p_vaddr >= si->size) || ((phdr->p_vaddr + phdr->p_memsz) > si->size) || ((base + phdr->p_vaddr + phdr->p_memsz) < base)) {
				DL_ERR("%d invalid GNU_RELRO in '%s' "
				       "p_vaddr=0x%016lx p_memsz=0x%016lx",
				       apkenv_pid, si->name,
				       phdr->p_vaddr, phdr->p_memsz);
				goto fail;
			}
			si->gnu_relro_start = (ElfW(Addr))(base + phdr->p_vaddr);
			si->gnu_relro_len = (size_t)phdr->p_memsz;
		} else {
#if defined(__arm__)
			if (phdr->p_type == PT_ARM_EXIDX) {
				DEBUG_DUMP_PHDR(phdr, "PT_ARM_EXIDX", apkenv_pid);
				/* exidx entries (used for stack unwinding) are 8 bytes each.
				 */
				si->ARM_exidx = (ElfW(Addr) *)phdr->p_vaddr;
				si->ARM_exidx_count = phdr->p_memsz / 8;
			}
#endif
		}
	}

	/* Sanity check */
	if (mapped_end > si->size) {
		DL_ERR("%5d - Mapped segments from '%s' end at 0x%016lx, "
		       "beyond what was allocated (0x%016lx). THIS IS BAD!",
		       apkenv_pid, si->name, mapped_end, si->size);
		goto fail;
	}

	TRACE("[ %5d - Finish loading segments for '%s' @ 0x%016lx. "
	      "Total memory footprint: 0x%016lx bytes ]\n",
	      apkenv_pid, si->name,
	      si->base, si->size);
	return 0;

fail:
	/* We can just blindly unmap the entire region even though some things
	 * were mapped in originally with anonymous and others could have been
	 * been mapped in from the file before we failed. The kernel will unmap
	 * all the pages in the range, irrespective of how they got there.
	 */
	munmap((void *)(si->base & ~PAGE_MASK), si->size);
	si->flags |= FLAG_ERROR;
	return -1;
}

/* TODO: Implement this to take care of the fact that Android ARM
 * ELF objects shove everything into a single loadable segment that has the
 * write bit set. wr_offset is then used to set non-(data|bss) pages to be
 * non-writable.
 */
#if 0
static unsigned
get_wr_offset(int fd, const char *name, ElfW(Ehdr) *ehdr)
{
    ElfW(Shdr) *shdr_start;
    ElfW(Shdr) *shdr;
    int shdr_sz = ehdr->e_shnum * sizeof(ElfW(Shdr));
    int cnt;
    unsigned wr_offset = 0xffffffff;

    shdr_start = mmap(0, shdr_sz, PROT_READ, MAP_PRIVATE, fd,
                      ehdr->e_shoff & (~PAGE_MASK));
    if (shdr_start == MAP_FAILED) {
        WARN("%5d - Could not read section header info from '%s'. Will not "
             "not be able to determine write-protect offset.\n", apkenv_pid, name);
        return (unsigned)-1;
    }

    for(cnt = 0, shdr = shdr_start; cnt < ehdr->e_shnum; ++cnt, ++shdr) {
        if ((shdr->sh_type != SHT_NULL) && (shdr->sh_flags & SHF_WRITE) &&
            (shdr->sh_addr < wr_offset)) {
            wr_offset = shdr->sh_addr;
        }
    }

    munmap(shdr_start, shdr_sz);
    return wr_offset;
}
#endif

static soinfo *
apkenv_load_library(const char *name, const bool try_glibc, int glibc_flag, void **_glibc_handle)
{
	char fullpath[512];
	/* a library in a zip file is the part of the file at file_offset (page-aligned) */
	off_t file_offset = 0, file_size = 0;
	int fd = apkenv_open_library(name, fullpath, &file_offset, &file_size);
	int cnt;
	size_t ext_sz;
	size_t req_base;
	const char *bname;
	soinfo *si = NULL;
	ElfW(Ehdr) * hdr;

	if (fd == -1) {
		if (try_glibc) {
			if (!(glibc_flag & (RTLD_LAZY | RTLD_NOW)))
				glibc_flag |= RTLD_NOW;
			if (!_glibc_handle)
				glibc_flag |= RTLD_GLOBAL;
			void *glibc_handle;
			if (glibc_handle = dlopen(name, glibc_flag)) {
				if (_glibc_handle)
					*_glibc_handle = glibc_handle;
				DEBUG("Loaded %s with glibc dlopen\n", name);
				return NULL;
			} else {
				DEBUG("failed to load %s with glibc dlopen (error: %s)\n", name, dlerror());
			}
		}
		DL_ERR("shim bionic linker: library '%s' not found", name);

		return NULL;
	}

	off_t end = file_size;

	uint8_t *bytes;
	if (!(bytes = calloc(1, end))) {
		DL_ERR("calloc() failed!");
		goto fail;
	}

	/* We have to read the ELF header to figure out what to do with this image
	 */
	if ((cnt = pread(fd, bytes, end, file_offset)) < 0) {
		DL_ERR("read() failed!");
		goto fail;
	}

	/* Parse the ELF header and get the size of the memory footprint for
	 * the library */
	req_base = apkenv_get_lib_extents(fd, name, bytes, file_offset + file_size, &ext_sz);
	if (req_base == (intptr_t)-1)
		goto fail;

	/* android_dlopen_ext(ANDROID_DLEXT_RESERVED_ADDRESS[_HINT]): like the bionic linker
	 * (ElfReader::ReserveAddressSpace), load the requested library into the caller's reserved
	 * region if it fits; without _HINT a region that is too small is an error. It applies to
	 * this library only, not to its DT_NEEDED libraries. */
	if (apkenv_dlext_reserved_addr) {
		void *reserved_addr = apkenv_dlext_reserved_addr;
		size_t reserved_size = apkenv_dlext_reserved_size;
		bool hint = apkenv_dlext_reserved_hint;
		apkenv_dlext_reserved_addr = NULL;
		if (ext_sz <= reserved_size) {
			req_base = (intptr_t)reserved_addr;
		} else if (!hint) {
			DL_ERR("reserved address space %zd smaller than %zd bytes needed for \"%s\"",
			       reserved_size, ext_sz, name);
			goto fail;
		}
	}
	TRACE("[ %5d - '%s' (%s) wants base=0x%016lx sz=0x%016lx ]\n", apkenv_pid, name,
	      (req_base ? "prelinked" : "not pre-linked"), req_base, ext_sz);

	/* Now configure the soinfo struct where we'll store all of our data
	 * for the ELF object. If the loading fails, we waste the entry, but
	 * same thing would happen if we failed during linking. Configuring the
	 * soinfo struct here is a lot more convenient.
	 */
	bname = strrchr(name, '/');
	si = apkenv_alloc_info(bname ? bname + 1 : name);
	if (si == NULL)
		goto fail;

	/* apkenv */
	strncpy(si->fullpath, fullpath, sizeof(si->fullpath));
	si->fullpath[sizeof(si->fullpath) - 1] = 0;

	/* Carve out a chunk of memory where we will map in the individual
	 * segments */
	si->base = req_base;
	si->size = ext_sz;
	si->flags = 0;
	si->entry = 0;
	si->dynamic = (ElfW(Dyn) *)-1;
	if (apkenv_alloc_mem_region(si) < 0)
		goto fail;

	TRACE("[ %5d allocated memory for %s @ %p (0x%016lx) ]\n",
	      apkenv_pid, name, (void *)si->base, ext_sz);

	/* Now actually load the library's segments into right places in memory */
	if (apkenv_load_segments(fd, file_offset, bytes, si) < 0) {
		goto fail;
	}

	/* this might not be right. Technically, we don't even need this info
	 * once we go through 'apkenv_load_segments'. */
	hdr = (ElfW(Ehdr) *)si->base;
	si->phdr = (ElfW(Phdr) *)((unsigned char *)si->base + hdr->e_phoff);
	si->phnum = hdr->e_phnum;
	/**/

	close(fd);
	return si;

fail:
	if (si)
		apkenv_free_info(si);
	close(fd);
	return NULL;
}

static soinfo *
apkenv_init_library(soinfo *si)
{
	unsigned wr_offset = 0xffffffff; // this is not used...?

	/* At this point we know that whatever is loaded @ base is a valid ELF
	 * shared library whose segments are properly mapped in. */
	TRACE("[ %5d apkenv_init_library base=0x%016lx sz=0x%016lx name='%s') ]\n",
	      apkenv_pid, si->base, si->size, si->name);
	if (apkenv_link_image(si, wr_offset)) {
		/* We failed to link.  However, we can only restore libbase
		** if no additional libraries have moved it since we updated it.
		*/
		munmap((void *)(si->base & ~PAGE_MASK), si->size);
		return NULL;
	}

	return si;
}

extern struct override_map lib_override_map;

soinfo *apkenv_find_library(const char *name, const bool try_glibc, int glibc_flag, void **glibc_handle)
{
	soinfo *si;
	const char *bname;

#if ALLOW_SYMBOLS_FROM_MAIN
	if (name == NULL)
		return apkenv_somain;
#else
	if (name == NULL)
		return NULL;
#endif

	// some libraries have `/system/lib/{name}` in DT_NEEDED, just strip the prefix
	const char *prefix = "/system/lib/";
	const int prefix_len = strlen(prefix);
	const char *prefix64 = "/system/lib64/";
	const int prefix64_len = strlen(prefix64);

	if(!strncmp(name, prefix, prefix_len))
		name += prefix_len;
	else if(!strncmp(name, prefix64, prefix64_len))
		name += prefix64_len;

	for(int i = 0; i < lib_override_map.len; i++) {
		if(!strcmp(lib_override_map.overrides[i].from, name)) {
			name = lib_override_map.overrides[i].to;
			break;
		}
	}

	bname = strrchr(name, '/');
	bname = bname ? bname + 1 : name;

	for (si = apkenv_solist; si != 0; si = si->next) {
		/* as bionic's linker: a loaded library also answers to its DT_SONAME (MJ PDF loads libmodpdfium.so,
		 * whose soname libpdfium.so is what libjniPdfium.so needs) */
		if (!strcmp(bname, si->name) || (si->soname_off && si->strtab && (si->flags & FLAG_LINKED) &&
		                                  !strcmp(bname, si->strtab + si->soname_off))) {
			if (si->flags & FLAG_ERROR) {
				DL_ERR("%5d '%s' failed to load previously", apkenv_pid, bname);
				return NULL;
			}
			if (si->flags & FLAG_LINKED)
				return si;
			DL_ERR("OOPS: %5d recursive link to '%s'", apkenv_pid, si->name);
			return NULL;
		}
	}

	TRACE("[ %5d '%s' has not been loaded yet.  Locating...]\n", apkenv_pid, name);
	if (!(si = apkenv_load_library(name, try_glibc, glibc_flag, glibc_handle)) || !(si = apkenv_init_library(si)))
		return NULL;

	if (!strcmp(bname, "libstdc++.so")) {
		soinfo *found = si;
		ElfW(Sym) *sym = apkenv_lookup_in_library(&found, "__cxa_demangle");
		if (sym && ELF_ST_BIND(sym->st_info) == STB_GLOBAL && sym->st_shndx != 0)
			wrapper_set_cpp_demangler((void *)(intptr_t)(sym->st_value + found->base));
	}

	return si;
}

/* TODO:
 *   notify gdb of unload
 *   for non-prelinked libraries, find a way to decrement libbase
 */
static void apkenv_call_destructors(soinfo *si);
unsigned int apkenv_unload_library(soinfo *si)
{
	/* libdl's soinfo is static: no mapping, no dynamic section. Like bionic's (get_libdl_info(), its own load group),
	 * it is never unloaded, neither by dlclose() of its handle nor as DT_NEEDED of an unloaded library (which also
	 * gets it for a library that was not found, see apkenv_link_image()). */
	if (si == &apkenv_libdl_info) {
		if (si->refcount > 1)
			si->refcount--;
		return si->refcount;
	}

	if (si->refcount == 1) {
		TRACE("%5d unloading '%s'\n", apkenv_pid, si->name);
		apkenv_call_destructors(si);

		/*
		 * Make sure that we undo the PT_GNU_RELRO protections we added
		 * in apkenv_link_image. This is needed to undo the DT_NEEDED hack below.
		 */
		if ((si->flags & FLAG_16K_COMPAT) && (si->gnu_relro_start != 0) && (si->gnu_relro_len != 0)) {
			/* compat mode: RELRO lies in the read-only executable part (see apkenv_link_image()) */
			ElfW(Addr) start = (si->gnu_relro_start & ~PAGE_MASK);
			size_t len = (si->gnu_relro_start - start) + si->gnu_relro_len;
			if (mprotect((void *)start, len, PROT_READ | PROT_WRITE | PROT_EXEC) < 0)
				DL_ERR("%5d %s: could not undo GNU_RELRO protections. "
				       "Expect a crash soon. errno=%d (%s)",
				       apkenv_pid, si->name, errno, strerror(errno));
		} else if ((si->gnu_relro_start != 0) && (si->gnu_relro_len != 0)) {
			ElfW(Addr) start = (si->gnu_relro_start & ~PAGE_MASK);
			size_t len = (si->gnu_relro_start - start) + si->gnu_relro_len;
			if (mprotect((void *)start, len, PROT_READ | PROT_WRITE) < 0)
				DL_ERR("%5d %s: could not undo GNU_RELRO protections. "
				       "Expect a crash soon. errno=%d (%s)",
				       apkenv_pid, si->name, errno, strerror(errno));
		}

		for (ElfW(Dyn) *d = si->dynamic; d->d_tag != DT_NULL; d++) {
			if (d->d_tag == DT_NEEDED) {
				soinfo *lsi = (soinfo *)d->d_un.d_val;

				// The next line will segfault if the we don't undo the
				// PT_GNU_RELRO protections (see comments above and in
				// apkenv_link_image().
				d->d_un.d_val = 0;

				if (apkenv_validate_soinfo(lsi)) {
					TRACE("%5d %s needs to unload %s\n", apkenv_pid,
					      si->name, lsi->name);
					apkenv_unload_library(lsi);
				} else
					DL_ERR("%5d %s: could not unload dependent library",
					       apkenv_pid, si->name);
			}
		}

		munmap((void *)(si->base & ~PAGE_MASK), si->size);
		apkenv_notify_gdb_of_unload(si);
		apkenv_free_info(si);
		si->refcount = 0;
	} else {
		si->refcount--;
		PRINT("%5d not unloading '%s', decrementing refcount to %lu\n",
		      apkenv_pid, si->name, si->refcount);
	}
	return si->refcount;
}

#ifndef MIN
#define MIN(a, b) (((a) < (b)) ? (a) : (b))
#endif

/* --- TODO: move this into wrapper.c and use it to get rid of that file's dependency on magic assembly */

#ifndef __PIC__
#error position-independent code generation is needed to support copyable functions
#endif

// NOTE: to make this more general, it would be nice to be able to specify return type and parameter
// list, but we don't need that here
// NOTE: a copyable function cannot access static variables, because position-independent code uses
// relative offsets to reference those; anything it might need to access has to be passed to it using
// the adjacent_variable located next to the function in it's custom section (and therefore next
// to a copy of the function in a copy of that section)
// this will probably be a pointer-to-a-structure, and in fact our code currently assumes
// that sizeof(adjacent_variable_type) is sizeof(void *)
// NOTE: calling a copyable function at it's original address will have FUNC_ADJ_VAR
// return NULL, and you can't really call any external functions when FUNC_ADJ_VAR is NULL,
// so this should be avoided (also, is the section even executable?)
// NOTE: `;#` serves as a hack to comment out section parameters which would otherwise cause a conflict
// NOTE: alignment to 4 KiB is used to fix an issue where aarch64 used `adrp` and gets an incorrect address in the new location:
// adrp works on 4 KiB pages whatever the kernel's page size, and the copies (mmap()) are aligned to at least that

#define FUNC_ADJ_VAR(func_name) (func_name##_adj_data)

#define COPYABLE_FUNC(func_name)                                                                                                                                                            \
	extern const char __start_##func_name##_section;                                                                                                                                    \
	extern const char __stop_##func_name##_section;                                                                                                                                     \
	static void *func_name##_adj_data __attribute__((no_reorder)) __attribute__((section(#func_name "_section,\"a\";##"))) __attribute__((__used__)) __attribute__((aligned(4096))) = NULL; \
	void __attribute__((no_reorder)) __attribute__((section(#func_name "_section,\"a\";#"))) __attribute__((__used__)) __attribute__((optimize("O0"))) __attribute__((no_stack_protector)) func_name(void)

void *alloc_executable_memory(size_t size)
{
	void *ptr = mmap(0, size,
			 PROT_READ | PROT_WRITE | PROT_EXEC,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (ptr == (void *)-1) {
		perror("mmap");
		return NULL;
	}
	return ptr;
}

typedef void (*funcptr)(void);

#define make_copy_of_function(func, data) _make_copy_of_function(func, &func##_adj_data, data, &__start_##func##_section, &__stop_##func##_section)

funcptr _make_copy_of_function(funcptr func, void *func_adj_data_addr, void *data, const void *func_section_start, const void *func_section_end)
{
	size_t sizeof_func_section = func_section_end - func_section_start;
	size_t func_off = (intptr_t)func - (intptr_t)func_section_start;
	size_t adj_var_off = (intptr_t)func_adj_data_addr - (intptr_t)func_section_start;

	void *testfuncsection_copy = alloc_executable_memory(sizeof_func_section);
	memcpy(testfuncsection_copy, func_section_start, sizeof_func_section);
	funcptr func_copy = (void *)((intptr_t)testfuncsection_copy + func_off);
	void **adj_var_ptr = (void **)((intptr_t)testfuncsection_copy + adj_var_off);

	*adj_var_ptr = data;

	return func_copy;
}

/* --- end of to-move code */

struct stub_func_adj_data {
	void (*print_missing_func_and_exit)(const char *sym_name);
	const char *orig_func_name;
};

COPYABLE_FUNC(symbol_not_linked_stub)
{
	struct stub_func_adj_data *adj_data = FUNC_ADJ_VAR(symbol_not_linked_stub);
	adj_data->print_missing_func_and_exit(adj_data->orig_func_name);
}

/* FIXME: figure out how to put this in dlfcn.h */
int bionic_dladdr(const void *addr, Dl_info *info);

void print_backtrace()
{
	unw_context_t context;
	unw_cursor_t cursor;
	unw_getcontext(&context);
	unw_init_local(&cursor, &context);

	/* print a simple backtrace; obviously gdb will do better */
	printf("simple backtrace:\n");

	/* unwind info is in ELF sections, so we need to make sure libunwind knows about the elf files loaded by our linker */
	unw_set_iterate_phdr_function(unw_local_addr_space, &bionic_dl_iterate_phdr);

	do {
		unw_word_t offset, pc;
		char sym[4096];
		if (unw_get_reg(&cursor, UNW_REG_IP, &pc))
			printf("ERROR: cannot read program counter\n");

		printf("0x%lx: ", pc);

		if (unw_get_proc_name(&cursor, sym, sizeof(sym), &offset) == 0) {
			printf("(%s+0x%lx) via unw_get_proc_name\n", sym, offset);
		} else {
			Dl_info info = {0};
			bionic_dladdr((void *)pc, &info);
			size_t rel_pc = (void *)pc - info.dli_fbase;

			if(info.dli_fname) {
				printf("[0x%zx]", rel_pc);
				if (info.dli_sname)
					printf(" (%s+0x%zx)", info.dli_sname, (size_t)info.dli_fbase - (size_t)info.dli_saddr);
				printf(" in %s\n", info.dli_fname);
			} else {
				printf("-- no symbol name found\n");
			}
		}
	} while (unw_step(&cursor) > 0);

	printf("--- end of backtrace; if you can reproduce this, you should use gdb to get a better one\n");
}

void print_missing_func_and_exit(const char *sym_name)
{
	printf("ABORTING: LINKER_DIE_AT_RUNTIME was set, and someone called a function which we weren't able to link (symbol name: >%s<)\n", sym_name);

	print_backtrace();
	printf("NOTE: if unwinding through the stub failed, you can use `LINKER_DIE_AT_RUNTIME=backtrace` which doesn't use self-modifying code\n");
	exit(1);
}

void backtrace_stub_func()
{
	printf("ABORTING: LINKER_DIE_AT_RUNTIME=backtrace was set, and someone called a function which we weren't able to link.\nL"
	       "NOTE: use LINKER_DIE_AT_RUNTIME= (without backtrace) to get the symbol name\n");
	print_backtrace();

	exit(1);
}

static ElfW(Addr) prepare_stub_func(const char* sym_name) {
	struct stub_func_adj_data *data = malloc(sizeof(struct stub_func_adj_data));
	data->print_missing_func_and_exit = &print_missing_func_and_exit;
	data->orig_func_name = sym_name;
	return (intptr_t)make_copy_of_function(symbol_not_linked_stub, data);
}

#ifdef USE_RELA
#define REL_TYPE ElfW(Rela)
#else
#define REL_TYPE ElfW(Rel)
#endif


static inline ElfW(Addr) get_addend(REL_TYPE *rel) {
#if defined(USE_RELA)
	return rel->r_addend;
#else
	return 0;
#endif
}

/* dlsym(RTLD_DEFAULT) walks glibc's global scope, every host library, and for a name none of them has (most
 * bionic_ names) it looks into each one: ~2.3 us per lookup, 1 800 lookups for VLC's libvlc.so alone. Libraries
 * ask for the same names (malloc, memcpy, bionic_malloc...), so the answer is kept per name, for as long as the
 * set of host libraries is the same: glibc counts loads and unloads (dlpi_adds, dlpi_subs), any change drops
 * every kept answer. Not seen by the counters: a library loaded RTLD_LOCAL and later made global again with
 * RTLD_NOLOAD | RTLD_GLOBAL; with ANDROID_LOG_TAGS set (debug) each kept answer is checked against a live
 * lookup and a difference is logged. */
#define GLOBAL_SYM_BUCKETS 8192
struct global_sym {
	struct global_sym *next;
	void *addr;
	char name[];
};
static struct global_sym **global_syms;
static unsigned long long global_syms_adds, global_syms_subs;
static pthread_mutex_t global_syms_lock = PTHREAD_MUTEX_INITIALIZER;

struct load_counts {
	unsigned long long adds, subs;
	bool known;
};

static int load_counts_cb(struct dl_phdr_info *info, size_t size, void *data)
{
	struct load_counts *c = data;
	c->known = size >= offsetof(struct dl_phdr_info, dlpi_subs) + sizeof(info->dlpi_subs);
	if (c->known) {
		c->adds = info->dlpi_adds;
		c->subs = info->dlpi_subs;
	}
	return 1;
}

static void global_syms_drop(void)
{
	for (size_t i = 0; i < GLOBAL_SYM_BUCKETS; i++) {
		struct global_sym *e = global_syms[i];
		while (e) {
			struct global_sym *next = e->next;
			free(e);
			e = next;
		}
		global_syms[i] = NULL;
	}
}

void *apkenv_global_dlsym(const char *name)
{
	struct load_counts c = {0};
	dl_iterate_phdr(load_counts_cb, &c);
	if (!c.known)
		return dlsym(RTLD_DEFAULT, name);
	uint32_t h = 5381;
	for (const char *p = name; *p; p++)
		h = h * 33 + (unsigned char)*p;
	h %= GLOBAL_SYM_BUCKETS;

	pthread_mutex_lock(&global_syms_lock);
	if (!global_syms)
		global_syms = calloc(GLOBAL_SYM_BUCKETS, sizeof(*global_syms));
	if (global_syms && (c.adds != global_syms_adds || c.subs != global_syms_subs)) {
		global_syms_drop();
		global_syms_adds = c.adds;
		global_syms_subs = c.subs;
	}
	struct global_sym *e = global_syms ? global_syms[h] : NULL;
	while (e && strcmp(e->name, name))
		e = e->next;
	pthread_mutex_unlock(&global_syms_lock);
	if (e) {
		if (android_log_below_info_wanted()) {
			void *live = dlsym(RTLD_DEFAULT, name);
			if (live != e->addr) {
				WARN("kept dlsym(RTLD_DEFAULT, %s) %p differs from the live lookup %p\n", name, e->addr, live);
				return live;
			}
		}
		return e->addr;
	}

	void *addr = dlsym(RTLD_DEFAULT, name);
	size_t len = strlen(name) + 1;
	e = malloc(sizeof(*e) + len);
	if (!e)
		return addr;
	e->addr = addr;
	memcpy(e->name, name, len);
	pthread_mutex_lock(&global_syms_lock);
	/* the host libraries may have changed meanwhile: keep the answer only for the set it was asked in */
	if (global_syms && c.adds == global_syms_adds && c.subs == global_syms_subs) {
		e->next = global_syms[h];
		global_syms[h] = e;
		e = NULL;
	}
	pthread_mutex_unlock(&global_syms_lock);
	free(e);
	return addr;
}

static bool die_because_of_missing_symbols = false;

static int apkenv_reloc_library(soinfo *si, REL_TYPE *rel, size_t count)
{
	ElfW(Sym) *s;
	ElfW(Addr) base;

	for (size_t idx = 0; idx < count; ++idx, ++rel) {

		uint32_t type = ELF_R_TYPE(rel->r_info);
		ElfW(Addr) sym = ELF_R_SYM(rel->r_info);

		ElfW(Addr) reloc = (ElfW(Addr))(rel->r_offset + si->base);
		ElfW(Addr) sym_addr = 0;
		const char *sym_name = NULL;
		char wrap_sym_name[1024] = {'b', 'i', 'o', 'n', 'i', 'c', '_'};

		DEBUG("Processing '%s' relocation at index %zd", si->name, idx);

		if (type == R_GENERIC_NONE) {
			continue;
		}

		if (sym != 0) {
			sym_name = (const char *)(si->strtab + si->symtab[sym].st_name);

			memcpy(wrap_sym_name + 7, sym_name, MIN(sizeof(wrap_sym_name) - 7, strlen(sym_name)));
			sym_addr = 0;
			struct symbol_name own_name = { .name = sym_name };

			/* The library's own definition comes first, as with the bionic linker, where the
			 * library heads its local group and libc (which the bionic_ wrappers stand in for)
			 * only follows as one of its DT_NEEDED libraries. It is also the cheap lookup: the
			 * dlsym(RTLD_DEFAULT) for the wrapper walks every object in the process, which for a
			 * library resolving tens of thousands of its own symbols took several 100 ms. */
			if ((s = apkenv__elf_lookup(si, &own_name))) {
				base = si->base;
				apkenv_last_library_used = si->name;
			} else if ((sym_addr = (uintptr_t)apkenv_global_dlsym(wrap_sym_name))) {
				LINKER_DEBUG_PRINTF("%s hooked symbol %s to %p\n", si->name, wrap_sym_name, (void *)sym_addr);
			} else if ((s = apkenv__do_lookup(si, sym_name, &base))) {
				// normal symbol
			} else if ((sym_addr = (uintptr_t)apkenv_global_dlsym(sym_name))) {
				if (strstr(sym_name, "pthread_"))
					fprintf(stderr, "symbol may need to be wrapped: %s\n", sym_name);
				LINKER_DEBUG_PRINTF("%s hooked symbol %s to %p\n", si->name, sym_name, (void *)sym_addr);
			} else if (!sym_addr && !strncmp(sym_name, "gl", 2)) {
				LINKER_DEBUG_PRINTF("=======================================\n");
				LINKER_DEBUG_PRINTF("%s symbol %s is an OpenGL extension?\n", si->name, sym_name);
				if ((sym_addr = (uintptr_t)eglGetProcAddress(sym_name)))
					LINKER_DEBUG_PRINTF("%s hooked symbol %s to %016lx\n", si->name, sym_name, sym_addr);
			} else if (!strcmp(sym_name, "sigsetjmp")) {
				// we can't wrap this, so we need to substitute it for the correct function here
				// __sigsetjmp is the glibc version, but the musl version is just sigsetjmp so it should be resolved properly by dslsym
				// and not get here
#ifdef __GLIBC__
				sym_addr = (uintptr_t)&__sigsetjmp;
#else
				fprintf(stderr, "sigsetjmp special handling shouldn't be needed on musl\n");
				exit(1);
#endif
			} else {
				// symbol not found
				const char *die_at_runtime;
				if (die_at_runtime = getenv("LINKER_DIE_AT_RUNTIME")) {
					// if this special env is set, and the symbol is a function, link in a stub which only fails when it's actually called
					if (ELF_ST_TYPE(si->symtab[sym].st_info) == STT_FUNC) {
						if(!strcmp(die_at_runtime, "backtrace")) {
							sym_addr = (uintptr_t)&backtrace_stub_func;
							fprintf(stderr, "%s hooked symbol %s to backtrace_stub_func (LINKER_DIE_AT_RUNTIME=backtrace)\n", si->name, sym_name);
						} else {
							sym_addr = prepare_stub_func(sym_name);
							fprintf(stderr, "%s hooked symbol %s to symbol_not_linked_stub (LINKER_DIE_AT_RUNTIME)\n", si->name, sym_name);
						}
					}
				}
			}

			if (sym_addr != 0) {
#ifdef __GLIBC__
				Dl_info info;
				ElfW(Sym) * extra;
				if (dladdr1((void *)sym_addr, &info, (void **)&extra, RTLD_DL_SYMENT) && (!extra || ELF_ST_TYPE(extra->st_info) == STT_FUNC))
					sym_addr = (ElfW(Addr))wrapper_create(sym_name, (void *)sym_addr);
#endif
			} else if (s == NULL) {
				// We only allow an undefined symbol if this is a weak reference...
				s = &si->symtab[sym];
				if (ELF_ST_BIND(s->st_info) != STB_WEAK) {
					DL_ERR("cannot locate symbol \"%s\" referenced by \"%s\"...", sym_name, si->name);
					if(getenv("LINKER_PRINT_MISSING_SYMBOLS_AND_DIE")) {
						die_because_of_missing_symbols = true;
						return 0;
					}
					return -1;
				}
				/* IHI0044C AAELF 4.5.1.1:
					 Libraries are not searched to resolve weak references.
					 It is not an error for a weak reference to remain unsatisfied.
					 During linking, the value of an undefined weak reference is:
					 - Zero if the relocation type is absolute
					 - The address of the place if the relocation is pc-relative
					 - The address of nominal base address if the relocation
					 type is base-relative.
				 */
				switch (type) {
				case R_GENERIC_JUMP_SLOT:
				case R_GENERIC_GLOB_DAT:
				case R_GENERIC_RELATIVE:
				//case R_GENERIC_IRELATIVE:
				/* TODO: handle non-0 symbol for TLS relocs */
#if defined(__aarch64__)
				case R_AARCH64_ABS64:
				case R_AARCH64_ABS32:
				case R_AARCH64_ABS16:
#elif defined(__x86_64__)
				case R_X86_64_32:
				case R_X86_64_64:
#elif defined(__arm__)
				case R_ARM_ABS32:
#elif defined(__i386__)
				case R_386_32:
					/*
					 * The sym_addr was initialized to be zero above, or the relocation
					 * code below does not care about value of sym_addr.
					 * No need to do anything.
					 */
#endif
					break;
#if defined(__x86_64__)
				case R_X86_64_PC32:
					sym_addr = reloc;
					break;
#endif

#if defined(__i386__)
				case R_386_PC32:
					sym_addr = reloc;
					break;
#endif

				default:
					DL_ERR("unknown weak reloc type %d @ %p (%zu) | (%s in %s)", type, rel, idx, sym_name, si->name);
					return -1;
				}
			} else {
				/* We got a definition.  */
				sym_addr = (ElfW(Addr))(s->st_value + base);
				LINKER_DEBUG_PRINTF("%s symbol (from %s) %s to %p\n", si->name, apkenv_last_library_used, sym_name, (void *)sym_addr);
				if (ELF_ST_TYPE(s->st_info) == STT_FUNC) {
					sym_addr = (ElfW(Addr))wrapper_create(sym_name, (void *)sym_addr);
				}
			}
			COUNT_RELOC(RELOC_SYMBOL);
		} else {
			s = NULL;
		}
		switch (type) {
		case R_GENERIC_JUMP_SLOT:
			COUNT_RELOC(RELOC_ABSOLUTE);
			MARK(rel->r_offset);
			TRACE_TYPE(RELO, "RELO JMP_SLOT %p <- %p %s\n", (void *)reloc,
				   (void *)(sym_addr + get_addend(rel)), sym_name);
			*((ElfW(Addr) *)reloc) = sym_addr + get_addend(rel);
			break;
		case R_GENERIC_GLOB_DAT:
			COUNT_RELOC(RELOC_ABSOLUTE);
			MARK(rel->r_offset);

			TRACE_TYPE(RELO, "RELO GLOB_DAT %p <- %p %s\n", (void *)reloc,
				   (void *)(sym_addr + get_addend(rel)), sym_name);
			*((ElfW(Addr) *)reloc) = sym_addr + get_addend(rel);
			break;
		case R_GENERIC_RELATIVE:
			COUNT_RELOC(RELOC_RELATIVE);
			MARK(rel->r_offset);
			if (sym) {
				DL_ERR("odd RELATIVE form...");
				return -1;
			}
			TRACE_TYPE(RELO, "RELO RELATIVE %p <- +%p\n", (void *)reloc,
				   (void *)si->base);
			*((ElfW(Addr) *)reloc) = si->base + get_addend(rel);
			break;
		case R_GENERIC_TLS_DTPMOD:
			*((ElfW(Addr) *)reloc) = si->tls_slot_id;
			break;
		case R_GENERIC_TLS_DTPREL:
			*((ElfW(Addr) *)reloc) = sym_addr + get_addend(rel);
			break;
#if defined(__aarch64__)
		case R_AARCH64_ABS64:
			COUNT_RELOC(RELOC_ABSOLUTE);
			MARK(rel->r_offset);
			TRACE_TYPE(RELO, "RELO ABS64 %p <- %p %s\n",
				   (void *)reloc, (void *)(sym_addr + get_addend(rel)), sym_name);
			*((ElfW(Addr) *)reloc) += (sym_addr + get_addend(rel));
			break;
		case R_AARCH64_ABS32:
			COUNT_RELOC(RELOC_ABSOLUTE);
			MARK(rel->r_offset);
			TRACE_TYPE(RELO, "RELO ABS32 %p <- %p %s\n",
				   (void *)reloc, (void *)(sym_addr + rel->r_addend), sym_name);
			if (((ElfW(Addr))(INT32_MIN) <= (*((ElfW(Addr) *)reloc) + (sym_addr + get_addend(rel)))) &&
			    ((*((ElfW(Addr) *)reloc) + (sym_addr + get_addend(rel))) <= (ElfW(Addr))(UINT32_MAX))) {
				*((ElfW(Addr) *)reloc) += (sym_addr + get_addend(rel));
			} else {
				DL_ERR("0x%p out of range 0x%p to 0x%p",
				       (void *)(*((ElfW(Addr) *)reloc) + (sym_addr + get_addend(rel))),
				       (void *)(ElfW(Addr))(INT32_MIN),
				       (void *)(ElfW(Addr))(UINT32_MAX));
				return -1;
			}
			break;
		case R_AARCH64_ABS16:
			COUNT_RELOC(RELOC_ABSOLUTE);
			MARK(rel->r_offset);
			TRACE_TYPE(RELO, "RELO ABS16 %p <- %p %s\n",
				   (void *)reloc, (void *)(sym_addr + get_addend(rel)), sym_name);
			if (((ElfW(Addr))(INT16_MIN) <= (*((ElfW(Addr) *)reloc) + (sym_addr + get_addend(rel)))) &&
			    ((*((ElfW(Addr) *)reloc) + (sym_addr + get_addend(rel))) <= (ElfW(Addr))(UINT16_MAX))) {
				*((ElfW(Addr) *)reloc) += (sym_addr + get_addend(rel));
			} else {
				DL_ERR("0x%p out of range 0x%p to 0x%p",
				       (void *)(*((ElfW(Addr) *)reloc) + (sym_addr + get_addend(rel))),
				       (void *)(ElfW(Addr))(INT16_MIN),
				       (void *)(ElfW(Addr))(UINT16_MAX));
				return -1;
			}
			break;
		case R_AARCH64_PREL64:
			COUNT_RELOC(RELOC_RELATIVE);
			MARK(rel->r_offset);
			TRACE_TYPE(RELO, "RELO REL64 %p <- %p - %p %s\n",
				   reloc, (sym_addr + get_addend(rel)), rel->r_offset, sym_name);
			*((ElfW(Addr) *)reloc) += (sym_addr + get_addend(rel)) - rel->r_offset;
			break;
		case R_AARCH64_PREL32:
			COUNT_RELOC(RELOC_RELATIVE);
			MARK(rel->r_offset);
			TRACE_TYPE(RELO, "RELO REL32 %p <- %p - %p %s\n",
				   reloc, (sym_addr + get_addend(rel)), rel->r_offset, sym_name);
			if (((ElfW(Addr))(INT32_MIN) <= (*((ElfW(Addr) *)reloc) + ((sym_addr + get_addend(rel)) - rel->r_offset))) &&
			    ((*((ElfW(Addr) *)reloc) + ((sym_addr + get_addend(rel)) - rel->r_offset)) <= (ElfW(Addr))(UINT32_MAX))) {
				*((ElfW(Addr) *)reloc) += ((sym_addr + get_addend(rel)) - rel->r_offset);
			} else {
				DL_ERR("0x%016llx out of range 0x%p to 0x%p",
				       (void *)(*((ElfW(Addr) *)reloc) + ((sym_addr + get_addend(rel)) - rel->r_offset)),
				       (void *)(ElfW(Addr))(INT32_MIN),
				       (void *)(ElfW(Addr))(UINT32_MAX));
				return -1;
			}
			break;
		case R_AARCH64_PREL16:
			COUNT_RELOC(RELOC_RELATIVE);
			MARK(rel->r_offset);
			TRACE_TYPE(RELO, "RELO REL16 %p <- %p - %p %s\n",
				   (void *)reloc, (void *)(sym_addr + get_addend(rel)), (void *)rel->r_offset, sym_name);
			if (((ElfW(Addr))(INT16_MIN) <= (*((ElfW(Addr) *)reloc) + ((sym_addr + get_addend(rel)) - rel->r_offset))) &&
			    ((*((ElfW(Addr) *)reloc) + ((sym_addr + get_addend(rel)) - rel->r_offset)) <= (ElfW(Addr))(UINT16_MAX))) {
				*((ElfW(Addr) *)reloc) += ((sym_addr + get_addend(rel)) - rel->r_offset);
			} else {
				DL_ERR("0x%p out of range 0x%p to 0xp",
				       (void *)(*((ElfW(Addr) *)reloc) + ((sym_addr + get_addend(rel)) - rel->r_offset)),
				       (void *)(ElfW(Addr))(INT16_MIN),
				       (void *)(ElfW(Addr))(UINT16_MAX));
				return -1;
			}
			break;
		case R_AARCH64_COPY:
			/*
			 * ET_EXEC is not supported so this should not happen.
			 *
			 * http://infocenter.arm.com/help/topic/com.arm.doc.ihi0044d/IHI0044D_aaelf.pdf
			 *
			 * Section 4.7.1.10 "Dynamic relocations"
			 * R_AARCH64_COPY may only appear in executable objects where e_type is
			 * set to ET_EXEC.
			 */
			DL_ERR("%s R_AARCH64_COPY relocations are not supported", si->name);
			return -1;
		case R_AARCH64_TLS_TPREL64:
			TRACE_TYPE(RELO, "RELO TLS_TPREL64 *** %p <- %p - %p\n",
				   (void *)reloc, (void *)(sym_addr + get_addend(rel)), (void *)rel->r_offset);
			break;
		case R_AARCH64_TLSDESC:
			TRACE_TYPE(RELO, "RELO TLSDESC *** %p <- %p - %p\n",
				   (void *)reloc, (void *)(get_addend(rel)), (void *)rel->r_offset);

			struct tls_index_list *new = malloc(sizeof(*new));
			new->next = si->tls_index_list;
			new->index.module = si->tls_slot_id;
			new->index.offset = get_addend(rel);
			si->tls_index_list = new;

			struct aarch64_tls_descriptor *tlsdesc = (void *)reloc;
			tlsdesc->resolver_func = tlsdesc_resolver_dynamic;
			tlsdesc->index = &new->index;

			break;
#elif defined(__x86_64__)
		case R_X86_64_32:
			COUNT_RELOC(RELOC_RELATIVE);
			MARK(rel->r_offset);
			TRACE_TYPE(RELO, "RELO R_X86_64_32 %016zx <- +%p %s\n", (void *)(reloc),
				   (void *)(sym_addr), sym_name);
			*((ElfW(Addr) *)reloc) = sym_addr + get_addend(rel);
			break;
		case R_X86_64_64:
			COUNT_RELOC(RELOC_RELATIVE);
			MARK(rel->r_offset);
			TRACE_TYPE(RELO, "RELO R_X86_64_64 %p <- +%p %s\n", (void *)(reloc),
				   (void *)(sym_addr), sym_name);
			*((ElfW(Addr) *)reloc) = sym_addr + get_addend(rel);
			break;
		case R_X86_64_PC32:
			COUNT_RELOC(RELOC_RELATIVE);
			MARK(rel->r_offset);
			TRACE_TYPE(RELO, "RELO R_X86_64_PC32 %p <- +%p (%p - %p) %s\n",
				   (void *)(reloc), (void *)(sym_addr - reloc),
				   (void *)(sym_addr), (void *)(reloc), sym_name);
			*((ElfW(Addr) *)reloc) = sym_addr + get_addend(rel) - reloc;
			break;
#endif
#if defined(__arm__)
		case R_ARM_ABS32:
			COUNT_RELOC(RELOC_ABSOLUTE);
			MARK(rel->r_offset);
			TRACE_TYPE(RELO, "%5d RELO ABS %p <- %p %s\n", apkenv_pid,
				   (void *)reloc, (void *)sym_addr, sym_name);
			*((ElfW(Addr) *)reloc) += sym_addr;
			break;
		case R_ARM_REL32:
			COUNT_RELOC(RELOC_RELATIVE);
			MARK(rel->r_offset);
			TRACE_TYPE(RELO, "%5d RELO REL32 %p <- %p - %p %s\n", apkenv_pid,
				   (void *)reloc, (void *)sym_addr, (void *)rel->r_offset, sym_name);
			*((ElfW(Addr) *)reloc) += sym_addr - rel->r_offset;
			break;
		case R_ARM_COPY:
			COUNT_RELOC(RELOC_COPY);
			MARK(rel->r_offset);
			TRACE_TYPE(RELO, "%5d RELO %p <- %d @ %p %s\n", apkenv_pid,
				   (void *)reloc, s->st_size, (void *)sym_addr, sym_name);
			memcpy((void *)reloc, (void *)sym_addr, s->st_size);
			break;
		case R_ARM_NONE:
			break;
#endif
#if defined(__i386__)
		case R_386_32:
			COUNT_RELOC(RELOC_RELATIVE);
			MARK(rel->r_offset);

			TRACE_TYPE(RELO, "%5d RELO R_386_32 %p <- +%p %s\n", apkenv_pid,
				   (void *)reloc, (void *)sym_addr, sym_name);
			*((ElfW(Addr) *)reloc) += (uint32_t)sym_addr;
			break;

		case R_386_PC32:
			COUNT_RELOC(RELOC_RELATIVE);
			MARK(rel->r_offset);
			TRACE_TYPE(RELO, "%5d RELO R_386_PC32 %016lx <- "
					 "+%p (%p - %p) %s\n",
				   apkenv_pid, (void *)reloc,
				   (void *)(sym_addr - reloc), (void *)sym_addr, (void *)reloc, sym_name);
			*((ElfW(Addr) *)reloc) += (uint32_t)(sym_addr - reloc);
			break;
#endif
		default:
			DL_ERR("unknown reloc type %d @ %p (%zu)", type, rel, idx);
			if(getenv("LINKER_IGNORE_UNKNOWN_RELOCS")) {
				*((ElfW(Addr) *)reloc) = 0xBAADBAAD;
				break;
			}
			return -1;
		}
	}
	return 0;
}

void apkenv_apply_relr_reloc(soinfo *si, ElfW(Addr) offset) {
	ElfW(Addr) address = offset + si->base;
	*((ElfW(Addr)*)address) += si->base;
}

static bool apkenv_relocate_relr(soinfo *si) {
	ElfW(Relr)* begin = si->relr_;
	ElfW(Relr)* end = si->relr_ + si->relr_count_;

	const size_t wordsize = sizeof(ElfW(Addr));

	ElfW(Addr) base = 0;
	for (ElfW(Relr)* current = begin; current < end; ++current) {
		ElfW(Relr) entry = *current;
		ElfW(Addr) offset;
		if ((entry&1) == 0) {
			// Even entry: encodes the offset for next relocation.
			offset = (ElfW(Addr))entry;
			apkenv_apply_relr_reloc(si, offset);
			// Set base offset for subsequent bitmap entries.
			base = offset + wordsize;
			continue;
		}
		// Odd entry: encodes bitmap for relocations starting at base.
		offset = base;
		while (entry != 0) {
			entry >>= 1;
			if ((entry&1) != 0) {
				apkenv_apply_relr_reloc(si, offset);
			}
			offset += wordsize;
		}
		// Advance base offset by 63 words for 64-bit platforms,
		// or 31 words for 32-bit platforms.
		base += (8*wordsize - 1) * wordsize;
	}
	return true;
}

#if defined(USE_RELA)
	typedef ElfW(Rela) rel_t;
#else
	typedef ElfW(Rel) rel_t;
#endif

static inline bool apkenv_apply_packed_relocs(soinfo *si, const uint8_t* packed_relocs, const size_t packed_relocs_size) {
	const uint8_t *current = packed_relocs;
	const uint8_t *end = packed_relocs + packed_relocs_size;
	const size_t num_relocs = sleb128_decoder_pop_front(&current, end);

	rel_t reloc = {
		.r_offset = sleb128_decoder_pop_front(&current, end),
	};

	for (size_t idx = 0; idx < num_relocs; ) {
		const size_t group_size = sleb128_decoder_pop_front(&current, end);
		const size_t group_flags = sleb128_decoder_pop_front(&current, end);

		size_t group_r_offset_delta = 0;

		if (group_flags & RELOCATION_GROUPED_BY_OFFSET_DELTA_FLAG) {
			group_r_offset_delta = sleb128_decoder_pop_front(&current, end);
		}
		if (group_flags & RELOCATION_GROUPED_BY_INFO_FLAG) {
			reloc.r_info = sleb128_decoder_pop_front(&current, end);
		}

#if defined(USE_RELA)
		const size_t group_flags_reloc = group_flags & (RELOCATION_GROUP_HAS_ADDEND_FLAG |
		                                                RELOCATION_GROUPED_BY_ADDEND_FLAG);
		if (group_flags_reloc == RELOCATION_GROUP_HAS_ADDEND_FLAG) {
			// Each relocation has an addend. This is the default situation with lld's current encoder.
		} else if (group_flags_reloc == (RELOCATION_GROUP_HAS_ADDEND_FLAG |
		                                 RELOCATION_GROUPED_BY_ADDEND_FLAG)) {
			reloc.r_addend += sleb128_decoder_pop_front(&current, end);
		} else {
			reloc.r_addend = 0;
		}
#else
		if (unlikely(group_flags & RELOCATION_GROUP_HAS_ADDEND_FLAG)) {
			// This platform does not support rela, and yet we have it encoded in android_rel section.
			DL_ERR("unexpected r_addend in android.rel section");
			return false;
		}
#endif

		for (size_t i = 0; i < group_size; ++i) {
			int ret;

			if (group_flags & RELOCATION_GROUPED_BY_OFFSET_DELTA_FLAG) {
				reloc.r_offset += group_r_offset_delta;
			} else {
				reloc.r_offset += sleb128_decoder_pop_front(&current, end);
			}
			if ((group_flags & RELOCATION_GROUPED_BY_INFO_FLAG) == 0) {
				reloc.r_info = sleb128_decoder_pop_front(&current, end);
			}
#if defined(USE_RELA)
			if (group_flags_reloc == RELOCATION_GROUP_HAS_ADDEND_FLAG) {
				reloc.r_addend += sleb128_decoder_pop_front(&current, end);
			}
#endif
			// FIXME: clean up apkenv_reloc_library so we don't need to do this
			// (this function expects an array, and will probably be extra slow like this)
#if defined(USE_RELA)
			fprintf(stderr, "calling apkenv_reloc_library with packed reloc: {.offset = 0x%lx, .r_info = 0x%lx, .r_addend = 0x%lx}\n", reloc.r_offset, reloc.r_info, reloc.r_addend);
#else
			fprintf(stderr, "calling apkenv_reloc_library with packed reloc: {.offset = 0x%lx, .r_info = 0x%lx}\n", reloc.r_offset, reloc.r_info);
#endif
			ret = apkenv_reloc_library(si, &reloc, 1);
			if (unlikely(ret))
				return false;
		}

		idx += group_size;
	}

	return true;
}

static bool apkenv_relocate_android_relocs(soinfo *si) {
	// check signature
	if (si->android_relocs_size_ > 3 &&
	    si->android_relocs_[0] == 'A' &&
	    si->android_relocs_[1] == 'P' &&
	    si->android_relocs_[2] == 'S' &&
	    si->android_relocs_[3] == '2') {
		const uint8_t* packed_relocs = si->android_relocs_ + 4;
		const size_t packed_relocs_size = si->android_relocs_size_ - 4;

		return apkenv_apply_packed_relocs(si, packed_relocs, packed_relocs_size);
	} else {
		DL_ERR("bad android relocation header.");
		return false;
	}
}


/* Please read the "Initialization and Termination functions" functions.
 * of the linker design note in bionic/linker/README.TXT to understand
 * what the following code is doing.
 *
 * The important things to remember are:
 *
 *   DT_PREINIT_ARRAY must be called first for executables, and should
 *   not appear in shared libraries.
 *
 *   DT_INIT should be called before DT_INIT_ARRAY if both are present
 *
 *   DT_FINI should be called after DT_FINI_ARRAY if both are present
 *
 *   DT_FINI_ARRAY must be parsed in reverse order.
 */

static void apkenv_call_array(intptr_t *ctor, int count, int reverse)
{
	int n, inc = 1;

	if (reverse) {
		ctor += (count - 1);
		inc = -1;
	}

	for (n = count; n > 0; n--) {
		TRACE("[ %5d Looking at %s *0x%016lx == 0x%016lx ]\n", apkenv_pid,
		      reverse ? "dtor" : "ctor",
		      (intptr_t)ctor, (intptr_t)*ctor);
		void (*func)() = (void (*)()) * ctor;
		ctor += inc;
		if (((intptr_t)func == 0) || ((intptr_t)func == -1))
			continue;
		TRACE("[ %5d Calling func @ 0x%016lx ]\n", apkenv_pid, (intptr_t)func);
		func();
	}
}

void apkenv_call_constructors_recursive(soinfo *si)
{
	if (si->constructors_called)
		return;

	// Set this before actually calling the constructors, otherwise it doesn't
	// protect against recursive constructor calls. One simple example of
	// constructor recursion is the libc debug malloc, which is implemented in
	// libc_malloc_debug_leak.so:
	// 1. The program depends on libc, so libc's constructor is called here.
	// 2. The libc constructor calls dlopen() to load libc_malloc_debug_leak.so.
	// 3. dlopen() calls apkenv_call_constructors_recursive() with the newly created
	//    soinfo for libc_malloc_debug_leak.so.
	// 4. The debug so depends on libc, so apkenv_call_constructors_recursive() is
	//    called again with the libc soinfo. If it doesn't trigger the early-
	//    out above, the libc constructor will be called again (recursively!).
	si->constructors_called = 1;

	TRACE("[ %5d Calling preinit_array @ 0x%016lx [%lu] for '%s' ]\n",
	      apkenv_pid, (intptr_t)si->preinit_array, si->preinit_array_count,
	      si->name);
	apkenv_call_array(si->preinit_array, si->preinit_array_count, 0);
	TRACE("[ %5d Done calling preinit_array for '%s' ]\n", apkenv_pid, si->name);

	if (si->dynamic) {
		for (ElfW(Dyn) *d = si->dynamic; d->d_tag != DT_NULL; d++) {
			if (d->d_tag == DT_NEEDED) {
				soinfo *lsi = (soinfo *)d->d_un.d_val;
				if (!apkenv_validate_soinfo(lsi)) {
					DL_ERR("%5d bad DT_NEEDED pointer in %s",
					       apkenv_pid, si->name);
				} else {
					apkenv_call_constructors_recursive(lsi);
				}
			}
		}
	}

	if (si->init_func) {
		TRACE("[ %5d Calling init_func @ 0x%016lx for '%s' ]\n", apkenv_pid,
		      (intptr_t)si->init_func, si->name);
		si->init_func();
		TRACE("[ %5d Done calling init_func for '%s' ]\n", apkenv_pid, si->name);
	}

	if (si->init_array) {
		TRACE("[ %5d Calling init_array @ 0x%016lx [%lu] for '%s' ]\n", apkenv_pid,
		      (intptr_t)si->init_array, si->init_array_count, si->name);
		apkenv_call_array(si->init_array, si->init_array_count, 0);
		TRACE("[ %5d Done calling init_array for '%s' ]\n", apkenv_pid, si->name);
	}
}

static void apkenv_call_destructors(soinfo *si)
{
	if (si->fini_array) {
		TRACE("[ %5d Calling fini_array @ 0x%016lx [%lu] for '%s' ]\n", apkenv_pid,
		      (intptr_t)si->fini_array, si->fini_array_count, si->name);
		apkenv_call_array(si->fini_array, si->fini_array_count, 1);
		TRACE("[ %5d Done calling fini_array for '%s' ]\n", apkenv_pid, si->name);
	}

	if (si->fini_func) {
		TRACE("[ %5d Calling fini_func @ 0x%016lx for '%s' ]\n", apkenv_pid,
		      (intptr_t)si->fini_func, si->name);
		si->fini_func();
		TRACE("[ %5d Done calling fini_func for '%s' ]\n", apkenv_pid, si->name);
	}
}

/* Force any of the closed stdin, stdout and stderr to be associated with
   /dev/null. */
static int apkenv_nullify_closed_stdio(void)
{
	int dev_null, i, status;
	int return_value = 0;

	dev_null = open("/dev/null", O_RDWR);
	if (dev_null < 0) {
		DL_ERR("Cannot open /dev/null.");
		return -1;
	}
	TRACE("[ %5d Opened /dev/null file-descriptor=%d]\n", apkenv_pid, dev_null);

	/* If any of the stdio file descriptors is valid and not associated
	   with /dev/null, dup /dev/null to it.  */
	for (i = 0; i < 3; i++) {
		/* If it is /dev/null already, we are done. */
		if (i == dev_null)
			continue;

		TRACE("[ %5d Nullifying stdio file descriptor %d]\n", apkenv_pid, i);
		/* The man page of fcntl does not say that fcntl(..,F_GETFL)
		   can be interrupted but we do this just to be safe. */
		do {
			status = fcntl(i, F_GETFL);
		} while (status < 0 && errno == EINTR);

		/* If file is openned, we are good. */
		if (status >= 0)
			continue;

		/* The only error we allow is that the file descriptor does not
		   exist, in which case we dup /dev/null to it. */
		if (errno != EBADF) {
			DL_ERR("nullify_stdio: unhandled error %s", strerror(errno));
			return_value = -1;
			continue;
		}

		/* Try dupping /dev/null to this stdio file descriptor and
		   repeat if there is a signal.  Note that any errors in closing
		   the stdio descriptor are lost.  */
		do {
			status = dup2(dev_null, i);
		} while (status < 0 && errno == EINTR);

		if (status < 0) {
			DL_ERR("nullify_stdio: dup2 error %s", strerror(errno));
			return_value = -1;
			continue;
		}
	}

	/* If /dev/null is not one of the stdio file descriptors, close it. */
	if (dev_null > 2) {
		TRACE("[ %5d Closing /dev/null file-descriptor=%d]\n", apkenv_pid, dev_null);
		do {
			status = close(dev_null);
		} while (status < 0 && errno == EINTR);

		if (status < 0) {
			DL_ERR("nullify_stdio: close error %s", strerror(errno));
			return_value = -1;
		}
	}

	return return_value;
}

static void apkenv_wrap_function(void *sym_addr, char *sym_name, int is_thumb, soinfo *si)
{
#ifdef APKENV_LATEHOOKS
	void *hook = NULL;
	if ((hook = apkenv_get_hooked_symbol(sym_name, 0)) != NULL) {
		// if we have a hook redirect the call to that by overwriting
		// the first 2 instruction of the function
		// this should work in any case unless the hook is wrong
		// or the function shorter than 64-bit (2 32-Bit instructions)
		if (!is_thumb) {
			DEBUG("HOOKING INTERNAL (ARM) FUNCTION %s@%x (in %s) TO: %x\n", sym_name, sym_addr, si->name, hook);
			((int32_t *)sym_addr)[0] = 0xe51ff004; // ldr pc, [pc, -#4] (load the hooks address into pc)
			((int32_t *)sym_addr)[1] = (uint32_t)wrapper_create(sym_name, hook);

			__clear_cache((int32_t *)sym_addr, (int32_t *)sym_addr + 2);
		} else {
			DEBUG("HOOKING INTERNAL (THUMB) FUNCTION %s@%x (in %s) TO: %x\n", sym_name, sym_addr, si->name, hook);
			sym_addr = (void *)((char *)sym_addr - 1); // get actual sym_addr

			((int16_t *)sym_addr)[0] = 0xB401; /* push {r0} */
			((int16_t *)sym_addr)[1] = 0xF8DF; /* ldr r0, [pc, #8] */
			((int16_t *)sym_addr)[2] = 0x0008; /* continuation of last instruction */
			((int16_t *)sym_addr)[3] = 0x4684; /* mov ip, r0 */
			((int16_t *)sym_addr)[4] = 0xBC01; /* pop {r0} */
			((int16_t *)sym_addr)[5] = 0x4760; /* bx ip */

			void *wrp = wrapper_create(sym_name, hook);

			// store the hooks address
			((int16_t *)sym_addr)[6] = (uint32_t)wrp & 0x0000FFFF;
			((int16_t *)sym_addr)[7] = (uint32_t)wrp >> 16;

			__clear_cache((int16_t *)sym_addr, (int16_t *)sym_addr + 8);
		}
	} else
#endif /* APKENV_LATEHOOKS */
		// TODO: this will fail if the first 2 instructions do something pc related
		// (this DOES NOT happen very often)
		if (sym_addr && !is_thumb) {
			DEBUG("CREATING ARM WRAPPER FOR: %s@%p (in %s)\n", sym_name, sym_addr, si->name);

			wrapper_create(sym_name, sym_addr);
		}
		// TODO: this will fail if the first 2-5 instructions do something pc related
		// (this DOES happen very often)
		else if (sym_addr && is_thumb) {
			DEBUG("CREATING THUMB WRAPPER FOR: %s@%p (in %s)\n", sym_name, sym_addr, si->name);

			wrapper_create(sym_name, sym_addr);
		}
}

/* Franz-Josef Haider apkenv_create_latehook_wrappers */
static void apkenv_create_latehook_wrappers(soinfo *si)
{
	ElfW(Sym) * s;

	unsigned int n = 0;
	for (n = 0; n < si->nchain; n++) {
		s = si->symtab + n;
		switch (ELF_ST_BIND(s->st_info)) {
		case STB_GLOBAL:
		case STB_WEAK:
			if (s->st_shndx == 0)
				continue;

			if (ELF_ST_TYPE(s->st_info) == STT_FUNC) // only wrap functions
			{
				char *sym_name = (char *)(si->strtab + s->st_name);
				void *sym_addr = (void *)(intptr_t)(si->base + s->st_value);

				int is_thumb = ((int32_t)(intptr_t)sym_addr) & 0x00000001;

				apkenv_wrap_function(sym_addr, sym_name, is_thumb, si);
			}
		}
	}
}

static int apkenv_link_image(soinfo *si, /*unused...?*/ unsigned wr_offset)
{
	ElfW(Phdr) *phdr = si->phdr;
	int phnum = si->phnum;

	void *tls_init = NULL;
	size_t tls_init_size = 0;
	size_t tls_size = 0;
	size_t tls_align = 0;

	INFO("[ %5d linking %s ]\n", apkenv_pid, si->name);
	DEBUG("%5d si->base = 0x%016lx si->flags = 0x%08x\n", apkenv_pid,
	      si->base, si->flags);

	for (; phnum > 0; --phnum, ++phdr) {
		if (phdr->p_type == PT_TLS) {
			tls_init = (void *)(si->base + phdr->p_vaddr);
			tls_init_size = phdr->p_filesz;
			tls_size = phdr->p_memsz;
			tls_align = phdr->p_align ?: 1;
		}
	}

	si->tls_slot_id = __tls_register_module(tls_init, tls_init_size, tls_size, tls_align);

	if (si->dynamic == (ElfW(Dyn) *)-1) {
		DL_ERR("%5d missing PT_DYNAMIC?!", apkenv_pid);
		goto fail;
	}

	DEBUG("%5d dynamic = %p\n", apkenv_pid, si->dynamic);

	/* extract useful information from dynamic section */
	for (ElfW(Dyn) *d = si->dynamic; d->d_tag != DT_NULL; d++) {
		DEBUG("%5d d = %p, d->d_tag = 0x%016lx d->d_un.d_val = 0x%016lx\n", apkenv_pid, d, d->d_tag, d->d_un.d_val);
		switch (d->d_tag) {
		case DT_HASH:
			if (si->nbucket != 0) {
				// in case of --hash-style=both, we prefer gnu
				break;
			}

			si->nbucket = ((uint32_t *)(si->base + d->d_un.d_ptr))[0];
			si->nchain = ((uint32_t *)(si->base + d->d_un.d_ptr))[1];
			si->bucket = (uint32_t *)(si->base + d->d_un.d_ptr + 8);
			si->chain = (uint32_t *)(si->base + d->d_un.d_ptr + 8 + si->nbucket * 4);
			break;
		case DT_GNU_HASH:
			if (si->nbucket != 0) {
				// in case of --hash-style=both, we prefer gnu
				si->nchain = 0;
			}

			si->nbucket = ((uint32_t *)(si->base + d->d_un.d_ptr))[0];
			// skip symndx
			si->gnu_maskwords = ((uint32_t *)(si->base + d->d_un.d_ptr))[2];
			si->gnu_shift2 = ((uint32_t *)(si->base + d->d_un.d_ptr))[3];

			si->gnu_bloom_filter = (ElfW(Addr) *)(si->base + d->d_un.d_ptr + 16);
			si->bucket = (uint32_t *)(si->gnu_bloom_filter + si->gnu_maskwords);
			// amend chain for symndx = header[1]
			si->chain = si->bucket + si->nbucket - ((uint32_t *)(si->base + d->d_un.d_ptr))[1];

			if (!powerof2(si->gnu_maskwords)) {
				DL_ERR("invalid maskwords for gnu_hash = 0x%x, in \"%s\" expecting power to two", si->gnu_maskwords, si->name);
				return false;
			}
			si->gnu_maskwords--;

			si->flags |= FLAG_GNU_HASH;
			break;
		case DT_STRTAB:
			si->strtab = (const char *)(si->base + d->d_un.d_ptr);
			break;
		case DT_SONAME:
			si->soname_off = d->d_un.d_val;
			break;
		case DT_SYMTAB:
			si->symtab = (ElfW(Sym) *)(si->base + d->d_un.d_ptr);
			break;
#if !defined(__LP64__)
		case DT_PLTREL:
			if (d->d_un.d_val != DT_REL) {
				DL_ERR("DT_RELA not supported");
				goto fail;
			}
			break;
#endif
		case DT_JMPREL:
#if defined(USE_RELA)
			si->plt_rela = (ElfW(Rela) *)(si->base + d->d_un.d_ptr);
#else
			si->plt_rel = (ElfW(Rel) *)(si->base + d->d_un.d_ptr);
#endif
			break;
		case DT_PLTRELSZ:
#if defined(USE_RELA)
			si->plt_rela_count = d->d_un.d_val / sizeof(ElfW(Rela));
#else
			si->plt_rel_count = d->d_un.d_val / sizeof(ElfW(Rel));
#endif
			break;
		case DT_PLTGOT:
			/* Save this in case we decide to do lazy binding. We don't yet. */
			si->plt_got = (ElfW(Addr) **)(si->base + d->d_un.d_ptr);
			break;
		case DT_DEBUG:
			// Set the DT_DEBUG entry to the addres of _r_debug for GDB
			d->d_un.d_val = (uintptr_t)_r_debug_ptr;
			break;
#if defined(USE_RELA)
		case DT_RELA:
			si->rela = (ElfW(Rela) *)(si->base + d->d_un.d_ptr);
			break;
		case DT_RELASZ:
			si->rela_count = d->d_un.d_val / sizeof(ElfW(Rela));
			break;
		case DT_REL:
			DL_ERR("unsupported DT_REL in \"%s\"", si->name);
			return false;
		case DT_RELSZ:
			DL_ERR("unsupported DT_RELSZ in \"%s\"", si->name);
			return false;
		case DT_ANDROID_RELA:
			si->android_relocs_ = (uint8_t *)(si->base + d->d_un.d_ptr);
			break;
		case DT_ANDROID_RELASZ:
			si->android_relocs_size_ = d->d_un.d_val;
			break;
		case DT_ANDROID_REL:
			DL_ERR("unsupported DT_ANDROID_REL in \"%s\"", si->name);
			return false;
		case DT_ANDROID_RELSZ:
			DL_ERR("unsupported DT_ANDROID_RELSZ in \"%s\"", si->name);
			return false;
#else
		case DT_REL:
			si->rel = (ElfW(Rel) *)(si->base + d->d_un.d_ptr);
			break;
		case DT_RELSZ:
			si->rel_count = d->d_un.d_val / sizeof(ElfW(Rel));
			break;
		case DT_RELA:
			DL_ERR("unsupported DT_RELA in \"%s\"", si->name);
			return false;

		case DT_ANDROID_REL:
			si->android_relocs_ = (uint8_t *)(si->base + d->d_un.d_ptr);
			break;
		case DT_ANDROID_RELSZ:
			si->android_relocs_size_ = d->d_un.d_val;
			break;
		case DT_ANDROID_RELA:
			DL_ERR("unsupported DT_ANDROID_RELA in \"%s\"", si->name);
			return false;
		case DT_ANDROID_RELASZ:
			DL_ERR("unsupported DT_ANDROID_RELASZ in \"%s\"", si->name);
			return false;
#endif
		case DT_RELR:
		case DT_ANDROID_RELR:
			si->relr_ = (ElfW(Relr) *)(si->base + d->d_un.d_ptr);
			break;
		case DT_RELRSZ:
		case DT_ANDROID_RELRSZ:
			si->relr_count_ = d->d_un.d_val / sizeof(ElfW(Relr));
			break;
		case DT_INIT:
			si->init_func = (void (*)(void))(si->base + d->d_un.d_ptr);
			DEBUG("%5d %s constructors (init func) found at %p\n",
			      apkenv_pid, si->name, si->init_func);
			break;
		case DT_FINI:
			si->fini_func = (void (*)(void))(si->base + d->d_un.d_ptr);
			DEBUG("%5d %s destructors (fini func) found at %p\n",
			      apkenv_pid, si->name, si->fini_func);
			break;
		case DT_INIT_ARRAY:
			si->init_array = (intptr_t *)(si->base + d->d_un.d_ptr);
			DEBUG("%5d %s constructors (init_array) found at %p\n",
			      apkenv_pid, si->name, si->init_array);
			break;
		case DT_INIT_ARRAYSZ:
			si->init_array_count = ((size_t)d->d_un.d_val) / sizeof(ElfW(Addr));
			break;
		case DT_FINI_ARRAY:
			si->fini_array = (intptr_t *)(si->base + d->d_un.d_ptr);
			DEBUG("%5d %s destructors (fini_array) found at %p\n",
			      apkenv_pid, si->name, si->fini_array);
			break;
		case DT_FINI_ARRAYSZ:
			si->fini_array_count = ((size_t)d->d_un.d_val) / sizeof(ElfW(Addr));
			break;
		case DT_PREINIT_ARRAY:
			si->preinit_array = (intptr_t *)(si->base + d->d_un.d_ptr);
			DEBUG("%5d %s constructors (preinit_array) found at %p\n",
			      apkenv_pid, si->name, si->preinit_array);
			break;
		case DT_PREINIT_ARRAYSZ:
			si->preinit_array_count = ((size_t)d->d_un.d_val) / sizeof(ElfW(Addr));
			break;
		case DT_TEXTREL:
			/* TODO: make use of this. */
			/* this means that we might have to write into where the text
			 * segment was loaded during relocation... Do something with
			 * it.
			 */
			DEBUG("%5d Text segment should be writable during relocation.\n",
			      apkenv_pid);
			break;
		}
	}

	DEBUG("%5d si->base = 0x%016lx, si->strtab = %p, si->symtab = %p\n",
	      apkenv_pid, si->base, si->strtab, si->symtab);

	if ((si->strtab == 0) || (si->symtab == 0)) {
		DL_ERR("%5d missing essential tables", apkenv_pid);
		goto fail;
	}

	/* if this is the main executable, then load all of the apkenv_preloads now */
	if (si->flags & FLAG_EXE) {
		int i;
		memset(apkenv_preloads, 0, sizeof(apkenv_preloads));
		for (i = 0; apkenv_ldpreload_names[i] != NULL; i++) {
			soinfo *lsi = apkenv_find_library(apkenv_ldpreload_names[i], true, RTLD_NOW, NULL);
			if (lsi == 0) {
				apkenv_strlcpy(apkenv_tmp_err_buf, apkenv_linker_get_error(), sizeof(apkenv_tmp_err_buf));
// not sure if this is "fixable", but worst case scenario is truncated error message, so silencing it
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-truncation"
				DL_ERR("%5d could not load needed library '%s' for '%s' (%s)",
				       apkenv_pid, apkenv_ldpreload_names[i], si->name, apkenv_tmp_err_buf);
#pragma GCC diagnostic pop
				goto fail;
			}
			lsi->refcount++;
			apkenv_preloads[i] = lsi;
		}
	}

	for (ElfW(Dyn) *d = si->dynamic; d->d_tag != DT_NULL; d++) {
		if (d->d_tag == DT_NEEDED) {
			DEBUG("%5d %s needs %s\n", apkenv_pid, si->name, si->strtab + d->d_un.d_val);
			soinfo *lsi = NULL;
			// if (get_builtin_lib_handle(si->strtab + d->d_un.d_val) == NULL)
			lsi = apkenv_find_library(si->strtab + d->d_un.d_val, true, RTLD_NOW, NULL);
			if (lsi == 0) {
				/**
				 * XXX Dirty Hack Alarm --thp XXX
				 *
				 * For libraries that are not found, simply use libdl's soinfo,
				 * in order to not break downstream users of the library while
				 * still allowing the application to start up.
				 **/
				lsi = &apkenv_libdl_info;
				// apkenv_strlcpy(apkenv_tmp_err_buf, apkenv_linker_get_error(), sizeof(apkenv_tmp_err_buf));
				// DL_ERR("%5d could not load needed library '%s' for '%s' (%s)",
				//        apkenv_pid, si->strtab + d->d_un.d_val, si->name, apkenv_tmp_err_buf);
				// continue;
				// goto fail;
			}
			/* Save the soinfo of the loaded DT_NEEDED library in the payload
			   of the DT_NEEDED entry itself, so that we can retrieve the
			   soinfo directly later from the dynamic segment.  This is a hack,
			   but it allows us to map from DT_NEEDED to soinfo efficiently
			   later on when we resolve relocations, trying to look up a symbol
			   with dlsym().
			*/
			d->d_un.d_val = (intptr_t)lsi;
			lsi->refcount++;
		}
	}

	if (si->android_relocs_) {
		DEBUG("[ %5d relocating %s android_relocs]\n", apkenv_pid, si->name);
		if (!apkenv_relocate_android_relocs(si))
			goto fail;
	}

#if defined(USE_RELA)
	if (si->plt_rela != NULL) {
		DEBUG("[ %5d relocating %s plt ]\n", apkenv_pid, si->name);
		if (apkenv_reloc_library(si, si->plt_rela, si->plt_rela_count))
			goto fail;
	}

	if (si->rela != NULL) {
		DEBUG("[ %5d relocating %s ]\n", apkenv_pid, si->name);
		if (apkenv_reloc_library(si, si->rela, si->rela_count))
			goto fail;
	}
#else
	if (si->plt_rel) {
		DEBUG("[ %5d relocating %s plt ]\n", apkenv_pid, si->name);
		if (apkenv_reloc_library(si, si->plt_rel, si->plt_rel_count))
			goto fail;
	}
	if (si->rel) {
		DEBUG("[ %5d relocating %s ]\n", apkenv_pid, si->name);
		if (apkenv_reloc_library(si, si->rel, si->rel_count))
			goto fail;
	}
#endif

	if (si->relr_) {
		DEBUG("[ %5d relocating %s relr ]\n", apkenv_pid, si->name);
		if (!apkenv_relocate_relr(si))
			goto fail;
	}

	apkenv_create_latehook_wrappers(si);

	si->flags |= FLAG_LINKED;
	DEBUG("[ %5d finished linking %s ]\n", apkenv_pid, si->name);

#if 0
	/* This is the way that the old dynamic linker did protection of
	* non-writable areas. It would scan section headers and find where
	* .text ended (rather where .data/.bss began) and assume that this is
	* the upper range of the non-writable area. This is too coarse,
	* and is kept here for reference until we fully move away from single
	* segment elf objects. See the code in get_wr_offset (also #if'd 0)
	* that made this possible.
	*/
	if(wr_offset < 0xffffffff){
	mprotect((void*) si->base, wr_offset, PROT_READ | PROT_EXEC);
}
#else
	/* like bionic's phdr_table_protect_segments(): each read-only loadable segment gets its own protection back
	 * (apkenv_load_segments() made them writable for the relocations). The wrprotect_ range is kept in uint32_t
	 * (soinfo layout) and never held a 64-bit address, so the code of every library stayed writable
	 * (rwxp in /proc/self/maps). */
	for (size_t i = 0; i < si->phnum && !(si->flags & FLAG_16K_COMPAT); i++) {
		ElfW(Phdr) *phdr = &si->phdr[i];
		if (phdr->p_type != PT_LOAD || (phdr->p_flags & PF_W))
			continue;
		ElfW(Addr) seg_start = (si->base + phdr->p_vaddr) & (~PAGE_MASK);
		ElfW(Addr) seg_end = (si->base + phdr->p_vaddr + phdr->p_memsz + PAGE_SIZE - 1) & (~PAGE_MASK);
		mprotect((void *)seg_start, seg_end - seg_start, PFLAGS_TO_PROT(phdr->p_flags));
	}
#endif

	/* 16 KiB app compat mode (protect_16kib_app_compat_code()): the code and RELRO up to the
	 * read-write boundary (moved onto a page boundary when loading) become read-only and
	 * executable; or the whole library read-write-executable. RELRO is not protected on its own. */
	if (si->flags & FLAG_16K_COMPAT) {
		ElfW(Addr) start = si->base & ~PAGE_MASK;
		ElfW(Addr) rx_rw_boundary;
		size_t size = si->size;
		int prot = PROT_READ | PROT_WRITE | PROT_EXEC;
		if (!(si->flags & FLAG_16K_COMPAT_RWX) &&
		    apkenv_compat_rx_rw_boundary(si->phdr, si->phnum, &rx_rw_boundary)) {
			size = si->base + rx_rw_boundary - start;
			prot = PROT_READ | PROT_EXEC;
		}
		if (mprotect((void *)start, size, prot) < 0) {
			DL_ERR("%5d failed to set execute permission for compat loaded library '%s': %s",
			       apkenv_pid, si->name, strerror(errno));
			goto fail;
		}
	} else if (si->gnu_relro_start != 0 && si->gnu_relro_len != 0) {
		ElfW(Addr) start = (si->gnu_relro_start & ~PAGE_MASK);
		size_t len = (si->gnu_relro_start - start) + si->gnu_relro_len;
		if (mprotect((void *)(intptr_t)start, len, PROT_READ) < 0) {
			DL_ERR("%5d GNU_RELRO mprotect of library '%s' failed: %d (%s)\n",
			       apkenv_pid, si->name, errno, strerror(errno));
			goto fail;
		}
	}

	if(unlikely(die_because_of_missing_symbols)) {
		DL_ERR("couldn't find symbol(s) during relocation; LINKER_PRINT_MISSING_SYMBOLS_AND_DIE was set, so all missing symbols should be in the log");
		goto fail;
	}

	/* If this is a SET?ID program, dup /dev/null to opened stdin,
	   stdout and stderr to close a security hole described in:

	ftp://ftp.freebsd.org/pub/FreeBSD/CERT/advisories/FreeBSD-SA-02:23.stdio.asc

	 */
	if (apkenv_program_is_setuid)
		apkenv_nullify_closed_stdio();
	apkenv_notify_gdb_of_load(si);
	return 0;

fail:
	ERROR("failed to link %s: %s\n", si->name, apkenv_linker_get_error());
	si->flags |= FLAG_ERROR;
	return -1;
}

void dl_parse_library_path(const char *path, char *delim)
{
	size_t len;
	char *apkenv_ldpaths_bufp = apkenv_ldpaths_buf;
	int i = 0;

	len = apkenv_strlcpy(apkenv_ldpaths_buf, path, sizeof(apkenv_ldpaths_buf));

	while (i < LDPATH_MAX && (apkenv_ldpaths[i] = strsep(&apkenv_ldpaths_bufp, delim))) {
		if (*apkenv_ldpaths[i] != '\0')
			++i;
	}

	/* Forget the last path if we had to truncate; this occurs if the 2nd to
	 * last char isn't '\0' (i.e. not originally a delim). */
	if (i > 0 && len >= sizeof(apkenv_ldpaths_buf) &&
	    apkenv_ldpaths_buf[sizeof(apkenv_ldpaths_buf) - 2] != '\0') {
		apkenv_ldpaths[i - 1] = NULL;
	} else {
		apkenv_ldpaths[i] = NULL;
	}
}
