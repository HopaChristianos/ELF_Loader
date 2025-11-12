// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <elf.h>
#include <string.h>

#define MAX (8 * 1024 * 1024)

void *map_elf(const char *filename)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		perror("mmap");
		close(fd);
		exit(1);
	}

	return file;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
	// Contents of the ELF file are in the buffer: elf_contents[x] is the x-th byte of the ELF file.
	void *elf_contents = map_elf(filename);
	unsigned char *bytes = (unsigned char *)elf_contents;
	Elf64_Ehdr *header = (Elf64_Ehdr *)elf_contents;

	if (bytes[0] != '\177' || bytes[1] != 'E' || bytes[2] != 'L' || bytes[3] != 'F') {
		fprintf(stderr, "Not a valid ELF file\n");
		exit(3);
	}

	if (header->e_ident[EI_CLASS] != ELFCLASS64) {
		fprintf(stderr, "Not a 64-bit ELF\n");
		exit(4);
	}

	/**
	 * TODO: Load PT_LOAD segments
	 * For minimal syscall-only binaries.
	 * For each PT_LOAD segment:
	 * - Map the segments in memory. Permissions can be RWX for now.
	 */

	Elf64_Phdr *phdr = (Elf64_Phdr *)((char *)elf_contents + header->e_phoff);
	long ps = sysconf(_SC_PAGESIZE);

	for (int i = 0; i < header->e_phnum; ++i) {
		if (phdr[i].p_type != PT_LOAD)
			continue;

		uint64_t seg_page = phdr[i].p_vaddr & ~(uint64_t)(ps - 1);
		uint64_t offset_page = phdr[i].p_vaddr - seg_page;
		uint64_t size = offset_page + phdr[i].p_memsz;

		void *map = mmap((void *)seg_page, size,
						PROT_READ | PROT_WRITE | PROT_EXEC,
						MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
						-1, 0);

		if (map == MAP_FAILED)
			exit(5);


		if (phdr[i].p_filesz)
			memcpy((char *)map + offset_page, (char *)elf_contents + phdr[i].p_offset, phdr[i].p_filesz);

		int prot = 0;

		if (phdr[i].p_flags & PF_R)
			prot |= PROT_READ;


		if (phdr[i].p_flags & PF_W)
			prot |= PROT_WRITE;


		if (phdr[i].p_flags & PF_X)
			prot |= PROT_EXEC;

		mprotect((void *)seg_page, size, prot);
	}

	/**
	 * TODO: Load Memory Regions with Correct Permissions
	 * For each PT_LOAD segment:
	 *	- Set memory permissions according to program header p_flags (PF_R, PF_W, PF_X).
	 *	- Use mprotect() or map with the correct permissions directly using mmap().
	 */

	/**
	 * TODO: Support Static Non-PIE Binaries with libc
	 * Must set up a valid process stack, including:
	 *	- argc, argv, envp
	 *	- auxv vector (with entries like AT_PHDR, AT_PHENT, AT_PHNUM, etc.)
	 * Note: Beware of the AT_RANDOM, AT_PHDR entries, the application will crash if you do not set them up properly.
	 */

	void *st_mem = mmap(NULL, MAX, PROT_READ | PROT_WRITE,
						MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	char *st_top = (char *)st_mem + MAX;
	char *strings = st_top;

	int envp_count = 0;

	while (envp[envp_count] != 0)
		++envp_count;

	char *argv_addr[argc + 1];

	for (int i = argc - 1; i >= 0; --i) {
		long len = strlen(argv[i]) + 1;

		strings = strings - len;
		memcpy(strings, argv[i], len);
		argv_addr[i] = strings;
	}

	char *envp_addr[envp_count + 1];

	for (int i = envp_count - 1; i >= 0; --i) {
		long len = strlen(envp[i]) + 1;

		strings = strings - len;
		memcpy(strings, envp[i], len);
		envp_addr[i] = strings;
	}

	strings = strings - 16;
	strings = (char *)((uintptr_t)strings & ~(uintptr_t)0xF);

	FILE *file = fopen("/dev/urandom", "r");

	fread(strings, 1, 16, file);
	fclose(file);

	void *random_addr = strings;

	uintptr_t phdr_addr = header->e_phoff;

	for (int i = 0; i < header->e_phnum; i++) {
		if (phdr[i].p_type == PT_LOAD && phdr[i].p_offset == 0) {
			phdr_addr = phdr[i].p_vaddr + header->e_phoff;
			break;
		}
	}

	strings = (char *)((uintptr_t)strings & ~(uintptr_t)0xF);
	char *new_addr = strings - 200 * sizeof(uint64_t);
	uint64_t *stack_ptr = (uint64_t *)new_addr;
	int pos = 0;

	stack_ptr[pos++] = argc;

	for (int i = 0; i < argc; ++i)
		stack_ptr[pos++] = (uint64_t)argv_addr[i];

	stack_ptr[pos++] = 0;

	for (int i = 0; i < envp_count; ++i)
		stack_ptr[pos++] = (uint64_t)envp_addr[i];

	stack_ptr[pos++] = 0;

	stack_ptr[pos++] = AT_PHDR;
	stack_ptr[pos++] = phdr_addr;

	stack_ptr[pos++] = AT_PHENT;
	stack_ptr[pos++] = header->e_phentsize;

	stack_ptr[pos++] = AT_PHNUM;
	stack_ptr[pos++] = header->e_phnum;

	stack_ptr[pos++] = AT_PAGESZ;
	stack_ptr[pos++] = sysconf(_SC_PAGESIZE);

	stack_ptr[pos++] = AT_RANDOM;
	stack_ptr[pos++] = (uint64_t)random_addr;

	stack_ptr[pos++] = AT_NULL;
	stack_ptr[pos++] = 0;

	void *sp = (void *)((uintptr_t)stack_ptr & ~(uintptr_t)0xF);

	/**
	 * TODO: Support Static PIE Executables
	 * Map PT_LOAD segments at a random load base.
	 * Adjust virtual addresses of segments and entry point by load_base.
	 * Stack setup (argc, argv, envp, auxv) same as above.
	 */

	// TODO: Set the entry point and the stack pointer
	void (*entry)() = (void (*)())(uintptr_t)header->e_entry;

	// Transfer control
	__asm__ __volatile__(
			"mov %0, %%rsp\n"
			"xor %%rbp, %%rbp\n"
			"jmp *%1\n"
			:
			: "r"(sp), "r"(entry)
			: "memory"
			);
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
