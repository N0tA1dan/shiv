# 14th September 2026


Have target process call mmap() somehow. probably can hack it via ptrace


# 16 September 2026

Pass all arguments to child process.

Also use PATH or figure out how to let shiv know about programs  locally. for example: ./shiv test
instead of: ./shiv ./shiv


## 18 September 2026:

I will use ptrace() PEEKTEXT and POKETEXT to modify the instruction. the idea is that i will save the current registers, RAX, RIP, ETC. using PEEKTEXT to get the current instruction. then i would need to use POKETEXT to write a syscall instruction to that same address somehow. Then fill the registers with the mmap arguments, then i will need to call ptract() PTRACE_SINGLESTEP. then restore the registers after confirming the mmap worked.

I first need to figure out if PEEKTEXT returns the address that the program is currently being executed at

check out https://github.com/akamai/linux-process-injection/blob/main/src/ptrace_primitives.c for more help


<sys/user.h> describes the user_regs_struct which is utilized by ptrace PTRACE_GETREGS. If you look at the struct you can see all the general purpose registers available for said system. Im assuming the struct will differ depending on the architecture as well.

# 20 September 2026

I kinda have to reverse engineer what mmap looks like in assembly because the linux docs dont really give me the exact registers the arguments have to go in. if that makes sense. Im using godbolt.org as a reference with just a program that calls mmap()

heres the exact x86_64 intel assembly for an mmap call of this c code:

```C
int main(void) {
    char *p = mmap(NULL, 100, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

}
```


Assembly:

```
mov     r9d, 0
mov     r8d, -1
mov     ecx, 34
mov     edx, 3
mov     esi, 100
mov     edi, 0
call    "mmap"
mov     QWORD PTR [rbp-8], rax
mov     eax, 0
```


What i need to do now is to peek the word at oldRegs.RIP and save it, then use PTRACE_POKE to overwrite that instruction to the syscall instruction

also i found a source that provides the registers we need to move into accurately for a mmap syscall: https://syscalls.mebeim.net/?table=x86/64/x64/latest

chromium also explains it a bit more: www.chromium.org/chromium-os/developer-library/reference/linux-constants/syscalls/

# 23 September 2026

I completed the basic logic to call mmap within a remote process, next is to clean it up because its very messy. I should also learn how to do a trampoline hook now


# 25 September 2026

I implemented pImpl idiom. So now i can develop both for linux and windows and maybe another platform.

I need to clean up all the code next, pass arguments to target binary, and figure out the next stage of process injection 

The next next step is to write a payload into the mmap memory: My idea to do this is to get the payload in bytes, and write the bytes word by word using PTRACE_POKETEXT, and the target address we are writing to is starting at the base of mmap (aka what mmap returned).


I may need to do some sort of .so (shared library) injection if i want to write payloads in c, Ill postpone this until i get actual shellcode injection working first

[ x ] Payload build pipeline (shellcode): 1. Write payload.c/.s (freestanding, no libc, no globals/strings, syscalls only)
2. Compile: gcc -Os -ffreestanding -fno-stack-protector \
-fno-asynchronous-unwind-tables -fcf-protection=none \
-c payload.c -o payload.o
      3. Extract raw bytes: objcopy -O binary -j .text payload.o payload.bin
      4. VERIFY: ndisasm -b 64 payload.bin  (must be clean, self-contained instrs)
      5. Feed bytes to injector (xxd -i, or read file at runtime)
      Gotchas: no external refs, entry @ offset 0, only .text survives

IMPORTANT NOTE: Allocating R + W + E with mmap could fail because some kernels may protect against it. 

The proper way would probably to just allocate the memory first (R+W), then after writing the payload to memory, call mprotect to change the permissions of that memory to R + E



# 28 September 2026

- [ x ] Add a makeSyscall function to tracee_linux within the impl struct.

[ ] Clean tf up for makeSyscall. Also clean everything up. low key am itching to not use claude or chatgpt

- [ x ]mmprotect allocated memory when writing payload 

Probably add an index of the allocated Payload, just in case you call writePayload multiple times

# 29 September 2026

- [ x ] Make writePayload arguments uint64_t instead of long long int, cast if needed for negative numbers

I should probably save the protection state of the pages allocated by mmap. I should also make a function that will help change the pages state instead of doing it within a function

# 1 October 2026

https://linuxvox.com/blog/aslr-linux/

I need to get the address of functions in order to actually write instructions within them for the trampoline to work. ASLR is something that kind of defeats this currently. However ASLR only works if you cant read /proc/<pid>/maps. But we can since we own the process.

Check out this source specifically section 4 which covers how to get addresses despite ASLR: https://mathscantor.github.io/posts/linux-processing-injection-guide/part-2-attaching-and-defeating-aslr/

# 2 October 2026

I need to replace all exit(EXIT_FAILURES) with throwing exceptions.

I should actually put the getBaseAddr() just in initProc(). I should detect if its PIE or no because that determines if i need to calculate the ASLR base address.

# 6 October 2026

I moved getBaseAddr logic into initProc but now i need to test if a binary is PIE or not.

Make a function that writes the hook at a given address/function

I want to write helper functions/library functions that allow for the process state to be changed, like pause/start or continue/pause.

I need to determine if a program is PIE or non-PIE. To do this i can try and read the ELF header at offset 0x10 which can tell me if an executable is a shared object or an executable. If its a shared object it COULD be PIE, but most likely not.

Check the header definition on wikipedia which explains it pretty well: https://en.wikipedia.org/wiki/Executable_and_Linkable_Format#File_layout

i basically want to read e_type

check out https://unix.stackexchange.com/questions/89211/how-to-test-whether-a-linux-binary-was-compiled-as-position-independent-code 


Maybe i should try shared library injection using dlopen. I basically would have to resolve dlopen in the target process and then force it to call dlopen. Then users can write their hooks as shared libraries which they can add and import other libraries, like libc. This would be probably the easiest thing for users to write their own payloads.

# 12 october 2026

- [x] move elf parsing to member method of impl
- [x] detach method made for tracee

I need to fix up the error handling in writePayload. Also i want to clean things up for reading the ELF header. Then after all that ill work on .so injection which means i gotta call dlopen(), which also means i gotta find where the libc is at in memory so its more reading /proc/<pid>/maps

In the future im going to add an attach() tracee method so you can attach to an existing process instead of always having to spawn your target if you want to hook it. This has some issues  though like multi threading so id have to stop every  running thread of a process when i attach to it. But the detach logic would be the same

# 16 October 2026

I want to make a symbol hook resolver instead of a user adding an address. basically ill have to read the symbol table of a binary to find the symbols, then i could make it an option for a user to pass a symbol name and itll hook that instead of finding addresses

in order to do .so injection i need to find libc loaded into the process. This means i need to wait for the process to load libc, so i need to overwrite the entry point which is in the ELF header

# 24 October 2026

To resolve libc functions we need to find the library first, then use an offset. I already did the first part which is resolving the library dynamically loaded into the process, now i need a elegant way to call functions within a library. Maybe ill make a public tracee function that accepts a hard coded address + the library name then resolves the library base address. So then the math is:

real function addr = lib base addr + target function addr

The issue is that idk if i want a hard coded address and make a function called like callDlOpen() or something or i have that as a public facing interface which would make things dynamic and more professional i guess

# 6 November 2026

I made the function signature in tracee.hpp for calling library functions. We take a function address + a vector of args.

Next is to work on the logic. it will be kind of like makeSyscall, but we need to get the return value that the function returns. After this we can basically finish up shared-library injection then we will be able to finally move onto windows hopefully.

# 9 December 2026

## .so injection plan — build bottom up:

**Layer 1 — `callInTarget(funcAddr, arg1, arg2)` (the engine)**
- like makeSyscall but for function calls
- PTRACE_SETREGS: rax = funcAddr, rdi = arg1, rsi = arg2
- patch 3 bytes at RIP: `FF D0 CC` (call rax + int3)
- PTRACE_CONT (not singlestep — dlopen is thousands of instrs), wait for SIGTRAP
- read RAX, restore old bytes + regs
- NOTE: check RSP 16-byte alignment before call or dlopen will crash (SSE)

**Layer 2 — `callDlOpen(path)` and `callDlSym(handle, symbolName)`**
- write string into alloc region, get its address
- look up dlopen/__libc_dlopen_mode and dlsym in libc via ELF .dynsym parse
- call callInTarget with those args

**Layer 3 — `injectLibrary(soPath)` and `resolveHookAddr(handle, sym)`**
- injectLibrary: write path to alloc, callDlOpen → returns handle
- resolveHookAddr: write sym name to alloc, callDlSym(handle, name) → returns fn ptr

**Layer 4 — `hookWithLibrary(targetFuncAddr, soPath)`**
- injectLibrary → handle
- resolveHookAddr(handle, "shiv_hook") → hook fn addr
- patch target: movabs rax, hookFuncAddr / jmp rax (existing hookFunction logic)
- user's .so just exports `shiv_hook` with same signature as hooked fn

## misc notes

- `callLibraryFunction` in tracee.hpp is redundant — remove it, replace with `callInTarget`
- this is the same pattern frida uses: inject a .so via dlopen, that .so is the agent that runs hooks. frida just makes the payload a JS runtime. we make it user-written C.
- `callInTarget` is impl-defined (low level ptrace machinery, same as makeSyscall)
- `callDlOpen`, `callDlSym` are Tracee members (higher level, deal with strings + libc symbol lookup)
