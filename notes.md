# Notes

## Linux Documentation

PTRACE DOCS: https://www.man7.org/linux/man-pages/man2/ptrace.2.html

MMAP DOCS: https://linux.die.net/man/2/mmap

SYSCONF (used for getting page size): https://www.man7.org/linux/man-pages/man3/sysconf.3.html

https://linux.die.net/man/2/mprotect

ASLR: https://linuxvox.com/blog/aslr-linux/


## 1 October 2026


I found a really good guide/series that goes into depth of linux process injection. They use a lot of the same logic but they look for code caves i believe, not mmap forcefully to get an executable piece of memory

source: https://mathscantor.github.io/posts/linux-processing-injection-guide/part-1-overview/

## 6 October 2026

Ghidra and objdump and gdb seem to get the correct static address of instructions in a binary. so im **assuming** people could insert the address from ghidra or any other debugger/disassembler into shiv and itll hook normally

For the hook payload, if you have the same parameters for your target function, you can access the values passed to the target function when its called. they have to be exact with the same types and everything

## 10 December 2026

Realized writePayload was doing too much. I realized i needed to write other things into a processes memory besides payloads, such as strings for arguments to be passed to functions. So i changed it up a bit and gave the burden of handling addresses to the user. pretty big of a change but its much cleaner and actually is what i intended a while back when i said holding mmap'd address as a m_impl member was a bad idea.

## 11 December 2026

Instead of having users always write long payloads for shared library injection and hooking, maybe we can write a stub that acts as a communicator to a server, and the server can send commands on how to control said process, so we dont need to use ptrace.

### Next steps

1. `test/agent.c` — constructor + pthread listener, Unix socket, `for(;;)` command loop
2. `include/shiv/hooks.h` — `HOOK` and `ORIG` macros only
3. Wire `main.cpp` so after detach it connects to the socket and sends hook commands

### Injection sequence

```
1. ptrace attach
2. inject shellcode → dlopen("agent.so")
3. agent.so constructor runs, spawns listener thread
4. ptrace detach
5. target resumes normally, agent thread running silently alongside
```

After detach, TracerPid in /proc/<pid>/status returns to 0 — no tracer visible. All further control is over the socket, ptrace is never needed again.

Injecting at startup sidesteps the concurrency problem. The race risk is mid-execution injection where other threads are live and you corrupt state during the patch window. At startup there's one thread and nothing is running, so the window is clean. Mid-execution injection would require pausing all threads via ptrace before patching.

### Hook library exports

For the agent to find hook functions in hooks.so, they must be exported — `dlsym` only resolves symbols with default visibility. Use this macro in the hooks.so header:

```c
#define HOOK __attribute__((visibility("default")))
```

User marks each hook with `HOOK`. Build hooks.so with `-fvisibility=hidden` so nothing leaks accidentally — only `HOOK`-marked functions are visible.

`dlsym(handle, "strstr")` returns the address of that function in the mapped .so. The agent uses this address as the JMP target when patching the real function. The agent also fills in an `orig_fn` pointer in hooks.so (resolved via `dlsym` on the real symbol before patching) so the hook can call through to the original.
