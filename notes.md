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
