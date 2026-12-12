#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <cstdint>
#include <cstdlib>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <unistd.h>
#include "tracee.hpp"

// ----------------------------------------------------------------------------
// Demo payload: writes "hooked meow :3\n" to stdout then returns.
// Used by the 'demo' subcommand so there is always something to test with
// without needing an external .bin file.
// ----------------------------------------------------------------------------
static const uint8_t DEMO_PAYLOAD[] = {
  0x48, 0xc7, 0xc0, 0x01, 0x00, 0x00, 0x00,   // mov rax, 1        (sys_write)
  0x48, 0xc7, 0xc7, 0x01, 0x00, 0x00, 0x00,   // mov rdi, 1        (stdout)
  0x48, 0x8d, 0x35, 0x0a, 0x00, 0x00, 0x00,   // lea rsi, [rip+10] -> string below
  0x48, 0xc7, 0xc2, 0x0f, 0x00, 0x00, 0x00,   // mov rdx, 15       (length)
  0x0f, 0x05,                                 // syscall
  0xc3,                                       // ret
  'h','o','o','k','e','d',' ','m','e','o','w',' ',':','3','\n'
};

// ----------------------------------------------------------------------------
// usage: printed when arguments are wrong
// ----------------------------------------------------------------------------
static void usage(const char* prog) {
  std::cerr
    << "usage:\n"
    << "  " << prog << " <target> asm  <main-offset> <hook-offset> <payload.bin>\n"
    << "  " << prog << " <target> so   <main-offset> <hook-offset> <dlopen-offset> <library.so>\n"
    << "  " << prog << " <target> demo <main-offset> <hook-offset>\n"
    << "\n"
    << "  all offsets are hex (e.g. 0x1149)\n"
    << "  for PIE binaries offsets are relative to the binary load address\n"
    << "  for non-PIE binaries offsets are absolute addresses\n"
    << "  dlopen-offset: offset of dlopen within libc (nm -D /usr/lib/libc.so.6 | grep dlopen)\n";
}

// ----------------------------------------------------------------------------
// load a raw binary payload from disk into a byte vector
// ----------------------------------------------------------------------------
static std::vector<std::byte> loadPayload(const std::string& path) {
  std::ifstream f(path, std::ios::binary | std::ios::ate);
  if (!f) {
    throw std::runtime_error("error: cannot open payload file: " + path);
  }
  auto size = f.tellg();
  f.seekg(0);
  std::vector<std::byte> buf(size);
  f.read(reinterpret_cast<char*>(buf.data()), size);
  if (!f) {
    throw std::runtime_error("error: failed to read payload file: " + path);
  }
  return buf;
}

// ----------------------------------------------------------------------------
// inject a shellcode payload: allocate RW, write, flip RX, hook the function
// ----------------------------------------------------------------------------
static void injectAsm(Tracee& tracee, uint64_t hookOffset, const std::vector<std::byte>& payload) {
  uint64_t payloadAddr = tracee.createAlloc(payload.size());
  std::cout << "[shiv] payload mapped at 0x" << std::hex << payloadAddr << "\n";

  tracee.writeBytes(payloadAddr, payload);
  tracee.makeExec(payloadAddr, payload.size());

  tracee.hookFunction(static_cast<int64_t>(hookOffset), payloadAddr);
  std::cout << "[shiv] hooked 0x" << std::hex << hookOffset << " -> 0x" << payloadAddr << "\n";
}

// ----------------------------------------------------------------------------
// inject a shared library via dlopen.
// hookOffset is accepted but .so hooking is a future step — the library
// constructor already runs on load, which is enough to verify injection works.
// ----------------------------------------------------------------------------
static void injectSo(Tracee& tracee, uint64_t hookOffset, uint64_t dlopenOffset, const std::string& soPath) {
  uint64_t handle = tracee.callDlOpen(dlopenOffset, soPath, 2 /* RTLD_NOW */);
  if (handle == 0) {
    throw std::runtime_error("error: dlopen returned NULL -- check the .so path and dlopen offset");
  }
  std::cout << "[shiv] dlopen handle: 0x" << std::hex << handle << "\n";

  if (hookOffset != 0) {
    std::cout << "[shiv] note: function hooking after .so injection not yet wired up\n";
  }
}

// ----------------------------------------------------------------------------
// main
// ----------------------------------------------------------------------------
int main(int argc, char* argv[]) {

  if (argc < 5) {
    usage(argv[0]);
    return EXIT_FAILURE;
  }

  const std::string target  = argv[1];
  const std::string mode    = argv[2];

  if (mode != "asm" && mode != "so" && mode != "demo") {
    std::cerr << "error: unknown mode '" << mode << "'\n";
    usage(argv[0]);
    return EXIT_FAILURE;
  }

  if (mode == "asm" && argc < 6) { usage(argv[0]); return EXIT_FAILURE; }
  if (mode == "so"  && argc < 7) { usage(argv[0]); return EXIT_FAILURE; }

  try {
    const uint64_t mainOffset = std::stoull(argv[3], nullptr, 16);
    const uint64_t hookOffset = std::stoull(argv[4], nullptr, 16);

    Tracee tracee;

    tracee.initProc(target);
    std::cout << "[shiv] pid:       " << std::dec << tracee.getPid() << "\n";
    std::cout << "[shiv] base:      0x" << std::hex << tracee.getBaseAddr() << "\n";

    // wait until main() before injecting -- dynamic linker is done and
    // all shared libraries (including libc) are mapped by this point
    tracee.waitForMain(static_cast<int64_t>(mainOffset));
    std::cout << "[shiv] stopped at main\n";
    std::cout << "[shiv] libc base: 0x" << std::hex << tracee.getLibraryAddr("libc") << "\n";

    if (mode == "asm") {
      std::vector<std::byte> payload = loadPayload(argv[5]);
      std::cout << "[shiv] payload:   " << std::dec << payload.size() << " bytes\n";
      injectAsm(tracee, hookOffset, payload);
    }
    else if (mode == "so") {
      uint64_t dlopenOffset = std::stoull(argv[5], nullptr, 16);
      std::string soPath    = argv[6];
      injectSo(tracee, hookOffset, dlopenOffset, soPath);
    }
    else if (mode == "demo") {
      std::vector<std::byte> payload(
          reinterpret_cast<const std::byte*>(DEMO_PAYLOAD),
          reinterpret_cast<const std::byte*>(DEMO_PAYLOAD + sizeof(DEMO_PAYLOAD)));
      injectAsm(tracee, hookOffset, payload);
    }

    tracee.detach();
    std::cout << "[shiv] detached\n";

  } catch (const std::exception& e) {
    std::cerr << e.what() << "\n";
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}
