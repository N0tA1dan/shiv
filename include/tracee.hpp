#pragma once

#include <iostream>
#include <vector>
#include <string>
#include <memory>
#include <cstdint>

class Tracee{
private:
  struct impl;
  std::unique_ptr<impl> m_impl;

public:
  
  Tracee();
  ~Tracee();

  void initProc(const std::string& procName);

  [[nodiscard]] uint64_t createAlloc(size_t size);

  void readPayloadFromFile(std::string fileName);

  void writeBytes(uint64_t addr, const std::vector<std::byte>& data);

  void makeExec(uint64_t addr, size_t size);

  void hookFunction(int64_t functionAddr, uint64_t payloadAddr);

  void waitForMain(int64_t mainAddr);

  void detach();

  [[nodiscard]] int64_t getPid();

  [[nodiscard]] uint64_t getLibraryAddr(const std::string& libraryName);

  [[nodiscard]] uint64_t callDlOpen(const uint64_t addr, const std::string& path, const int flags);

  [[nodiscard]] uint64_t getBaseAddr();

};
