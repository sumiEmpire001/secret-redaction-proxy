#include "redactor.hpp"
#include <cassert>
#include <string>
int main() {
  std::string out="unchanged";
  assert(redaction::redact("user=a password=hunter2&token=abc",out)==redaction::OK);
  assert(out=="user=a password=[REDACTED]&token=[REDACTED]");
  assert(redaction::redact("API_KEY=xyz, next=ok",out)==redaction::OK);
  assert(out=="API_KEY=[REDACTED], next=ok");
  std::string before=out;
  assert(redaction::redact(std::string(4097,'x'),out)==redaction::INVALID_INPUT && out==before);
  assert(redaction::redact("secret=\n",out)==redaction::OK);
  return 0;
}
