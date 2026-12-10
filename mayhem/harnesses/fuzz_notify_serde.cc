// Fuzzes the OOB notification wire decoder (p2p/util/common.h,
// deserialize_notify_msg / serialize_notify_msg -- the format introduced by
// upstream 61aca91817). The input is one OOB frame payload as process_meta
// handlers receive it. A payload that decodes must re-serialize to the exact
// same bytes (the decoder's own contract: "the embedded lengths account for
// the payload exactly").
#include <cstdint>
#include <cstdlib>
#include <string>

#include "util/common.h"

extern "C" int LLVMFuzzerTestOneInput(uint8_t const* data, size_t size) {
  std::string payload(reinterpret_cast<char const*>(data), size);
  NotifyMsg m;
  if (!deserialize_notify_msg(payload, m)) return 0;
  if (serialize_notify_msg(m) != payload) abort();
  NotifyMsg again;
  if (!deserialize_notify_msg(serialize_notify_msg(m), again)) abort();
  if (again.msg_type != m.msg_type || again.name != m.name ||
      again.msg != m.msg)
    abort();
  return 0;
}
