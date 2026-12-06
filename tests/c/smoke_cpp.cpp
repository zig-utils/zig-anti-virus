/* Verifies that include/zav.h compiles cleanly as C++17 with -Wall -Wextra -Werror. */
#include <cstdint>
#include "zav.h"

int main() {
  if (zav_abi_version() != 1u) return 1;
  (void)zav_version_v1();
  zav_open_opts opts{};
  opts.size = static_cast<uint32_t>(sizeof(opts));
  opts.flags = ZAV_OPEN_ALLOW_UNSIGNED;
  opts.detect_pua = 0u;
  zav_engine* engine = nullptr;
  if (zav_engine_open(nullptr, &opts, &engine) != ZAV_INVALID_ARGUMENT) return 2;
  return 0;
}
