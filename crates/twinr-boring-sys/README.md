# twinr-boring-sys

The BoringSSL [twinr](https://github.com/stophydotdev/twinr) links, and the functions of it twinr calls. It is for twinr alone: the functions declared follow what twinr needs, not BoringSSL's whole API.

- The source is the tree `boring-sys 5.6.1` ships, checked against a pinned SHA-256, with the four patches in `patches/` on top. `BORING_BSSL_SOURCE_PATH` names an unpatched copy of that tree to build without a network.
- Every symbol is built as `TWINR_<name>`, so it links next to another BoringSSL or OpenSSL.
- A build needs a C++ compiler and `curl`. On x86_64 Windows, NASM assembles BoringSSL's assembly when it is installed, and committed objects stand in when it is not.
- The build checks each declaration in `src/bindings.rs` against BoringSSL's headers, so one that differs does not compile.
- `BORING_BSSL_INSTALL_DIR` copies the built libraries into an empty directory, and `BORING_BSSL_PATH` links those instead of building.
