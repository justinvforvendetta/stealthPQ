# StealthPQ integration instructions

StealthPQ is a C++17 library for UTXO wallets with native ML-DSA-44 spend support. Use these files in this order.

1. [INTEGRATION.md](INTEGRATION.md) defines the adapter contract, network scope, payload layouts, and target-chain acceptance test.
2. [stealthpq.h](stealthpq.h) is the public API. [tests/roundtrip.cpp](tests/roundtrip.cpp) demonstrates registration through spend verification, including a custom destination mapper.
3. [CMakeLists.txt](CMakeLists.txt) exports `StealthPQ::stealthpq`. Link it to the wallet and use an OpenSSL provider with ML-KEM-768 and ML-DSA-44.

Before editing a target repository such as Rufus or Beetcoin, locate its native PQ script verifier, 32-byte destination encoding, data relay and block assembly policies, wallet scan and rescan paths, encrypted storage, and transaction signing entry points. Use its existing functionality for framing, activation, sighash, and signatures. Keep integration code in the host adapter and leave the portable formats and derivation labels unchanged.

Validate against an unmodified target node using the registration → send → restore → spend test. Report concrete gaps in native spend validation, payload transport, or wallet behavior. Preserve [NOTICE](NOTICE), [LICENSE](LICENSE), and the copyright headers when vendoring source.
