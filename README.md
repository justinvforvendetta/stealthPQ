# StealthPQ

**One reusable receiving code. A fresh post-quantum destination for every payment.**

StealthPQ is a standalone C++ library for UTXO wallets. Share a receiving code once, then let senders derive a new ML-DSA-44 payment destination each time they use it. The receiving wallet can discover those payments while syncing, even if it was offline when they were sent.

[Build the library](#build-and-test) · [Integrate with a UTXO chain](INTEGRATION.md) · [Explore the C++ API](stealthpq.h)

## How it works

```mermaid
sequenceDiagram
    autonumber
    participant R as Receiving wallet
    participant C as UTXO chain
    participant S as Sending wallet

    rect rgb(49, 70, 100)
        R->>C: Publish an encrypted receiving profile
        C-->>R: Confirm the registration
        R-->>S: Share the reusable stealthpq1_ code
    end

    loop Each payment
        S->>C: Fetch the registration using the code
        C-->>S: Return the encrypted profile
        S->>S: Encapsulate a fresh secret and derive a payment key
        S->>C: Pay the fresh destination and publish the announcement
        C-->>R: Deliver the output and announcement during sync
        R->>R: Match the announcement to the destination
    end

    R->>R: Derive the spending key when ready to sign
```

The code gives a sender access to the encrypted public receiving profile. The sender can identify the output they created. Chain observers can still see payment outputs, amounts, and announcements. Wallets must protect their scan profile and keep it in their backups.

## Cryptographic components

| Primitive | Where it is used |
| --- | --- |
| **ML-KEM-768** | Establishes a fresh shared secret per payment. The announcement carries the KEM ciphertext so the receiving wallet can recover that secret. |
| **SHAKE128 and SHAKE256** | Expand the domain-separated inputs used to derive the public and private payment key material. |
| **ML-DSA-44** | Signs and verifies spends for the derived payment key. |
| **AES-256-GCM** | Encrypts and authenticates the published receiving profile. |
| **SHA-256** | Commits to the registration bytes, checks receiving-code encoding, and supplies the default 32-byte payment ID. Hosts can use their own native 32-byte ID mapping. |

The receiving code never contains the scan seed or the spending seed. Scanning uses the scan seed and public derivation material. Signing additionally requires the wallet’s spending seed.

## Build and test

Use a C++17 compiler, CMake 3.20 or newer, and OpenSSL 3.5 or newer with ML-KEM and ML-DSA enabled in its provider.

```sh
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Set `-DOPENSSL_ROOT_DIR=/path/to/openssl` at configure time if CMake needs help finding your OpenSSL installation.

## Integrate into a wallet

```cmake
add_subdirectory(vendor/stealthpq)
target_link_libraries(your_wallet PRIVATE StealthPQ::stealthpq)
```

| Wallet action | Library API | Host responsibility |
| --- | --- | --- |
| Create a receiving code | `CreateProfile`, `ReceivingCode` | Persist the profile and publish its registration. |
| Send | `DecodeRecipient`, `CreatePayment` | Resolve the registration and add the payment output and announcement. |
| Detect | `Recognize` | Supply the actual output’s destination ID and its candidate announcement. |
| Spend | `SignPayment`, `Verify` | Compute the chain’s signing message, assemble the spend, and validate it using the native rules. |

StealthPQ supplies the cryptographic layer and a portable payload format. Your chain supplies native ML-DSA-44 spend validation, transaction framing, relay policy, wallet storage, and chain scanning. Start with [the UTXO integration guide](INTEGRATION.md) for exact field layouts, adapter requirements, and an end-to-end acceptance test. Coding agents can start with [AGENTS.md](AGENTS.md).

## License and credit

**StealthPQ was created by Justin Valo** ([sunerok.dev](https://sunerok.dev/) | [github.com/justinvforvendetta](https://github.com/justinvforvendetta)).

StealthPQ is licensed under the [Apache License 2.0](LICENSE). When distributing software that incorporates it, retain the applicable notices and reproduce the attribution in [NOTICE](NOTICE) as required by the license.
