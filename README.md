<h1 align="center">
  <img src="docs/stealthpq-banner.png" alt="StealthPQ — Post-quantum payments for UTXO wallets" width="100%">
</h1>

<p align="center"><strong>Fresh post-quantum destinations from one receiving key.</strong></p>

<p align="center">
  <a href="#how-it-works">How it works</a> ·
  <a href="#build-and-test">Build and test</a> ·
  <a href="INTEGRATION.md">UTXO integration</a> ·
  <a href="stealthpq.h">C++ API</a>
</p>

StealthPQ is a standalone C++ library for UTXO wallets. Share a receiving code once. Each sender derives a fresh ML-DSA-44 destination for their payment, and your wallet discovers the payment as it syncs, even if you were offline when it was sent.

## How it works

```mermaid
flowchart LR
    R["<b>Register</b><br/>Publish the encrypted profile<br/>and share the code once confirmed"]
    S["<b>Send</b><br/>Resolve the profile, derive a fresh<br/>destination, and attach an announcement"]
    D["<b>Detect</b><br/>Match the announcement<br/>to the payment while syncing"]
    R --> S --> D
    classDef register fill:#17263B,stroke:#789BD6,color:#EDF4FF,stroke-width:1.5px;
    classDef send fill:#183130,stroke:#68D6BC,color:#ECFFF9,stroke-width:1.5px;
    classDef detect fill:#28233E,stroke:#A995DF,color:#F8F2FF,stroke-width:1.5px;
    class R register;
    class S send;
    class D detect;
```

| Stage | What goes on chain | What the wallet does |
| :--- | :--- | :--- |
| **Register** | An encrypted receiving profile | The receiving wallet publishes the registration and shares the reusable `stealthpq1_` code with senders once the registration is confirmed. |
| **Send** | A payment to the fresh destination and its announcement | The sending wallet resolves the profile through the code and derives a new destination for this payment. |
| **Detect and spend** | The original output and announcement, followed later by a spend | The receiving wallet matches the announcement to the output during sync. It uses its spending seed to sign when the funds are spent. |

The sender can identify the output they created. Chain observers can see payment outputs, amounts, and announcements. Keep the scan profile in an encrypted wallet backup so it can be restored and used to scan for payments.

## Cryptographic components

| Role | Primitive | Used for |
| :--- | :--- | :--- |
| **Key encapsulation** | `ML-KEM-768` | Establishes a fresh shared secret. The payment announcement carries the ciphertext the receiving wallet uses to recover it. |
| **Key derivation** | `SHAKE128` · `SHAKE256` | Expand domain-separated inputs into public and private payment key material. |
| **Spending signature** | `ML-DSA-44` | Signs and verifies spends for the derived payment key. |
| **Profile encryption** | `AES-256-GCM` | Encrypts and authenticates the published receiving profile. |
| **Commitments and identifiers** | `SHA-256` | Commits to the registration bytes, checks code encoding, and computes the default 32-byte destination ID. Hosts can supply their native 32-byte mapping. |

> [!NOTE]
> The receiving code contains neither the scan seed nor the spending seed. Detection uses the scan seed and public derivation material. Spending also requires the wallet’s spending seed.

## Build and test

| C++ standard | Build system | Cryptographic provider |
| :---: | :---: | :--- |
| **C++17** | **CMake 3.20+** | **OpenSSL 3.5+** with ML-KEM and ML-DSA enabled |

```sh
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

If CMake needs help locating OpenSSL, configure with `-DOPENSSL_ROOT_DIR=/path/to/openssl`.

## Integrate into a wallet

```cmake
add_subdirectory(vendor/stealthpq)
target_link_libraries(your_wallet PRIVATE StealthPQ::stealthpq)
```

| Wallet action | StealthPQ API | Host responsibility |
| :--- | :--- | :--- |
| **Create a code** | `CreateLockedProfile` or `CreateProfile`<br>`ReceivingCode` | Persist the scan profile and publish the registration. |
| **Restore a profile** | `AllocateLockedProfile`<br>`ValidateProfile` | Authenticate and decode the stored fields before enabling scanning. |
| **Send a payment** | `DecodeRecipient`<br>`CreatePayment` | Resolve the registration, frame the payment output and announcement, and broadcast. |
| **Detect a payment** | `Recognize` | Supply the destination ID from the actual output and a candidate announcement. |
| **Spend an output** | `SignPayment`<br>`Verify` | Compute the chain’s signing message and use its native spend format and validation rules. |

StealthPQ provides the cryptographic layer and portable payload format. The host supplies native ML-DSA-44 spend validation, transaction framing, relay, encrypted storage, and chain scanning.

[Integration guide and wire format](INTEGRATION.md) · [End-to-end acceptance test](INTEGRATION.md#acceptance-test-on-the-target-chain) · [Round-trip example](tests/roundtrip.cpp) · [Coding agent guide](AGENTS.md)

## License and credit

**StealthPQ was created by Justin Valo.** [sunerok.dev](https://sunerok.dev/) · [github.com/justinvforvendetta](https://github.com/justinvforvendetta)

StealthPQ is licensed under the [Apache License 2.0](LICENSE). When distributing software that incorporates it, retain the applicable notices and reproduce the attribution in [NOTICE](NOTICE) as required by the license.
