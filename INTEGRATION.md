# Integrate StealthPQ into a UTXO wallet

This guide is for a C++ wallet and node implementing payments through native ML-DSA-44 outputs. The same adapter pattern applies to a project such as Rufus or Beetcoin. Discover what the target chain actually accepts by checking its source and running a transaction against an unmodified node on a local test chain.

## Confirm the chain capabilities

| Capability | What to find in the target repository |
| --- | --- |
| Native PQ spend | The script or witness version that verifies ML-DSA-44. Identify its activation gate, public-key encoding, signature field, signing message, and signature context. |
| Destination encoding | The native 32-byte identifier computed from the raw 1,312-byte public key and the script that locks an output to it. Confirm byte order at the script boundary. |
| Registration carrier | A transport for the full 4,156-byte payload. Check the node’s consensus, relay, and block assembly rules with all framing overhead included. |
| Payment carrier | A transport for the full 1,088-byte announcement in the same transaction as the payment. Check how the wallet pairs a candidate announcement with actual outputs. |
| Wallet lifecycle | The sync, reorg, rescan, encrypted storage, backup, and signing hooks for receiving and spending a UTXO. |

If the node cannot validate the spend or carry these bytes, identify the concrete missing capability. Wallet code alone cannot add a consensus or relay capability. Evaluate any proposed consensus or policy change separately from the wallet integration.

## Connect the wallet

1. **Choose a scope.** Use a stable, case-sensitive identifier such as `rufus.main`, `rufus.test`, or `beetcoin.regtest`. Scope length is 1–128 ASCII characters from `A–Z`, `a–z`, `0–9`, `.`, `_`, and `-`. Use the same scope throughout a network and keep it stable for historical payments.
2. **Bind the destination.** The default `DestinationId` returns SHA-256 of the raw ML-DSA-44 public key. If the host commits to the key differently, pass the same `DestinationMapper` to `CreatePayment`, `Recognize`, and `SignPayment`. The mapper must return the exact 32 bytes the host’s consensus expects. Use the native locking script that validates this mapping.
3. **Register.** Obtain a 32-byte spending seed from the wallet keystore. Use `CreateLockedProfile` to create a profile in locked memory, or `CreateProfile` for the value-based API. Durably save the receiver profile and registration bytes before broadcasting. Use the same registration bytes when retrying. Resolve the registration by its SHA-256 commitment. Publish and share `ReceivingCode` once the host wallet marks the registration usable.
4. **Send.** Call `DecodeRecipient`, resolve the raw registration by `registration_id`, and call `CreatePayment`. Put the destination into the native locking output. Carry the announcement bytes together with the payment. A lookup hint may help locate the record and can be ignored.
5. **Receive.** Parse framed announcements and eligible payment outputs from relevant transactions. Pass the announcement and the destination ID read from the actual output into `Recognize`. Store recognized outputs by outpoint and update their wallet status during reorgs. Run the same recognition path during rescan and restore.
6. **Spend.** Read the retained announcement and destination for the outpoint, compute the host signing message and context, and call `SignPayment` with the original spending seed. Place the returned signature and the recovered public key in the chain’s native spend format. Verify using the node’s standard transaction validation.

Keep the scan seed, read key, and wallet records linking codes to payments in authenticated, encrypted wallet storage. Back up every profile field and its association with the wallet’s spending seed. Keep the spending seed in the wallet’s keystore. The library’s `Profile` is an in-memory value. Serialize its fields explicitly, since a C++ object dump includes process-specific data.

### Restore a profile

1. Decode the authenticated wallet record directly into the profile fields. When using locked memory, call `AllocateLockedProfile` before decoding, keep the handle alive for as long as the wallet needs the profile, and pass `*profile` to the library.
2. Require `ValidateProfile` to succeed before publishing the restored profile or installing it for scanning. This checks the required identifiers, read key, and packed master vector. The wallet authenticates the record and restores it under its original scope and spending-seed association.

The locked-profile factories return an empty handle when page locking is unavailable, including when the process reaches its operating-system limit. Handle that outcome through the wallet’s storage policy. A handle protects the inline scan seed and read key while they reside in the profile. Wallet serialization buffers, copies of profile fields, and provider-managed memory have their own lifetimes and protection.

## Portable wire format

The code is ASCII `stealthpq1_` followed by 96 unpadded Base64url characters. The payload is exactly 72 bytes. The standalone scope and envelope define a distinct format. A pre-existing chain-specific code needs that chain’s original decoder and derivation parameters.

| Code payload offset | Length | Field |
| --- | ---: | --- |
| 0 | 4 | Lookup hint as an unsigned little-endian integer. Zero is valid. |
| 4 | 32 | AES-256-GCM registration read key. |
| 36 | 32 | SHA-256 of the raw registration record. |
| 68 | 4 | First four bytes of SHA-256 over the ASCII string `StealthPQ v1 <scope> code checksum` followed by payload bytes 0–67. |

| Raw registration offset | Length | Field |
| --- | ---: | --- |
| 0 | 12 | Random AES-GCM nonce. |
| 12 | 4,128 | AES-GCM ciphertext. The plaintext is the 2,944-byte packed master public vector followed by the 1,184-byte raw ML-KEM-768 public key. |
| 4,140 | 16 | AES-GCM authentication tag. |

The registration’s authenticated associated data is the ASCII string `StealthPQ v1 <scope> registration`. The commitment covers all 4,156 raw bytes, before the host adds script, witness, or other transport framing. The announcement is exactly 1,088 raw bytes of ML-KEM-768 ciphertext. The host must agree on its framing and remove it before calling the library. The default destination ID is SHA-256 of all 1,312 raw public key bytes in their original order. The raw signature is 2,420 bytes. The API accepts signing messages up to 65,536 bytes and contexts up to 255 bytes.

## Acceptance test on the target chain

- Register a code and back up the receiving wallet. Fund it twice from a separate wallet using the same code. Confirm that the destinations differ.
- Bring the receiving wallet back online or restore it from the backup. Confirm that it finds both outputs after sync or rescan.
- Spend both outputs through the target chain’s normal wallet path. Confirm an unmodified node relays, mines, and validates the spends.
- Check a reorg around registration or payment, and confirm that neither orphaned registrations nor orphaned payments remain credited.
- Check the activation boundary on a fresh local chain. Confirm that the wallet exposes the feature only when the target chain supports it.

The standalone round-trip test demonstrates the API without chain services. It checks repeat payments, profile restore, matching announcements to outputs, signing, and a chain-specific destination mapping. [C++ round-trip example](tests/roundtrip.cpp)
