// Copyright (c) 2026 Justin Valo (https://github.com/justinvforvendetta)
// SPDX-License-Identifier: Apache-2.0

#ifndef STEALTHPQ_H
#define STEALTHPQ_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace stealthpq {

using Bytes = std::vector<unsigned char>;
using Digest = std::array<unsigned char, 32>;
using SpendingSeed = std::array<unsigned char, 32>;
using ScanSeed = std::array<unsigned char, 64>;

inline constexpr std::size_t REGISTRATION_SIZE = 4156;
inline constexpr std::size_t ANNOUNCEMENT_SIZE = 1088;
inline constexpr std::size_t PUBLIC_KEY_SIZE = 1312;
inline constexpr std::size_t SIGNATURE_SIZE = 2420;
inline constexpr char CODE_PREFIX[] = "stealthpq1_";
inline constexpr std::size_t CODE_SIZE = sizeof(CODE_PREFIX) - 1 + 96;

// Persist each field in authenticated, encrypted wallet storage. The spending
// seed belongs in the spending keystore and is never part of a profile.
struct Profile {
    Digest spending_root_id{};
    Digest read_key{};
    Digest registration_id{};
    Bytes master_public;
    ScanSeed scan_seed{};

    ~Profile();
};

struct LockedProfileDeleter {
    void operator()(Profile* profile) const noexcept;
};

// Use the factories below to keep the inline scan seed and read key in locked
// memory. Destroying the handle wipes both fields and releases the pages.
using LockedProfile = std::unique_ptr<Profile, LockedProfileDeleter>;

// Allocate an empty profile for direct deserialization. Returns an empty
// handle if allocation or page locking is unavailable.
[[nodiscard]] LockedProfile AllocateLockedProfile() noexcept;

// Check required fields and the packed master vector after authenticated restore.
[[nodiscard]] bool ValidateProfile(const Profile& profile);

struct Recipient {
    std::uint32_t lookup_hint{};
    Digest read_key{};
    Digest registration_id{};
};

struct Payment {
    Digest destination{};
    Bytes announcement;
};

// Map a raw ML-DSA-44 public key to the 32 bytes the host uses to identify its
// native spend condition. Use the same deterministic mapping on both sides.
using DestinationMapper = bool(const Bytes& public_key, Digest& destination);
bool DestinationId(const Bytes& public_key, Digest& destination);

// Use a stable application and network identifier as scope on both sides.
// A lookup hint of zero is valid. Hints are advisory and application-defined.
bool CreateProfile(const std::string& scope, const SpendingSeed& root, Profile& profile, Bytes& registration);
// Create a profile directly in locked memory. Leaves registration untouched
// on failure, including when page locking is unavailable.
[[nodiscard]] LockedProfile CreateLockedProfile(const std::string& scope, const SpendingSeed& root, Bytes& registration);
std::string ReceivingCode(const std::string& scope, const Profile& profile, std::uint32_t lookup_hint = 0);
bool DecodeRecipient(const std::string& scope, const std::string& code, Recipient& recipient);
bool CreatePayment(const std::string& scope, const Recipient& recipient, const Bytes& registration, Payment& payment,
                   DestinationMapper& map_destination = DestinationId);

// Supply the destination from the actual payment output and its announcement.
// On success, public_key is the ML-DSA-44 public key for that output.
bool Recognize(const std::string& scope, const Profile& profile, const Payment& payment, Bytes& public_key,
               DestinationMapper& map_destination = DestinationId);
bool SignPayment(const std::string& scope, const Profile& profile, const SpendingSeed& root,
                 const Payment& payment, const Bytes& message, const Bytes& context, Bytes& signature,
                 DestinationMapper& map_destination = DestinationId);
bool Verify(const Bytes& public_key, const Bytes& message, const Bytes& context, const Bytes& signature);

} // namespace stealthpq

#endif // STEALTHPQ_H
