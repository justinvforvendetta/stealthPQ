// Copyright (c) 2026 Justin Valo (https://github.com/justinvforvendetta)
// SPDX-License-Identifier: Apache-2.0

#include "stealthpq.h"

#include <iostream>
#include <stdexcept>

namespace {

void Require(bool result, const char* step)
{
    if (!result) throw std::runtime_error(step);
}

bool ExampleChainDestination(const stealthpq::Bytes& public_key, stealthpq::Digest& destination)
{
    if (!stealthpq::DestinationId(public_key, destination)) return false;
    destination.front() ^= 1;
    return true;
}

void RoundTrip()
{
    using namespace stealthpq;
    const std::string scope = "example.main";
    const std::string other_scope = "example.test";
    SpendingSeed root{}, wrong_root{};
    root.front() = 19;
    wrong_root.front() = 71;
    Profile profile;
    Bytes registration;
    Require(CreateProfile(scope, root, profile, registration), "create profile");
    Require(registration.size() == REGISTRATION_SIZE, "registration record size");
    Require(!CreateProfile("bad scope", root, profile, registration), "reject malformed scope");

    const auto code = ReceivingCode(scope, profile, 0xff203040);
    Require(code.size() == CODE_SIZE && code.rfind(CODE_PREFIX, 0) == 0, "code shape");
    Recipient recipient;
    Require(DecodeRecipient(scope, code, recipient), "decode receiving code");
    Require(recipient.lookup_hint == 0xff203040, "little-endian lookup hint");
    Require(recipient.registration_id == profile.registration_id, "registration locator");
    Require(!DecodeRecipient(other_scope, code, recipient), "reject code from another scope");
    Require(!DecodeRecipient(scope, code + "=", recipient), "reject padded code");
    auto altered = code;
    altered.back() = altered.back() == 'A' ? 'B' : 'A';
    Require(!DecodeRecipient(scope, altered, recipient), "reject changed code");

    Payment first, second;
    Require(CreatePayment(scope, recipient, registration, first), "create first payment");
    Require(CreatePayment(scope, recipient, registration, second), "create second payment");
    Require(first.destination != second.destination, "fresh destination for each payment");
    Require(first.announcement.size() == ANNOUNCEMENT_SIZE, "announcement size");
    Require(!CreatePayment(other_scope, recipient, registration, first), "reject mismatched registration scope");
    auto changed_registration = registration;
    changed_registration.front() ^= 1;
    Require(!CreatePayment(scope, recipient, changed_registration, first), "reject wrong registration commitment");
    auto wrong_read_key = recipient;
    wrong_read_key.read_key.front() ^= 1;
    Require(!CreatePayment(scope, wrong_read_key, registration, first), "reject wrong profile read key");

    // Restore only the persisted fields. No OpenSSL objects or spending seed
    // are needed to reconstruct the receiver's scan profile.
    Profile restored;
    restored.spending_root_id = profile.spending_root_id;
    restored.read_key = profile.read_key;
    restored.registration_id = profile.registration_id;
    restored.master_public = profile.master_public;
    restored.scan_seed = profile.scan_seed;
    Require(ReceivingCode(scope, restored, recipient.lookup_hint) == code, "restore receiving code");
    Bytes public_key, second_key;
    Require(Recognize(scope, restored, first, public_key), "recognize first payment");
    Require(Recognize(scope, restored, second, second_key), "recognize second payment");
    Require(public_key.size() == PUBLIC_KEY_SIZE && public_key != second_key, "distinct public keys");
    auto wrong_pair = first;
    wrong_pair.announcement = second.announcement;
    Require(!Recognize(scope, restored, wrong_pair, public_key), "reject announcement/output mismatch");
    wrong_pair.announcement.pop_back();
    Require(!Recognize(scope, restored, wrong_pair, public_key), "reject short announcement");

    const Bytes message{'p', 'a', 'y'};
    const Bytes context{'u', 't', 'x', 'o'};
    Bytes signature;
    Require(!SignPayment(scope, restored, wrong_root, first, message, context, signature), "reject wrong spending root");
    Require(SignPayment(scope, restored, root, first, message, context, signature), "sign restored payment");
    Require(signature.size() == SIGNATURE_SIZE, "signature size");
    Require(Verify(public_key, message, context, signature), "verify payment signature");
    Require(!Verify(second_key, message, context, signature), "reject signature for second payment");
    Require(!Verify(public_key, message, {}, signature), "reject wrong signing context");
    Require(SignPayment(scope, restored, root, second, {}, {}, signature), "sign empty message and context");
    Require(Verify(second_key, {}, {}, signature), "verify empty message and context");

    Payment native;
    Bytes native_key;
    Require(CreatePayment(scope, recipient, registration, native, ExampleChainDestination), "create host-mapped payment");
    Require(!Recognize(scope, restored, native, native_key), "reject a default mapping mismatch");
    Require(Recognize(scope, restored, native, native_key, ExampleChainDestination), "recognize host-mapped payment");
    Require(SignPayment(scope, restored, root, native, message, context, signature, ExampleChainDestination),
            "sign host-mapped payment");
    Require(Verify(native_key, message, context, signature), "verify host-mapped payment");
}

} // namespace

int main()
{
    try {
        RoundTrip();
    } catch (const std::exception& error) {
        std::cerr << "StealthPQ check failed: " << error.what() << '\n';
        return 1;
    }
}
