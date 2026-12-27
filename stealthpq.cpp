// Copyright (c) 2026 Justin Valo (https://github.com/justinvforvendetta)
// SPDX-License-Identifier: Apache-2.0

#include "stealthpq.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <memory>
#include <new>
#include <utility>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(__unix__) || defined(__APPLE__)
#include <sys/mman.h>
#endif

namespace stealthpq {
namespace {
constexpr int N = 256;
constexpr int Q = 8380417;
constexpr int INVERSE_N = 8347681;

using Polynomial = std::array<int, N>;
using Seed = std::array<unsigned char, 32>;
using PublicVector = std::array<Polynomial, 4>;
using ScanPublicKey = std::array<unsigned char, 1184>;

struct PrivateMaterial {
    std::array<unsigned char, 66> expansion{};
    std::array<unsigned char, 512> samples{};
    std::array<Polynomial, 8> polynomials{};

    ~PrivateMaterial()
    {
        OPENSSL_cleanse(expansion.data(), expansion.size());
        OPENSSL_cleanse(samples.data(), samples.size());
        OPENSSL_cleanse(polynomials.data(), sizeof(polynomials));
    }
};

bool Shake(const EVP_MD* algorithm, const void* in, size_t in_size, unsigned char* out, size_t out_size,
           const void* suffix = nullptr, size_t suffix_size = 0)
{
    const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    return ctx && EVP_DigestInit_ex(ctx.get(), algorithm, nullptr) == 1 &&
        EVP_DigestUpdate(ctx.get(), in, in_size) == 1 &&
        (!suffix_size || EVP_DigestUpdate(ctx.get(), suffix, suffix_size) == 1) &&
        EVP_DigestFinalXOF(ctx.get(), out, out_size) == 1;
}

int Reduce(int64_t value)
{
    const int residue = value % Q;
    return residue < 0 ? residue + Q : residue;
}

const Polynomial& TwiddleFactors()
{
    static const Polynomial factors = [] {
        Polynomial result{};
        int power = 1;
        for (int index = 0; index < N; ++index) {
            int reversed = 0;
            for (int bits = index, i = 0; i < 8; ++i, bits >>= 1) {
                reversed = (reversed << 1) | (bits & 1);
            }
            result[reversed] = power;
            power = Reduce(int64_t{power} * 1753);
        }
        return result;
    }();
    return factors;
}

void ForwardNTT(Polynomial& values)
{
    const auto& factors = TwiddleFactors();
    int root = 0;
    for (int width = N / 2; width >= 1; width /= 2) {
        for (int first = 0; first < N; first += 2 * width) {
            const int factor = factors[++root];
            for (int i = first; i < first + width; ++i) {
                const int x = values[i];
                const int y = Reduce(int64_t{factor} * values[i + width]);
                values[i] = Reduce(x + y);
                values[i + width] = Reduce(x - y);
            }
        }
    }
}

void InverseNTT(Polynomial& values)
{
    const auto& factors = TwiddleFactors();
    int root = N;
    for (int width = 1; width < N; width *= 2) {
        for (int first = 0; first < N; first += 2 * width) {
            const int factor = factors[--root];
            for (int i = first; i < first + width; ++i) {
                const int x = values[i];
                const int y = values[i + width];
                values[i] = Reduce(x + y);
                values[i + width] = Reduce(int64_t{factor} * (y - x));
            }
        }
    }
    for (int& value : values) value = Reduce(int64_t{value} * INVERSE_N);
}

bool ExpandPrivate(const Seed& seed, const std::string& domain, PrivateMaterial& material)
{
    auto& expansion = material.expansion;
    if (!Shake(EVP_shake256(), domain.data(), domain.size(), expansion.data(), 64,
               seed.data(), seed.size())) return false;
    for (size_t i = 0; i < material.polynomials.size(); ++i) {
        expansion[64] = i; // The polynomial number is a two-byte little-endian suffix.
        auto& samples = material.samples;
        if (!Shake(EVP_shake256(), expansion.data(), expansion.size(), samples.data(), samples.size())) return false;
        auto& polynomial = material.polynomials[i];
        int coefficient = 0;
        for (unsigned char byte : samples) {
            for (const int nibble : {byte & 15, byte >> 4}) {
                if (nibble < 15 && coefficient < N) polynomial[coefficient++] = 1 - nibble % 3;
            }
        }
        if (coefficient != N) return false;
    }
    return true;
}

bool MatrixPolynomial(const std::array<unsigned char, 34>& seed, Polynomial& polynomial)
{
    std::array<unsigned char, 2048> bytes{};
    if (!Shake(EVP_shake128(), seed.data(), seed.size(), bytes.data(), bytes.size())) return false;
    int coefficient = 0;
    for (size_t i = 0; i + 2 < bytes.size() && coefficient < N; i += 3) {
        const int value = bytes[i] | (bytes[i + 1] << 8) | ((bytes[i + 2] & 0x7f) << 16);
        if (value < Q) polynomial[coefficient++] = value;
    }
    return coefficient == N;
}

struct SharedMatrix {
    std::array<unsigned char, 34> seed{};
    std::array<PublicVector, 4> rows{};
    bool valid{false};

    explicit SharedMatrix(const std::string& domain)
    {
        if (!Shake(EVP_shake256(), domain.data(), domain.size(), seed.data(), 32)) return;
        for (size_t row = 0; row < rows.size(); ++row) {
            seed[33] = row;
            for (size_t col = 0; col < rows[row].size(); ++col) {
                seed[32] = col;
                if (!MatrixPolynomial(seed, rows[row][col])) return;
            }
        }
        valid = true;
    }
};

struct Derivation {
    SharedMatrix matrix;
    std::string master;
    std::string tweak;
    std::string nonce;

    explicit Derivation(const std::string& prefix)
        : Derivation(prefix + " shared matrix", prefix + " master", prefix + " payment tweak", prefix + " child nonce") {}

    Derivation(const std::string& matrix_domain, const std::string& master_domain,
               const std::string& tweak_domain, const std::string& nonce_domain)
        : matrix(matrix_domain), master(master_domain), tweak(tweak_domain), nonce(nonce_domain) {}
};

bool DerivePublicVector(const Seed& seed, const SharedMatrix& matrix, const std::string& domain, PublicVector& result)
{
    PrivateMaterial material;
    if (!matrix.valid || !ExpandPrivate(seed, domain, material)) return false;

    for (size_t col = 0; col < result.size(); ++col) ForwardNTT(material.polynomials[col]);
    for (size_t row = 0; row < result.size(); ++row) {
        auto& product = result[row];
        for (size_t col = 0; col < result.size(); ++col) {
            for (int i = 0; i < N; ++i) {
                product[i] = Reduce(product[i] + int64_t{matrix.rows[row][col][i]} * material.polynomials[col][i]);
            }
        }
        InverseNTT(product);
        for (int i = 0; i < N; ++i) product[i] = Reduce(product[i] + material.polynomials[row + result.size()][i]);
    }
    return true;
}

constexpr size_t PACKED_VECTOR_SIZE = 4 * N * 23 / 8;
constexpr size_t CHECKSUM_SIZE = 4;
constexpr size_t PAYLOAD_SIZE = 72;
constexpr size_t PROFILE_SIZE = PACKED_VECTOR_SIZE + ScanPublicKey{}.size();
constexpr size_t NONCE_SIZE = 12;
constexpr size_t TAG_SIZE = 16;
static_assert(PROFILE_SIZE + NONCE_SIZE + TAG_SIZE == REGISTRATION_SIZE, "StealthPQ registration payload size");

struct Secret {
    Seed value{};
    ~Secret() { OPENSSL_cleanse(value.data(), value.size()); }
};

using KeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using KeyContext = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

KeyPtr ScanKey(const ScanSeed& seed)
{
#if defined(OSSL_PKEY_PARAM_ML_KEM_SEED) && !defined(OPENSSL_NO_ML_KEM)
    KeyContext ctx(EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr), EVP_PKEY_CTX_free);
    EVP_PKEY* key = nullptr;
    if (seed.size() != 64 || !ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1) return {nullptr, EVP_PKEY_free};
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, const_cast<unsigned char*>(seed.data()), seed.size()),
        OSSL_PARAM_construct_end()
    };
    if (EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_KEYPAIR, params) != 1) {
        EVP_PKEY_free(key);
        return {nullptr, EVP_PKEY_free};
    }
    return {key, EVP_PKEY_free};
#else
    (void)seed;
    return {nullptr, EVP_PKEY_free};
#endif
}

bool Decapsulate(const Profile& profile, const Bytes& ciphertext, Secret& shared)
{
    if (ciphertext.size() != ANNOUNCEMENT_SIZE) return false;
    const auto scan_key = ScanKey(profile.scan_seed);
    if (!scan_key) return false;
    KeyContext ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, scan_key.get(), nullptr), EVP_PKEY_CTX_free);
    size_t size = shared.value.size();
    return ctx && EVP_PKEY_decapsulate_init(ctx.get(), nullptr) == 1 &&
        EVP_PKEY_decapsulate(ctx.get(), shared.value.data(), &size, ciphertext.data(), ciphertext.size()) == 1 &&
        size == shared.value.size();
}

bool CryptEnvelope(const std::string& aad, const unsigned char* key, bool encrypt,
                   Bytes& record, unsigned char* plain, int plain_size)
{
    if (encrypt) {
        record.resize(NONCE_SIZE + plain_size + TAG_SIZE);
        if (RAND_bytes(record.data(), NONCE_SIZE) != 1) return false;
    }
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    auto* cipher = record.data() + NONCE_SIZE;
    auto* tag = cipher + plain_size;
    int size = 0;
    unsigned char tail[EVP_MAX_BLOCK_LENGTH];
    if (!ctx || EVP_CipherInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, key, record.data(), encrypt) != 1 ||
        EVP_CipherUpdate(ctx.get(), nullptr, &size, reinterpret_cast<const unsigned char*>(aad.data()), static_cast<int>(aad.size())) != 1 ||
        EVP_CipherUpdate(ctx.get(), encrypt ? cipher : plain, &size,
                         encrypt ? plain : cipher, plain_size) != 1 || size != plain_size ||
        (!encrypt && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, TAG_SIZE, tag) != 1) ||
        EVP_CipherFinal_ex(ctx.get(), tail, &size) != 1 || size != 0) return false;
    return !encrypt || EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, TAG_SIZE, tag) == 1;
}

template<typename Buffer, typename Vector>
void AppendPacked(Buffer& bytes, const Vector& vector, int width)
{
    uint32_t pending = 0;
    int bits = 0;
    for (const auto& polynomial : vector) {
        for (const int coefficient : polynomial) {
            pending |= static_cast<uint32_t>(coefficient) << bits;
            bits += width;
            while (bits >= 8) {
                bytes.push_back(pending & 0xff);
                pending >>= 8;
                bits -= 8;
            }
        }
    }
}

bool Unpack(const Bytes& bytes, PublicVector& master)
{
    if (bytes.size() != PACKED_VECTOR_SIZE) return false;
    uint32_t pending = 0;
    int bits = 0;
    auto byte = bytes.begin();
    for (auto& polynomial : master) {
        for (int& coefficient : polynomial) {
            while (bits < 23) {
                pending |= uint32_t{*byte++} << bits;
                bits += 8;
            }
            coefficient = pending & ((1 << 23) - 1);
            if (coefficient >= Q) return false;
            pending >>= 23;
            bits -= 23;
        }
    }
    return true;
}

bool Encapsulate(ScanPublicKey& public_key, Bytes& ciphertext, Seed& shared)
{
    const std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> importer(
        EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr), EVP_PKEY_CTX_free);
    if (!importer || EVP_PKEY_fromdata_init(importer.get()) != 1) return false;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, public_key.data(), public_key.size()),
        OSSL_PARAM_construct_end()
    };
    EVP_PKEY* raw = nullptr;
    const int imported = EVP_PKEY_fromdata(importer.get(), &raw, EVP_PKEY_PUBLIC_KEY, params);
    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(raw, EVP_PKEY_free);
    if (imported != 1) return false;

    const std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
        EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr), EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_public_check(ctx.get()) != 1 || EVP_PKEY_encapsulate_init(ctx.get(), nullptr) != 1) return false;
    size_t ciphertext_size = ciphertext.size();
    size_t shared_size = shared.size();
    return EVP_PKEY_encapsulate(ctx.get(), ciphertext.data(), &ciphertext_size, shared.data(), &shared_size) == 1 &&
        ciphertext_size == ciphertext.size() && shared_size == shared.size();
}

bool ChildPublic(const Derivation& domains, const Bytes& packed, const Secret& shared, Bytes& pub, PublicVector* low = nullptr)
{
    PublicVector master{}, tweak{};
    if (!Unpack(packed, master) || !DerivePublicVector(shared.value, domains.matrix, domains.tweak, tweak)) return false;
    for (size_t row = 0; row < master.size(); ++row) {
        for (int i = 0; i < N; ++i) {
            const int t = Reduce(master[row][i] + tweak[row][i]);
            const int high = (t + 4095) >> 13;
            master[row][i] = high;
            if (low) (*low)[row][i] = 4096 - (t - (high << 13));
        }
    }
    OPENSSL_cleanse(tweak.data(), sizeof(tweak));
    // ML-DSA public keys encode the matrix seed first. All StealthPQ children
    // derived with the same matrix share this public prefix. The packed vector
    // distinguishes their keys.
    const auto& matrix_seed = domains.matrix.seed;
    pub.assign(matrix_seed.begin(), matrix_seed.begin() + 32);
    AppendPacked(pub, master, 10);
    return true;
}

constexpr size_t EXPANDED_KEY_SIZE = 2560;
constexpr size_t MAX_CONTEXT_SIZE = 255;
constexpr size_t MAX_MESSAGE_SIZE = 65536;
constexpr size_t ENCODED_SIZE = PAYLOAD_SIZE * 4 / 3;
static_assert(sizeof(CODE_PREFIX) - 1 + ENCODED_SIZE == CODE_SIZE, "StealthPQ code size");

bool ValidScope(const std::string& scope)
{
    return !scope.empty() && scope.size() <= 128 &&
        scope.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-") == std::string::npos;
}

std::string ScopeLabel(const std::string& scope)
{
    return "StealthPQ v1 " + scope;
}

bool Hash(const Bytes& bytes, Digest& digest, const std::string& prefix = {})
{
    const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    unsigned int size = 0;
    return ctx && EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) == 1 &&
        (prefix.empty() || EVP_DigestUpdate(ctx.get(), prefix.data(), prefix.size()) == 1) &&
        EVP_DigestUpdate(ctx.get(), bytes.data(), bytes.size()) == 1 &&
        EVP_DigestFinal_ex(ctx.get(), digest.data(), &size) == 1 && size == digest.size();
}

bool MasterSeed(const std::string& scope, const SpendingSeed& root, Secret& master)
{
    const auto domain = ScopeLabel(scope) + " spending root";
    return Shake(EVP_shake256(), domain.data(), domain.size(), master.value.data(), master.value.size(),
                 root.data(), root.size());
}

bool CryptRecord(const std::string& scope, const Digest& key, bool encrypt, Bytes& record, Bytes& plain)
{
    if (encrypt ? plain.size() != PROFILE_SIZE : record.size() != REGISTRATION_SIZE) return false;
    if (!encrypt) plain.resize(PROFILE_SIZE);
    return CryptEnvelope(ScopeLabel(scope) + " registration", key.data(), encrypt, record, plain.data(), PROFILE_SIZE);
}

std::string EncodePayload(const Bytes& bytes)
{
    std::array<unsigned char, ENCODED_SIZE + 1> encoded{};
    if (bytes.size() != PAYLOAD_SIZE ||
        EVP_EncodeBlock(encoded.data(), bytes.data(), static_cast<int>(bytes.size())) != ENCODED_SIZE) return {};
    std::string output(encoded.begin(), encoded.begin() + ENCODED_SIZE);
    std::replace(output.begin(), output.end(), '+', '-');
    std::replace(output.begin(), output.end(), '/', '_');
    return output;
}

KeyPtr ImportDSA(const unsigned char* data, size_t size, const char* parameter, int selection)
{
    KeyContext ctx(EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-44", nullptr), EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1) return {nullptr, EVP_PKEY_free};
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(parameter, const_cast<unsigned char*>(data), size),
        OSSL_PARAM_construct_end()
    };
    EVP_PKEY* raw = nullptr;
    const int imported = EVP_PKEY_fromdata(ctx.get(), &raw, selection, params);
    KeyPtr key(raw, EVP_PKEY_free);
    if (imported != 1) key.reset();
    return key;
}

bool PublicKey(EVP_PKEY* key, Bytes& output)
{
    if (!key) return false;
    Bytes candidate(PUBLIC_KEY_SIZE);
    size_t size = 0;
    if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, candidate.data(), candidate.size(), &size) != 1 ||
        size != candidate.size()) return false;
    output = std::move(candidate);
    return true;
}

bool RootId(const SpendingSeed& root, Digest& id)
{
    const auto key = ImportDSA(root.data(), root.size(), OSSL_PKEY_PARAM_ML_DSA_SEED, EVP_PKEY_KEYPAIR);
    Bytes public_key;
    return PublicKey(key.get(), public_key) && DestinationId(public_key, id);
}

bool HasProfileFields(const Profile& profile)
{
    return profile.master_public.size() == PACKED_VECTOR_SIZE &&
        profile.registration_id != Digest{} && profile.read_key != Digest{} && profile.spending_root_id != Digest{};
}

struct PrivateBytes {
    Bytes value;
    explicit PrivateBytes(size_t capacity) { value.reserve(capacity); }

    ~PrivateBytes()
    {
        if (!value.empty()) OPENSSL_cleanse(value.data(), value.size());
    }
};

struct PrivateVector {
    PublicVector value{};

    ~PrivateVector() { OPENSSL_cleanse(value.data(), sizeof(value)); }
};

KeyPtr SpendingKey(const std::string& scope, const Profile& profile, const SpendingSeed& root,
                   const Payment& payment, DestinationMapper& map_destination)
{
    const Derivation domains(ScopeLabel(scope));
    Secret shared, master;
    PrivateMaterial base, tweak;
    PrivateVector low;
    Digest root_id{}, destination{};
    Bytes pub;
    if (!RootId(root, root_id) || root_id != profile.spending_root_id ||
        !MasterSeed(scope, root, master) || !Decapsulate(profile, payment.announcement, shared) ||
        !ChildPublic(domains, profile.master_public, shared, pub, &low.value) ||
        !map_destination(pub, destination) || destination != payment.destination ||
        !ExpandPrivate(master.value, domains.master, base) ||
        !ExpandPrivate(shared.value, domains.tweak, tweak)) return {nullptr, EVP_PKEY_free};

    // Pack the expanded ML-DSA-44 key inside the signing call only.
    for (size_t row = 0; row < base.polynomials.size(); ++row) {
        for (int i = 0; i < N; ++i) {
            base.polynomials[row][i] = 2 - base.polynomials[row][i] - tweak.polynomials[row][i];
        }
    }
    PrivateBytes nonce(domains.nonce.size() + master.value.size() + shared.value.size());
    nonce.value.insert(nonce.value.end(), domains.nonce.begin(), domains.nonce.end());
    nonce.value.insert(nonce.value.end(), master.value.begin(), master.value.end());
    nonce.value.insert(nonce.value.end(), shared.value.begin(), shared.value.end());
    PrivateBytes storage(EXPANDED_KEY_SIZE);
    auto& expanded = storage.value;
    expanded.resize(128);
    std::copy_n(pub.begin(), 32, expanded.begin());
    if (!Shake(EVP_shake256(), nonce.value.data(), nonce.value.size(), expanded.data() + 32, 32) ||
        !Shake(EVP_shake256(), pub.data(), pub.size(), expanded.data() + 64, 64)) return {nullptr, EVP_PKEY_free};
    AppendPacked(expanded, base.polynomials, 3);
    AppendPacked(expanded, low.value, 13);
    if (expanded.size() != EXPANDED_KEY_SIZE) return {nullptr, EVP_PKEY_free};
    auto key = ImportDSA(expanded.data(), expanded.size(), OSSL_PKEY_PARAM_PRIV_KEY, EVP_PKEY_KEYPAIR);
    Bytes check;
    if (!PublicKey(key.get(), check) || check != pub) key.reset();
    return key;
}

bool CreatePaymentFromRecord(const std::string& scope, const Digest& read_key, const Digest& registration_id,
                             const Bytes& registration, Payment& payment, DestinationMapper& map_destination)
{
    Digest digest{};
    if (!ValidScope(scope) || registration.size() != REGISTRATION_SIZE || read_key == Digest{} ||
        !Hash(registration, digest) || digest != registration_id) return false;
    Bytes record(registration), plain;
    if (!CryptRecord(scope, read_key, false, record, plain)) return false;

    const Derivation domains(ScopeLabel(scope));
    ScanPublicKey scan{};
    std::copy(plain.begin() + PACKED_VECTOR_SIZE, plain.end(), scan.begin());
    plain.resize(PACKED_VECTOR_SIZE);
    Payment candidate;
    candidate.announcement.resize(ANNOUNCEMENT_SIZE);
    Bytes public_key;
    Secret shared;
    if (!Encapsulate(scan, candidate.announcement, shared.value) ||
        !ChildPublic(domains, plain, shared, public_key) ||
        !map_destination(public_key, candidate.destination)) return false;
    payment = std::move(candidate);
    return true;
}

bool BuildProfile(const std::string& scope, const SpendingSeed& root, Profile& candidate, Bytes& record)
{
    if (!ValidScope(scope)) return false;
    const Derivation domains(ScopeLabel(scope));
    Secret master;
    PublicVector vector{};
    if (!RootId(root, candidate.spending_root_id) || !MasterSeed(scope, root, master) ||
        !DerivePublicVector(master.value, domains.matrix, domains.master, vector) ||
        RAND_priv_bytes(candidate.scan_seed.data(), candidate.scan_seed.size()) != 1 ||
        RAND_priv_bytes(candidate.read_key.data(), candidate.read_key.size()) != 1) return false;
    AppendPacked(candidate.master_public, vector, 23);
    const auto scan_key = ScanKey(candidate.scan_seed);
    ScanPublicKey pub{};
    size_t size = 0;
    if (!scan_key || EVP_PKEY_get_octet_string_param(scan_key.get(), OSSL_PKEY_PARAM_PUB_KEY,
                                                     pub.data(), pub.size(), &size) != 1 || size != pub.size()) return false;
    Bytes plain(candidate.master_public);
    plain.insert(plain.end(), pub.begin(), pub.end());
    if (!CryptRecord(scope, candidate.read_key, true, record, plain) ||
        !Hash(record, candidate.registration_id) || !ValidateProfile(candidate)) return false;

    // Confirm that the installed provider can sign for a destination derived
    // from the exact record a sender will read.
    Payment payment;
    Bytes public_key, signature;
    const Bytes message{'S', 'P', 'Q', 1};
    const Bytes context{'S', 'P', 'Q', '-', 'c', 'h', 'e', 'c', 'k'};
    return CreatePaymentFromRecord(scope, candidate.read_key, candidate.registration_id, record, payment, DestinationId) &&
        Recognize(scope, candidate, payment, public_key) &&
        SignPayment(scope, candidate, root, payment, message, context, signature) &&
        Verify(public_key, message, context, signature);
}

} // namespace

Profile::~Profile()
{
    OPENSSL_cleanse(read_key.data(), read_key.size());
    OPENSSL_cleanse(scan_seed.data(), scan_seed.size());
}

void LockedProfileDeleter::operator()(Profile* profile) const noexcept
{
    if (!profile) return;
    profile->~Profile();
#if defined(_WIN32)
    VirtualUnlock(profile, sizeof(Profile));
    VirtualFree(profile, 0, MEM_RELEASE);
#elif defined(__unix__) || defined(__APPLE__)
    munmap(profile, sizeof(Profile));
#endif
}

LockedProfile AllocateLockedProfile() noexcept
{
    // Use a dedicated mapping so releasing it cannot unlock any other object.
    void* storage = nullptr;
#if defined(_WIN32)
    storage = VirtualAlloc(nullptr, sizeof(Profile), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (storage && !VirtualLock(storage, sizeof(Profile))) {
        VirtualFree(storage, 0, MEM_RELEASE);
        return {};
    }
#elif defined(__unix__) || defined(__APPLE__)
    storage = mmap(nullptr, sizeof(Profile), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (storage == MAP_FAILED) return {};
    if (!storage || mlock(storage, sizeof(Profile)) != 0) {
        munmap(storage, sizeof(Profile));
        return {};
    }
#endif
    if (!storage) return {};
    return LockedProfile(::new (storage) Profile{});
}

bool ValidateProfile(const Profile& profile)
{
    PublicVector master{};
    return HasProfileFields(profile) && Unpack(profile.master_public, master);
}

bool DestinationId(const Bytes& public_key, Digest& destination)
{
    Digest candidate{};
    if (public_key.size() != PUBLIC_KEY_SIZE || !Hash(public_key, candidate)) return false;
    destination = candidate;
    return true;
}

bool CreateProfile(const std::string& scope, const SpendingSeed& root, Profile& profile, Bytes& registration)
{
    Profile candidate;
    Bytes record;
    if (!BuildProfile(scope, root, candidate, record)) return false;
    profile = candidate;
    registration = std::move(record);
    return true;
}

LockedProfile CreateLockedProfile(const std::string& scope, const SpendingSeed& root, Bytes& registration)
{
    auto profile = AllocateLockedProfile();
    Bytes record;
    if (!profile || !BuildProfile(scope, root, *profile, record)) return {};
    registration = std::move(record);
    return profile;
}

std::string ReceivingCode(const std::string& scope, const Profile& profile, uint32_t lookup_hint)
{
    if (!ValidScope(scope) || !ValidateProfile(profile)) return {};
    Bytes bytes;
    bytes.reserve(PAYLOAD_SIZE);
    for (unsigned int shift = 0; shift < 32; shift += 8) bytes.push_back(static_cast<unsigned char>(lookup_hint >> shift));
    bytes.insert(bytes.end(), profile.read_key.begin(), profile.read_key.end());
    bytes.insert(bytes.end(), profile.registration_id.begin(), profile.registration_id.end());
    Digest digest{};
    if (!Hash(bytes, digest, ScopeLabel(scope) + " code checksum")) return {};
    bytes.insert(bytes.end(), digest.begin(), digest.begin() + CHECKSUM_SIZE);
    const std::string encoded = EncodePayload(bytes);
    return encoded.empty() ? std::string{} : CODE_PREFIX + encoded;
}

bool DecodeRecipient(const std::string& scope, const std::string& code, Recipient& recipient)
{
    if (!ValidScope(scope) || code.size() != CODE_SIZE || code.compare(0, sizeof(CODE_PREFIX) - 1, CODE_PREFIX) != 0) return false;
    auto encoded = code.substr(sizeof(CODE_PREFIX) - 1);
    if (encoded.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") != std::string::npos) return false;
    std::replace(encoded.begin(), encoded.end(), '-', '+');
    std::replace(encoded.begin(), encoded.end(), '_', '/');
    Bytes bytes(PAYLOAD_SIZE);
    if (EVP_DecodeBlock(bytes.data(), reinterpret_cast<const unsigned char*>(encoded.data()),
                        static_cast<int>(encoded.size())) != PAYLOAD_SIZE) return false;

    const Bytes body(bytes.begin(), bytes.end() - CHECKSUM_SIZE);
    Digest digest{};
    if (!Hash(body, digest, ScopeLabel(scope) + " code checksum") ||
        !std::equal(bytes.end() - CHECKSUM_SIZE, bytes.end(), digest.begin())) return false;

    Recipient candidate;
    for (unsigned int i = 0; i < 4; ++i) candidate.lookup_hint |= uint32_t{bytes[i]} << (i * 8);
    std::copy_n(bytes.begin() + 4, candidate.read_key.size(), candidate.read_key.begin());
    std::copy_n(bytes.begin() + 36, candidate.registration_id.size(), candidate.registration_id.begin());
    if (candidate.read_key == Digest{} || candidate.registration_id == Digest{}) return false;
    recipient = candidate;
    return true;
}

bool CreatePayment(const std::string& scope, const Recipient& recipient, const Bytes& registration, Payment& payment,
                   DestinationMapper& map_destination)
{
    return CreatePaymentFromRecord(scope, recipient.read_key, recipient.registration_id, registration, payment, map_destination);
}

bool Recognize(const std::string& scope, const Profile& profile, const Payment& payment, Bytes& public_key,
               DestinationMapper& map_destination)
{
    if (!ValidScope(scope) || !HasProfileFields(profile) || payment.announcement.size() != ANNOUNCEMENT_SIZE) return false;
    const Derivation domains(ScopeLabel(scope));
    Secret shared;
    Bytes candidate;
    Digest destination{};
    if (!Decapsulate(profile, payment.announcement, shared) ||
        !ChildPublic(domains, profile.master_public, shared, candidate) ||
        !map_destination(candidate, destination) || destination != payment.destination) return false;
    public_key = std::move(candidate);
    return true;
}

bool SignPayment(const std::string& scope, const Profile& profile, const SpendingSeed& root,
                 const Payment& payment, const Bytes& message, const Bytes& context, Bytes& signature,
                 DestinationMapper& map_destination)
{
    if (!ValidScope(scope) || !HasProfileFields(profile) || payment.announcement.size() != ANNOUNCEMENT_SIZE ||
        context.size() > MAX_CONTEXT_SIZE || message.size() > MAX_MESSAGE_SIZE) return false;
    const auto key = SpendingKey(scope, profile, root, payment, map_destination);
    const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> signer(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    unsigned char empty = 0;
    OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
        context.empty() ? &empty : const_cast<unsigned char*>(context.data()), context.size()), OSSL_PARAM_construct_end()};
    if (!key || !signer ||
        EVP_DigestSignInit_ex(signer.get(), nullptr, nullptr, nullptr, nullptr, key.get(), params) != 1) return false;

    Bytes candidate(SIGNATURE_SIZE);
    size_t size = candidate.size();
    if (EVP_DigestSign(signer.get(), candidate.data(), &size, message.empty() ? &empty : message.data(), message.size()) != 1 ||
        size != candidate.size()) return false;
    signature = std::move(candidate);
    return true;
}

bool Verify(const Bytes& public_key, const Bytes& message, const Bytes& context, const Bytes& signature)
{
    if (public_key.size() != PUBLIC_KEY_SIZE || signature.size() != SIGNATURE_SIZE ||
        context.size() > MAX_CONTEXT_SIZE || message.size() > MAX_MESSAGE_SIZE) return false;
    const auto key = ImportDSA(public_key.data(), public_key.size(), OSSL_PKEY_PARAM_PUB_KEY, EVP_PKEY_PUBLIC_KEY);
    const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> verifier(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    unsigned char empty = 0;
    OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
        context.empty() ? &empty : const_cast<unsigned char*>(context.data()), context.size()), OSSL_PARAM_construct_end()};
    return key && verifier &&
        EVP_DigestVerifyInit_ex(verifier.get(), nullptr, nullptr, nullptr, nullptr, key.get(), params) == 1 &&
        EVP_DigestVerify(verifier.get(), signature.data(), signature.size(),
                         message.empty() ? &empty : message.data(), message.size()) == 1;
}

} // namespace stealthpq
