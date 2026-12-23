#include <algorithm>
#include <cctype>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/obj_mac.h>

// RAII deleters for OpenSSL structs
struct BnDeleter { void operator()(BIGNUM* p) const { BN_free(p); } };
struct BnCtxDeleter { void operator()(BN_CTX* p) const { BN_CTX_free(p); } };
struct EcGroupDeleter { void operator()(EC_GROUP* p) const { EC_GROUP_free(p); } };
struct EcPointDeleter { void operator()(EC_POINT* p) const { EC_POINT_free(p); } };

using BnPtr = std::unique_ptr<BIGNUM, BnDeleter>;
using BnCtxPtr = std::unique_ptr<BN_CTX, BnCtxDeleter>;
using EcGroupPtr = std::unique_ptr<EC_GROUP, EcGroupDeleter>;
using EcPointPtr = std::unique_ptr<EC_POINT, EcPointDeleter>;

static constexpr size_t P256_BYTES = 32;

std::string clean_hex(const std::string& raw) {
    size_t i = 0;
    while (i < raw.size() && std::isspace(static_cast<unsigned char>(raw[i]))) ++i;
    if (i + 1 < raw.size() && raw[i] == '0' && (raw[i + 1] == 'x' || raw[i + 1] == 'X')) {
        i += 2;
    }
    std::string out;
    out.reserve(raw.size() - i);
    for (; i < raw.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(raw[i]);
        if (std::isspace(c) || c == ':' || c == '-') continue;
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    throw std::invalid_argument(std::string("Invalid hex char: ") + c);
}

std::vector<unsigned char> hex_to_bytes(const std::string& raw) {
    std::string s = clean_hex(raw);
    if (s.size() % 2 != 0) throw std::invalid_argument("Hex string must have even length");
    std::vector<unsigned char> out;
    out.reserve(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2) {
        out.push_back(static_cast<unsigned char>((hex_val(s[i]) << 4) | hex_val(s[i + 1])));
    }
    return out;
}

std::string bytes_to_hex(const std::vector<unsigned char>& v) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (unsigned char b : v) {
        oss << std::setw(2) << static_cast<int>(b);
    }
    return oss.str();
}

void append_le16(std::vector<unsigned char>& buf, uint16_t val) {
    buf.push_back(static_cast<unsigned char>(val & 0xFF));
    buf.push_back(static_cast<unsigned char>((val >> 8) & 0xFF));
}

BnPtr bn_from_hex(const std::string& raw) {
    std::string s = clean_hex(raw);
    if (s.empty()) throw std::invalid_argument("Empty hex string");
    BIGNUM* bn = nullptr;
    int consumed = BN_hex2bn(&bn, s.c_str());
    BnPtr res(bn);
    if (consumed <= 0 || static_cast<size_t>(consumed) != s.size()) {
        throw std::invalid_argument("Invalid hex value: " + raw);
    }
    return res;
}

std::vector<unsigned char> bn_to_bin(const BIGNUM* bn, size_t len) {
    std::vector<unsigned char> buf(len, 0);
    if (BN_bn2binpad(bn, buf.data(), static_cast<int>(len)) != static_cast<int>(len)) {
        throw std::runtime_error("BN_bn2binpad failed");
    }
    return buf;
}

EcPointPtr make_point(const EC_GROUP* group, BN_CTX* ctx,
                      const std::string& x_hex, const std::string& y_hex) {
    BnPtr x = bn_from_hex(x_hex);
    BnPtr y = bn_from_hex(y_hex);
    EcPointPtr pt(EC_POINT_new(group));
    if (!pt) throw std::runtime_error("EC_POINT_new failed");
    if (EC_POINT_set_affine_coordinates(group, pt.get(), x.get(), y.get(), ctx) != 1 ||
        EC_POINT_is_on_curve(group, pt.get(), ctx) != 1) {
        throw std::runtime_error("Point is not on NIST P-256 curve");
    }
    return pt;
}

std::vector<unsigned char> hmac_sha256(const std::vector<unsigned char>& key,
                                       const std::vector<unsigned char>& data) {
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int out_len = 0;
    if (!HMAC(EVP_sha256(),
              key.data(), static_cast<int>(key.size()),
              data.data(), data.size(),
              out.data(), &out_len)) {
        throw std::runtime_error("HMAC-SHA256 failed");
    }
    out.resize(out_len);
    return out;
}

std::vector<unsigned char> kdf_sha256(const std::vector<unsigned char>& key,
                                      const std::string& label,
                                      const std::vector<unsigned char>& context,
                                      uint16_t length_bits) {
    if (length_bits % 8 != 0) throw std::invalid_argument("length_bits must be multiple of 8");
    size_t n_bytes = length_bits / 8;
    std::vector<unsigned char> out;
    out.reserve(n_bytes + 32);

    for (uint16_t counter = 1; out.size() < n_bytes; ++counter) {
        std::vector<unsigned char> msg;
        msg.reserve(2 + label.size() + context.size() + 2);
        append_le16(msg, counter);
        msg.insert(msg.end(), label.begin(), label.end());
        msg.insert(msg.end(), context.begin(), context.end());
        append_le16(msg, length_bits);

        auto block = hmac_sha256(key, msg);
        out.insert(out.end(), block.begin(), block.end());
    }
    out.resize(n_bytes);
    return out;
}

std::vector<unsigned char> sae_confirm(const std::vector<unsigned char>& kck,
                                       uint16_t send_confirm,
                                       const BIGNUM* s_a, const EC_POINT* e_a,
                                       const BIGNUM* s_b, const EC_POINT* e_b,
                                       const EC_GROUP* group, BN_CTX* ctx) {
    std::vector<unsigned char> msg;
    msg.reserve(2 + 32 + 64 + 32 + 64);
    append_le16(msg, send_confirm);

    auto append_bn = [&](const BIGNUM* bn) {
        auto b = bn_to_bin(bn, P256_BYTES);
        msg.insert(msg.end(), b.begin(), b.end());
    };
    auto append_pt = [&](const EC_POINT* pt) {
        BnPtr x(BN_new()), y(BN_new());
        if (EC_POINT_get_affine_coordinates(group, pt, x.get(), y.get(), ctx) != 1) {
            throw std::runtime_error("EC_POINT_get_affine_coordinates failed");
        }
        append_bn(x.get());
        append_bn(y.get());
    };

    append_bn(s_a);
    append_pt(e_a);
    append_bn(s_b);
    append_pt(e_b);
    return hmac_sha256(kck, msg);
}

struct PeerData {
    std::string scalar_hex;
    std::string elem_x_hex;
    std::string elem_y_hex;
    uint16_t send_confirm;
    std::string confirm_hex;
};

std::string solve_sae(const std::string& label,
                      const EC_GROUP* group, BN_CTX* ctx,
                      const BIGNUM* mask,
                      const std::vector<unsigned char>& salt,
                      const PeerData& own, const PeerData& peer) {
    const BIGNUM* q = EC_GROUP_get0_order(group);

    BnPtr own_s = bn_from_hex(own.scalar_hex);
    BnPtr peer_s = bn_from_hex(peer.scalar_hex);
    EcPointPtr own_e = make_point(group, ctx, own.elem_x_hex, own.elem_y_hex);
    EcPointPtr peer_e = make_point(group, ctx, peer.elem_x_hex, peer.elem_y_hex);

    // 1) rand = (own_s - mask) mod q
    BnPtr rand_val(BN_new());
    if (BN_mod_sub(rand_val.get(), own_s.get(), mask, q, ctx) != 1) {
        throw std::runtime_error("BN_mod_sub failed");
    }

    // 2) PWE = -(mask^-1 mod q) * own_e
    BnPtr inv_mask(BN_mod_inverse(nullptr, mask, q, ctx));
    if (!inv_mask) throw std::runtime_error("BN_mod_inverse failed");

    EcPointPtr pwe(EC_POINT_new(group));
    if (EC_POINT_mul(group, pwe.get(), nullptr, own_e.get(), inv_mask.get(), ctx) != 1 ||
        EC_POINT_invert(group, pwe.get(), ctx) != 1) {
        throw std::runtime_error("Failed to compute PWE");
    }

    // 3) SS = rand * (peer_s * PWE + peer_e)
    EcPointPtr tmp(EC_POINT_new(group));
    EcPointPtr ss(EC_POINT_new(group));
    if (EC_POINT_mul(group, tmp.get(), nullptr, pwe.get(), peer_s.get(), ctx) != 1 ||
        EC_POINT_add(group, tmp.get(), tmp.get(), peer_e.get(), ctx) != 1 ||
        EC_POINT_mul(group, ss.get(), nullptr, tmp.get(), rand_val.get(), ctx) != 1) {
        throw std::runtime_error("Failed to compute SS");
    }
    if (EC_POINT_is_at_infinity(group, ss.get())) {
        throw std::runtime_error("SS is point at infinity");
    }

    BnPtr ss_x(BN_new()), ss_y(BN_new());
    if (EC_POINT_get_affine_coordinates(group, ss.get(), ss_x.get(), ss_y.get(), ctx) != 1) {
        throw std::runtime_error("Failed to extract SS_x");
    }

    // 4) Derive keyseed, KCK, PMK, PMKID
    auto k = bn_to_bin(ss_x.get(), P256_BYTES);
    auto keyseed = hmac_sha256(salt, k);

    BnPtr sum_s(BN_new());
    if (BN_mod_add(sum_s.get(), own_s.get(), peer_s.get(), q, ctx) != 1) {
        throw std::runtime_error("BN_mod_add failed");
    }
    auto kdf_ctx = bn_to_bin(sum_s.get(), P256_BYTES);
    auto kck_pmk = kdf_sha256(keyseed, "SAE KCK and PMK", kdf_ctx, 512);

    std::vector<unsigned char> kck(kck_pmk.begin(), kck_pmk.begin() + 32);
    std::vector<unsigned char> pmk(kck_pmk.begin() + 32, kck_pmk.end());
    std::vector<unsigned char> pmkid(kdf_ctx.begin(), kdf_ctx.begin() + 16);

    auto c_own = bytes_to_hex(sae_confirm(kck, own.send_confirm, own_s.get(), own_e.get(),
                                          peer_s.get(), peer_e.get(), group, ctx));
    auto c_peer = bytes_to_hex(sae_confirm(kck, peer.send_confirm, peer_s.get(), peer_e.get(),
                                           own_s.get(), own_e.get(), group, ctx));

    bool ok_own = (c_own == clean_hex(own.confirm_hex));
    bool ok_peer = (c_peer == clean_hex(peer.confirm_hex));

    std::cout << "\n[" << label << "]\n"
              << "PMK               : " << bytes_to_hex(pmk) << "\n"
              << "PMKID             : " << bytes_to_hex(pmkid) << "\n"
              << "Match own confirm : " << (ok_own ? "TRUE" : "FALSE") << "\n"
              << "Match peer confirm: " << (ok_peer ? "TRUE" : "FALSE") << "\n";

    return (ok_own && ok_peer) ? bytes_to_hex(pmk) : "";
}

void derive_ptk(const std::string& pmk_hex,
                const std::string& mac_ap_hex, const std::string& mac_sta_hex,
                const std::string& anonce_hex, const std::string& snonce_hex,
                uint16_t ptk_bits = 384) { // 384 for CCMP-128 | 512 for CCMP-256 / GCMP-256
    auto pmk = hex_to_bytes(pmk_hex);
    auto aa = hex_to_bytes(mac_ap_hex);
    auto spa = hex_to_bytes(mac_sta_hex);
    auto anonce = hex_to_bytes(anonce_hex);
    auto snonce = hex_to_bytes(snonce_hex);

    std::vector<unsigned char> kdf_ctx;
    auto append_pair = [&](const std::vector<unsigned char>& a,
                           const std::vector<unsigned char>& b) {
        const auto& lo = std::min(a, b);
        const auto& hi = std::max(a, b);
        kdf_ctx.insert(kdf_ctx.end(), lo.begin(), lo.end());
        kdf_ctx.insert(kdf_ctx.end(), hi.begin(), hi.end());
    };
    append_pair(aa, spa);
    append_pair(anonce, snonce);

    auto ptk = kdf_sha256(pmk, "Pairwise key expansion", kdf_ctx, ptk_bits);
    size_t tk_len = (ptk_bits == 512) ? 32 : 16;

    std::vector<unsigned char> kck(ptk.begin(), ptk.begin() + 16);
    std::vector<unsigned char> kek(ptk.begin() + 16, ptk.begin() + 32);
    std::vector<unsigned char> tk(ptk.begin() + 32, ptk.begin() + 32 + tk_len);

    std::cout << "\n[PTK Derivation]\n"
              << "KCK : " << bytes_to_hex(kck) << "\n"
              << "KEK : " << bytes_to_hex(kek) << "\n"
              << "TK  : " << bytes_to_hex(tk) << "\n";
}

int main() {
    try {
        EcGroupPtr group(EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1));
        BnCtxPtr ctx(BN_CTX_new());
        if (!group || !ctx) throw std::runtime_error("OpenSSL init failed");

        // Leaked mask value from the challenge statement
        BnPtr mask = bn_from_hex("0x37afd012e0ad30e00e21ffaad188f5966a6c21ec88b49259d5567a3d333d8b29");

        // 32 zero bytes for Hunting-and-Pecking
        // For H2E with rejected groups, replace with SHA-256(rejected_groups_bytes)
        std::vector<unsigned char> salt(32, 0);

        // Fill in values from sae_auth.txt (accepts optional 0x prefix, ignores spaces, ':', and '-')
        PeerData peer1 = {
            /* scalar_hex   */ "0x0",
            /* elem_x_hex   */ "0x0",
            /* elem_y_hex   */ "0x0",
            /* send_confirm */ 1,
            /* confirm_hex  */ ""
        };

        PeerData peer2 = {
            /* scalar_hex   */ "0x0",
            /* elem_x_hex   */ "0x0",
            /* elem_y_hex   */ "0x0",
            /* send_confirm */ 1,
            /* confirm_hex  */ ""
        };

        // Optional: fill in values from sae_eapol.txt to derive PTK/TK
        std::string mac_ap  = "";
        std::string mac_sta = "";
        std::string anonce  = "";
        std::string snonce  = "";

        if (clean_hex(peer1.scalar_hex) == "0" || clean_hex(peer2.scalar_hex) == "0") {
            std::cout << "Please fill in the Commit and Confirm values from sae_auth.txt in peer1 and peer2 first.\n";
            return 0;
        }

        std::string pmk = solve_sae("Mask belongs to Peer 1", group.get(), ctx.get(),
                                    mask.get(), salt, peer1, peer2);
        if (pmk.empty()) {
            pmk = solve_sae("Mask belongs to Peer 2", group.get(), ctx.get(),
                            mask.get(), salt, peer2, peer1);
        }

        if (!pmk.empty() && !mac_ap.empty() && !mac_sta.empty() &&
            !anonce.empty() && !snonce.empty()) {
            derive_ptk(pmk, mac_ap, mac_sta, anonce, snonce, 384);
        }
    } catch (const std::exception& ex) {
        std::cerr << "Error: " << ex.what() << "\n";
        return 1;
    }
    return 0;
}
