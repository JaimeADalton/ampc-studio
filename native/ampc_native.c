/* Exact AMPC v5 core. No file or password processing is performed here.
 * All inputs are already bounded, aligned and keyed by the Python adapter.
 * The ABI independently checks lengths, modes, rounds, indices and overlap.
 * The custom transform and OpenSSL BIGNUM operations are not constant-time.
 */
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <limits.h>

#if defined(_WIN32)
#define AMPC_EXPORT __declspec(dllexport)
#else
#define AMPC_EXPORT __attribute__((visibility("default")))
#endif

typedef struct { SHA256_CTX inner; SHA256_CTX outer; } HMACState;

static void hmac_init(HMACState *state, const uint8_t *key, size_t length) {
    uint8_t block[64] = {0}, digest[32], inner[64], outer[64];
    if (length > 64) {
        SHA256(key, length, digest);
        memcpy(block, digest, 32);
    } else {
        memcpy(block, key, length);
    }
    for (size_t i = 0; i < 64; ++i) {
        inner[i] = block[i] ^ 0x36;
        outer[i] = block[i] ^ 0x5c;
    }
    SHA256_Init(&state->inner);
    SHA256_Update(&state->inner, inner, 64);
    SHA256_Init(&state->outer);
    SHA256_Update(&state->outer, outer, 64);
    OPENSSL_cleanse(block, sizeof(block));
    OPENSSL_cleanse(digest, sizeof(digest));
    OPENSSL_cleanse(inner, sizeof(inner));
    OPENSSL_cleanse(outer, sizeof(outer));
}

static void hmac_run(const HMACState *state, const uint8_t *data, size_t length, uint8_t out[32]) {
    SHA256_CTX inner = state->inner, outer = state->outer;
    uint8_t digest[32];
    SHA256_Update(&inner, data, length);
    SHA256_Final(digest, &inner);
    SHA256_Update(&outer, digest, 32);
    SHA256_Final(out, &outer);
    OPENSSL_cleanse(digest, sizeof(digest));
    OPENSSL_cleanse(&inner, sizeof(inner));
    OPENSSL_cleanse(&outer, sizeof(outer));
}

static void be16(uint8_t *out, unsigned value) {
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static void be128(uint8_t out[16], uint64_t index, unsigned multiplier, unsigned offset) {
    __uint128_t value = (__uint128_t)index * multiplier + offset;
    for (int i = 15; i >= 0; --i) {
        out[i] = (uint8_t)value;
        value >>= 8;
    }
}

static int expand_from_state(const HMACState *state, const uint8_t *label, size_t label_len,
                             uint8_t *out, size_t out_len) {
    if (label_len > 80 || out_len > 256) return 0;
    uint8_t previous[32], message[116];
    size_t previous_len = 0, produced = 0;
    uint32_t counter = 1;
    while (produced < out_len) {
        memcpy(message, previous, previous_len);
        memcpy(message + previous_len, label, label_len);
        size_t n = previous_len + label_len;
        message[n++] = (uint8_t)(counter >> 24);
        message[n++] = (uint8_t)(counter >> 16);
        message[n++] = (uint8_t)(counter >> 8);
        message[n++] = (uint8_t)counter;
        hmac_run(state, message, n, previous);
        size_t take = out_len - produced;
        if (take > 32) take = 32;
        memcpy(out + produced, previous, take);
        produced += take;
        previous_len = 32;
        ++counter;
    }
    OPENSSL_cleanse(previous, sizeof(previous));
    OPENSSL_cleanse(message, sizeof(message));
    return 1;
}

static int expand(const uint8_t key[32], const uint8_t *label, size_t label_len,
                  uint8_t *out, size_t out_len) {
    HMACState state;
    hmac_init(&state, key, 32);
    int ok = expand_from_state(&state, label, label_len, out, out_len);
    OPENSSL_cleanse(&state, sizeof(state));
    return ok;
}

static uint8_t feistel_f(unsigned right, unsigned key) {
    return (uint8_t)(((right * 7) ^ key ^ ((right << 1) & 15) ^ (right >> 1)) & 15);
}

static uint8_t permute(uint8_t value, const uint8_t keys[6], int inverse) {
    unsigned left = value >> 4, right = value & 15;
    for (unsigned j = 0; j < 12; ++j) {
        unsigned r = inverse ? 11 - j : j;
        unsigned key = (keys[r / 2] >> ((r & 1) * 4)) & 15;
        if (inverse) {
            unsigned old_left = (right ^ feistel_f(left, key)) & 15;
            right = left;
            left = old_left;
        } else {
            unsigned old_right = right;
            right = (left ^ feistel_f(right, key)) & 15;
            left = old_right;
        }
    }
    return (uint8_t)((left << 4) | right);
}

#define APPEND_LITERAL(buffer, offset, literal) do { \
    memcpy((buffer) + (offset), (literal), sizeof(literal) - 1); \
    (offset) += sizeof(literal) - 1; \
} while (0)

static void block_domain(const HMACState *key, const uint8_t nonce[16], const uint8_t div[32],
                         const uint8_t chain[32], uint64_t index, unsigned mode, uint8_t out[32]) {
    uint8_t message[160]; size_t n = 0;
    APPEND_LITERAL(message, n, "det-v5-block-domain");
    memcpy(message+n, nonce, 16); n += 16;
    memcpy(message+n, div, 32); n += 32;
    memcpy(message+n, chain, 32); n += 32;
    be128(message+n, index, 1, 0); n += 16;
    message[n++] = (uint8_t)mode;
    hmac_run(key, message, n, out);
    OPENSSL_cleanse(message, sizeof(message));
}

static void matrix_seed(const HMACState *key, const uint8_t domain[32], const uint8_t chain[32],
                        uint64_t index, unsigned mode, uint8_t out[32]) {
    uint8_t message[128]; size_t n = 0;
    APPEND_LITERAL(message, n, "det-v5-matrix-seed");
    memcpy(message+n, domain, 32); n += 32;
    memcpy(message+n, chain, 32); n += 32;
    be128(message+n, index, 1, 0); n += 16;
    message[n++] = (uint8_t)mode;
    be16(message+n, 32); n += 2;
    hmac_run(key, message, n, out);
    OPENSSL_cleanse(message, sizeof(message));
}

static void advance_chain(const HMACState *key, uint8_t chain[32], const uint8_t stored[32], uint64_t index) {
    uint8_t message[128]; size_t n = 0;
    APPEND_LITERAL(message, n, "det-v5-chain");
    memcpy(message+n, chain, 32); n += 32;
    be128(message+n, index, 1, 0); n += 16;
    be16(message+n, 32); n += 2;
    memcpy(message+n, stored, 32); n += 32;
    hmac_run(key, message, n, chain);
    OPENSSL_cleanse(message, sizeof(message));
}

static void veil_seed(const HMACState *key, const uint8_t domain[32], uint64_t index,
                      unsigned mode, uint8_t out[32]) {
    uint8_t message[96]; size_t n = 0;
    APPEND_LITERAL(message, n, "det-v2-veil");
    memcpy(message+n, domain, 32); n += 32;
    message[n++] = (uint8_t)mode;
    be128(message+n, index, 1, 0); n += 16;
    be16(message+n, 32); n += 2;
    hmac_run(key, message, n, out);
    OPENSSL_cleanse(message, sizeof(message));
}

static int symbol_parameters(const HMACState *key, const uint8_t domain[32], uint64_t index,
                             unsigned block_size, unsigned position, uint8_t keys[8], uint8_t *password_index) {
    uint8_t message[54], seed[32], symbol;
    memcpy(message, "symbol", 6);
    memcpy(message + 6, domain, 32);
    be128(message + 38, index, block_size, position);
    hmac_run(key, message, sizeof(message), seed);
    HMACState state;
    hmac_init(&state, seed, 32);
    int ok = expand_from_state(&state, (const uint8_t *)"alphabet-feistel", 16, keys, 8)
          && expand_from_state(&state, (const uint8_t *)"password-symbol", 15, &symbol, 1);
    if (ok) *password_index = permute(symbol, keys, 1);
    OPENSSL_cleanse(&state, sizeof(state));
    OPENSSL_cleanse(message, sizeof(message));
    OPENSSL_cleanse(seed, sizeof(seed));
    OPENSSL_cleanse(&symbol, sizeof(symbol));
    return ok;
}

static void forward_phase(uint8_t state[32], const uint8_t material[225], unsigned round, int inverse) {
    unsigned previous = material[0];
    for (unsigned i = 0; i < 32; ++i) {
        unsigned mask = material[1 + i*7];
        const uint8_t *keys = material + 2 + i*7;
        if (inverse) {
            uint8_t current = state[i];
            int mixed = permute(current, keys, 1);
            state[i] = (uint8_t)(mixed - (int)previous - (int)mask - (int)i - (int)round);
            previous = current;
        } else {
            state[i] = permute((uint8_t)(state[i] + previous + mask + i + round), keys, 0);
            previous = state[i];
        }
    }
}

static void reverse_phase(uint8_t state[32], const uint8_t material[225], unsigned round, int inverse) {
    unsigned next = material[0];
    for (int i = 31; i >= 0; --i) {
        unsigned mask = material[1 + (unsigned)i*7];
        const uint8_t *keys = material + 2 + (unsigned)i*7;
        if (inverse) {
            uint8_t current = state[i];
            int mixed = permute(current, keys, 1);
            state[i] = (uint8_t)(mixed - (int)next - (int)mask - (31-i) - (int)round);
            next = current;
        } else {
            state[i] = permute((uint8_t)(state[i] + next + mask + (unsigned)(31-i) + round), keys, 0);
            next = state[i];
        }
    }
}

static void rotate(uint8_t state[32], unsigned amount, int inverse) {
    uint8_t old[32];
    memcpy(old, state, 32);
    for (unsigned i = 0; i < 32; ++i) {
        unsigned source = inverse ? (i + 32 - amount) % 32 : (i + amount) % 32;
        state[i] = old[source];
    }
    OPENSSL_cleanse(old, sizeof(old));
}

static int veil(uint8_t state[32], const HMACState *key, const uint8_t domain[32],
                 uint64_t index, unsigned mode, unsigned rounds, int inverse) {
    uint8_t seed[32], forward[225], reverse[225], round_label[8], rotation_label[8], amount_bytes[2];
    HMACState expansion;
    int ok = 1;
    veil_seed(key, domain, index, mode, seed);
    hmac_init(&expansion, seed, 32);
    memcpy(round_label, "round", 5);
    memcpy(rotation_label, "rotate", 6);
    for (unsigned j = 0; j < rounds; ++j) {
        unsigned r = inverse ? rounds - 1 - j : j;
        be16(round_label + 5, r);
        round_label[7] = 0;
        if (!expand_from_state(&expansion, round_label, 8, forward, 225)) { ok = 0; break; }
        round_label[7] = 1;
        if (!expand_from_state(&expansion, round_label, 8, reverse, 225)) { ok = 0; break; }
        be16(rotation_label + 6, r);
        if (!expand_from_state(&expansion, rotation_label, 8, amount_bytes, 2)) { ok = 0; break; }
        unsigned amount = (((unsigned)amount_bytes[0] << 8) | amount_bytes[1]) % 32;
        if (inverse) {
            rotate(state, amount, 1);
            reverse_phase(state, reverse, r, 1);
            forward_phase(state, forward, r, 1);
        } else {
            forward_phase(state, forward, r, 0);
            reverse_phase(state, reverse, r, 0);
            rotate(state, amount, 0);
        }
    }
    OPENSSL_cleanse(seed, sizeof(seed));
    OPENSSL_cleanse(&expansion, sizeof(expansion));
    OPENSSL_cleanse(forward, sizeof(forward));
    OPENSSL_cleanse(reverse, sizeof(reverse));
    OPENSSL_cleanse(round_label, sizeof(round_label));
    OPENSSL_cleanse(rotation_label, sizeof(rotation_label));
    OPENSSL_cleanse(amount_bytes, sizeof(amount_bytes));
    return ok;
}

AMPC_EXPORT int ampc_abi_version(void) { return 1; }

AMPC_EXPORT int ampc_self_test(void) {
    /* RFC4231 test case1: 20 bytes of 0x0b, data "Hi There". */
    static const uint8_t expected[32] = {
        0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
        0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7};
    uint8_t key[20], result[32]; HMACState state;
    memset(key, 0x0b, sizeof(key));
    hmac_init(&state, key, sizeof(key));
    hmac_run(&state, (const uint8_t *)"Hi There", 8, result);
    int ok = CRYPTO_memcmp(result, expected, 32) == 0;
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(result, sizeof(result));
    OPENSSL_cleanse(&state, sizeof(state));
    return ok;
}

AMPC_EXPORT int ampc_transform(const uint8_t *input, size_t input_len,
                               uint8_t *output, size_t output_len,
                               const uint8_t key[32], const uint8_t nonce[16], const uint8_t diversifier[32],
                               int mode, int rounds, int inverse, uint64_t first, uint8_t chain[32]) {
    if (!input || !output || !key || !nonce || !diversifier || !chain) return 1;
    if ((mode != 1 && mode != 2) || rounds < 4 || rounds > 64 || (inverse != 0 && inverse != 1)) return 1;
    unsigned block_size = mode == 1 ? 28 : 32;
    size_t incoming = inverse ? 32 : block_size, outgoing = inverse ? block_size : 32;
    if (!input_len || input_len % incoming) return 1;
    size_t blocks = input_len / incoming;
    if (blocks > 4096 || output_len != blocks * outgoing || first > UINT64_MAX - (blocks - 1)) return 1;
    uintptr_t in_address = (uintptr_t)input, out_address = (uintptr_t)output;
    if (input_len > UINTPTR_MAX - in_address || output_len > UINTPTR_MAX - out_address) return 1;
    if (in_address < out_address + output_len && out_address < in_address + input_len) return 1;

    int status = 3;
    HMACState key_state;
    hmac_init(&key_state, key, 32);
    uint8_t domain[32], seed[32], material[3 * 32], coordinate[32], stored[32], alphabet[8], pass_index;
    uint16_t digits[32];
    BN_CTX *ctx = BN_CTX_new();
    if (!ctx) goto cleanup_no_context;
    BN_CTX_start(ctx);
    BIGNUM *D = BN_CTX_get(ctx), *aa = BN_CTX_get(ctx), *bb = BN_CTX_get(ctx), *cc = BN_CTX_get(ctx);
    BIGNUM *dd = BN_CTX_get(ctx), *modulus = BN_CTX_get(ctx), *bc = BN_CTX_get(ctx), *tmp = BN_CTX_get(ctx);
    BIGNUM *inverted = BN_CTX_get(ctx);
    if (!inverted || !BN_one(modulus) || !BN_lshift(modulus, modulus, 256)) goto cleanup;
    for (size_t j = 0; j < blocks; ++j) {
        uint64_t index = first + j;
        block_domain(&key_state, nonce, diversifier, chain, index, (unsigned)mode, domain);
        matrix_seed(&key_state, domain, chain, index, (unsigned)mode, seed);
        if (!expand(seed, (const uint8_t *)"implicit-matrix", 15, material, sizeof(material))) goto cleanup;
        material[31] |= 1;
        if (!BN_bin2bn(material, 32, aa) || !BN_bin2bn(material+32, 32, bb) || !BN_bin2bn(material+64, 32, cc)) goto cleanup;
        if (!BN_mod_mul(bc, bb, cc, modulus, ctx)) goto cleanup;
        if (inverse) {
            memcpy(stored, input+j*incoming, 32);
            memcpy(coordinate, stored, 32);
            if (!veil(coordinate, &key_state, domain, index, (unsigned)mode, (unsigned)rounds, 1)) goto cleanup;
            if (!BN_bin2bn(coordinate, 32, dd) || !BN_mod_mul(tmp, aa, dd, modulus, ctx)
                    || !BN_mod_sub(D, tmp, bc, modulus, ctx)) goto cleanup;
            for (unsigned i = 0; i < block_size; ++i) {
                BN_ULONG digit = BN_div_word(D, mode == 1 ? 511 : 256);
                if (digit == (BN_ULONG)-1) goto cleanup;
                digits[i] = (uint16_t)digit;
            }
            if (!BN_is_zero(D)) { status = 2; goto cleanup; }
            for (unsigned i = 0; i < block_size; ++i) {
                if (!symbol_parameters(&key_state, domain, index, block_size, i, alphabet, &pass_index)) goto cleanup;
                int position = (int)digits[i] - (int)pass_index;
                if (mode == 1 && (position < 0 || position > 255)) { status = 2; goto cleanup; }
                output[j*outgoing+i] = permute((uint8_t)position, alphabet, 0);
            }
        } else {
            for (unsigned i = 0; i < block_size; ++i) {
                if (!symbol_parameters(&key_state, domain, index, block_size, i, alphabet, &pass_index)) goto cleanup;
                unsigned digit = permute(input[j*incoming+i], alphabet, 1) + (unsigned)pass_index;
                digits[i] = (uint16_t)(mode == 2 ? digit & 255 : digit);
            }
            BN_zero(D);
            for (int i = (int)block_size - 1; i >= 0; --i) {
                if (!BN_mul_word(D, mode == 1 ? 511 : 256) || !BN_add_word(D, digits[i])) goto cleanup;
            }
            if (!BN_mod_add(tmp, D, bc, modulus, ctx) || !BN_mod_inverse(inverted, aa, modulus, ctx)
                    || !BN_mod_mul(dd, tmp, inverted, modulus, ctx)) goto cleanup;
            if (BN_bn2binpad(dd, coordinate, 32) != 32) goto cleanup;
            if (!veil(coordinate, &key_state, domain, index, (unsigned)mode, (unsigned)rounds, 0)) goto cleanup;
            memcpy(stored, coordinate, 32);
            memcpy(output+j*outgoing, stored, 32);
        }
        advance_chain(&key_state, chain, stored, index);
    }
    status = 0;
cleanup:
    if (D) BN_clear(D);
    if (aa) BN_clear(aa);
    if (bb) BN_clear(bb);
    if (cc) BN_clear(cc);
    if (dd) BN_clear(dd);
    if (modulus) BN_clear(modulus);
    if (bc) BN_clear(bc);
    if (tmp) BN_clear(tmp);
    if (inverted) BN_clear(inverted);
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
cleanup_no_context:
    if (status) OPENSSL_cleanse(output, output_len);
    OPENSSL_cleanse(&key_state, sizeof(key_state));
    OPENSSL_cleanse(domain, sizeof(domain));
    OPENSSL_cleanse(seed, sizeof(seed));
    OPENSSL_cleanse(material, sizeof(material));
    OPENSSL_cleanse(coordinate, sizeof(coordinate));
    OPENSSL_cleanse(stored, sizeof(stored));
    OPENSSL_cleanse(alphabet, sizeof(alphabet));
    OPENSSL_cleanse(&pass_index, sizeof(pass_index));
    OPENSSL_cleanse(digits, sizeof(digits));
    return status;
}
