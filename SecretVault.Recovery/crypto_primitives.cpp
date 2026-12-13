#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>

#include "crypto_primitives.h"

namespace secret_vault {

namespace {

inline uint64_t rotr64(uint64_t x, uint32_t n) {
	return (x >> n) | (x << (64U - n));
}

inline uint32_t rotr32(uint32_t x, uint32_t n) {
	return (x >> n) | (x << (32U - n));
}

inline uint64_t load_le64(const uint8_t* p) {
	return static_cast<uint64_t>(p[0])
		| (static_cast<uint64_t>(p[1]) << 8)
		| (static_cast<uint64_t>(p[2]) << 16)
		| (static_cast<uint64_t>(p[3]) << 24)
		| (static_cast<uint64_t>(p[4]) << 32)
		| (static_cast<uint64_t>(p[5]) << 40)
		| (static_cast<uint64_t>(p[6]) << 48)
		| (static_cast<uint64_t>(p[7]) << 56);
}

inline void store_le32(uint8_t* p, uint32_t v) {
	p[0] = static_cast<uint8_t>(v & 0xFFU);
	p[1] = static_cast<uint8_t>((v >> 8) & 0xFFU);
	p[2] = static_cast<uint8_t>((v >> 16) & 0xFFU);
	p[3] = static_cast<uint8_t>((v >> 24) & 0xFFU);
}

inline void store_le64(uint8_t* p, uint64_t v) {
	p[0] = static_cast<uint8_t>(v & 0xFFULL);
	p[1] = static_cast<uint8_t>((v >> 8) & 0xFFULL);
	p[2] = static_cast<uint8_t>((v >> 16) & 0xFFULL);
	p[3] = static_cast<uint8_t>((v >> 24) & 0xFFULL);
	p[4] = static_cast<uint8_t>((v >> 32) & 0xFFULL);
	p[5] = static_cast<uint8_t>((v >> 40) & 0xFFULL);
	p[6] = static_cast<uint8_t>((v >> 48) & 0xFFULL);
	p[7] = static_cast<uint8_t>((v >> 56) & 0xFFULL);
}

// ==================== BLAKE2b (RFC 7693) ====================

class Blake2b {
public:
	explicit Blake2b(size_t out_len) {
		if ((out_len == 0) || (out_len > 64)) {
			throw std::invalid_argument("BLAKE2b 输出长度必须在 1..64 字节之间。");
		}
		digest_len = out_len;
		for (int i = 0; i < 8; i++) {
			h[i] = IV[i];
		}
		h[0] ^= 0x01010000ULL ^ static_cast<uint64_t>(out_len);
	}

	void update(const uint8_t* data, size_t len) {
		if ((data == nullptr) || (len == 0)) return;
		size_t offset = 0;
		while (offset < len) {
			if (buf_len == 128) {
				increment_counter(128);
				compress(buf, false);
				buf_len = 0;
			}
			size_t take = std::min(128 - buf_len, len - offset);
			std::memcpy(buf + buf_len, data + offset, take);
			buf_len += take;
			offset += take;
		}
	}

	void update_le32(uint32_t value) {
		uint8_t tmp[4];
		store_le32(tmp, value);
		update(tmp, 4);
	}

	void finish(uint8_t* out) {
		increment_counter(static_cast<uint64_t>(buf_len));
		std::memset(buf + buf_len, 0, 128 - buf_len);
		compress(buf, true);

		uint8_t full[64];
		for (int i = 0; i < 8; i++) {
			store_le64(full + (i * 8), h[i]);
		}
		std::memcpy(out, full, digest_len);
		secure_zero_memory(full, sizeof(full));
		secure_zero_memory(buf, sizeof(buf));
		secure_zero_memory(h, sizeof(h));
	}

	static void hash(const uint8_t* data, size_t len, uint8_t* out, size_t out_len) {
		Blake2b ctx(out_len);
		ctx.update(data, len);
		ctx.finish(out);
	}

private:
	static constexpr uint64_t IV[8] = {
		0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
		0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
		0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
		0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
	};

	static constexpr uint8_t SIGMA[12][16] = {
		{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
		{ 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
		{ 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
		{ 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
		{ 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
		{ 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
		{ 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
		{ 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
		{ 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
		{ 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 },
		{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
		{ 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 }
	};

	uint64_t h[8] = {};
	uint64_t t[2] = { 0, 0 };
	uint8_t buf[128] = {};
	size_t buf_len = 0;
	size_t digest_len = 64;

	void increment_counter(uint64_t inc) {
		t[0] += inc;
		if (t[0] < inc) {
			t[1]++;
		}
	}

	static inline void mix_g(uint64_t& a, uint64_t& b, uint64_t& c, uint64_t& d, uint64_t x, uint64_t y) {
		a = a + b + x;
		d = rotr64(d ^ a, 32);
		c = c + d;
		b = rotr64(b ^ c, 24);
		a = a + b + y;
		d = rotr64(d ^ a, 16);
		c = c + d;
		b = rotr64(b ^ c, 63);
	}

	void compress(const uint8_t block[128], bool is_last) {
		uint64_t m[16];
		for (int i = 0; i < 16; i++) {
			m[i] = load_le64(block + (i * 8));
		}

		uint64_t v[16];
		for (int i = 0; i < 8; i++) {
			v[i] = h[i];
			v[i + 8] = IV[i];
		}
		v[12] ^= t[0];
		v[13] ^= t[1];
		if (is_last) {
			v[14] = ~v[14];
		}

		for (int r = 0; r < 12; r++) {
			const uint8_t* s = SIGMA[r];
			mix_g(v[0], v[4], v[8], v[12], m[s[0]], m[s[1]]);
			mix_g(v[1], v[5], v[9], v[13], m[s[2]], m[s[3]]);
			mix_g(v[2], v[6], v[10], v[14], m[s[4]], m[s[5]]);
			mix_g(v[3], v[7], v[11], v[15], m[s[6]], m[s[7]]);
			mix_g(v[0], v[5], v[10], v[15], m[s[8]], m[s[9]]);
			mix_g(v[1], v[6], v[11], v[12], m[s[10]], m[s[11]]);
			mix_g(v[2], v[7], v[8], v[13], m[s[12]], m[s[13]]);
			mix_g(v[3], v[4], v[9], v[14], m[s[14]], m[s[15]]);
		}

		for (int i = 0; i < 8; i++) {
			h[i] ^= v[i] ^ v[i + 8];
		}
	}
};

// ==================== Argon2id (RFC 9106) ====================

struct Argon2Block {
	uint64_t v[128];
};

inline uint64_t f_bla_mka(uint64_t x, uint64_t y) {
	uint64_t m = 0xFFFFFFFFULL;
	uint64_t xy = (x & m) * (y & m);
	return x + y + (2ULL * xy);
}

inline void gb_round(uint64_t& a, uint64_t& b, uint64_t& c, uint64_t& d) {
	a = f_bla_mka(a, b);
	d = rotr64(d ^ a, 32);
	c = f_bla_mka(c, d);
	b = rotr64(b ^ c, 24);
	a = f_bla_mka(a, b);
	d = rotr64(d ^ a, 16);
	c = f_bla_mka(c, d);
	b = rotr64(b ^ c, 63);
}

inline void blake2_round_nomessage(
	uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3,
	uint64_t& v4, uint64_t& v5, uint64_t& v6, uint64_t& v7,
	uint64_t& v8, uint64_t& v9, uint64_t& v10, uint64_t& v11,
	uint64_t& v12, uint64_t& v13, uint64_t& v14, uint64_t& v15) {
	gb_round(v0, v4, v8, v12);
	gb_round(v1, v5, v9, v13);
	gb_round(v2, v6, v10, v14);
	gb_round(v3, v7, v11, v15);
	gb_round(v0, v5, v10, v15);
	gb_round(v1, v6, v11, v12);
	gb_round(v2, v7, v8, v13);
	gb_round(v3, v4, v9, v14);
}

void argon2_fill_block(const Argon2Block& prev_block, const Argon2Block& ref_block, Argon2Block& next_block, bool with_xor) {
	Argon2Block block_r;
	Argon2Block block_tmp;

	for (int i = 0; i < 128; i++) {
		block_r.v[i] = ref_block.v[i] ^ prev_block.v[i];
		block_tmp.v[i] = block_r.v[i];
	}

	if (with_xor) {
		for (int i = 0; i < 128; i++) {
			block_tmp.v[i] ^= next_block.v[i];
		}
	}

	// 行变换（8 行，每行 16 个 uint64_t）
	for (int i = 0; i < 8; i++) {
		int b = i * 16;
		blake2_round_nomessage(
			block_r.v[b + 0], block_r.v[b + 1], block_r.v[b + 2], block_r.v[b + 3],
			block_r.v[b + 4], block_r.v[b + 5], block_r.v[b + 6], block_r.v[b + 7],
			block_r.v[b + 8], block_r.v[b + 9], block_r.v[b + 10], block_r.v[b + 11],
			block_r.v[b + 12], block_r.v[b + 13], block_r.v[b + 14], block_r.v[b + 15]);
	}

	// 列变换（8 列）
	for (int i = 0; i < 8; i++) {
		int c = i * 2;
		blake2_round_nomessage(
			block_r.v[c + 0], block_r.v[c + 1], block_r.v[c + 16], block_r.v[c + 17],
			block_r.v[c + 32], block_r.v[c + 33], block_r.v[c + 48], block_r.v[c + 49],
			block_r.v[c + 64], block_r.v[c + 65], block_r.v[c + 80], block_r.v[c + 81],
			block_r.v[c + 96], block_r.v[c + 97], block_r.v[c + 112], block_r.v[c + 113]);
	}

	for (int i = 0; i < 128; i++) {
		next_block.v[i] = block_tmp.v[i] ^ block_r.v[i];
	}
}

void blake2b_long(uint8_t* out, uint32_t out_len, const uint8_t* in, size_t in_len) {
	uint8_t outlen_bytes[4];
	store_le32(outlen_bytes, out_len);

	if (out_len <= 64) {
		Blake2b ctx(out_len);
		ctx.update(outlen_bytes, 4);
		ctx.update(in, in_len);
		ctx.finish(out);
		return;
	}

	uint8_t out_buffer[64];
	{
		Blake2b ctx(64);
		ctx.update(outlen_bytes, 4);
		ctx.update(in, in_len);
		ctx.finish(out_buffer);
	}

	std::memcpy(out, out_buffer, 32);
	uint8_t* out_ptr = out + 32;
	uint32_t to_produce = out_len - 32;

	while (to_produce > 64) {
		Blake2b::hash(out_buffer, 64, out_buffer, 64);
		std::memcpy(out_ptr, out_buffer, 32);
		out_ptr += 32;
		to_produce -= 32;
	}

	Blake2b::hash(out_buffer, 64, out_ptr, to_produce);
	secure_zero_memory(out_buffer, sizeof(out_buffer));
}

void next_addresses(Argon2Block& address_block, Argon2Block& input_block, const Argon2Block& zero_block) {
	input_block.v[6]++;
	argon2_fill_block(zero_block, input_block, address_block, false);
	argon2_fill_block(zero_block, address_block, address_block, false);
}

uint32_t index_alpha(
	uint32_t pass,
	uint32_t slice,
	uint32_t index,
	uint32_t pseudo_rand,
	bool same_lane,
	uint32_t lane_length,
	uint32_t segment_length) {
	uint32_t reference_area_size = 0;
	if (pass == 0) {
		if (slice == 0) {
			reference_area_size = index - 1;
		}
		else if (same_lane) {
			reference_area_size = (slice * segment_length) + index - 1;
		}
		else {
			reference_area_size = (slice * segment_length) + ((index == 0) ? -1 : 0);
		}
	}
	else {
		if (same_lane) {
			reference_area_size = lane_length - segment_length + index - 1;
		}
		else {
			reference_area_size = lane_length - segment_length + ((index == 0) ? -1 : 0);
		}
	}

	uint64_t relative_position = pseudo_rand;
	relative_position = (relative_position * relative_position) >> 32;
	relative_position = reference_area_size - 1 - ((reference_area_size * relative_position) >> 32);

	uint32_t start_position = 0;
	if (pass != 0) {
		start_position = (slice == 3) ? 0 : ((slice + 1) * segment_length);
	}

	return (start_position + static_cast<uint32_t>(relative_position)) % lane_length;
}

// ==================== SHA-256 & HMAC-SHA256 ====================

class Sha256 {
public:
	void update(const uint8_t* data, size_t len) {
		if ((data == nullptr) || (len == 0)) return;
		total_bits += static_cast<uint64_t>(len) * 8ULL;
		size_t offset = 0;
		while (offset < len) {
			size_t take = std::min(64 - buf_len, len - offset);
			std::memcpy(buf + buf_len, data + offset, take);
			buf_len += take;
			offset += take;
			if (buf_len == 64) {
				transform(buf);
				buf_len = 0;
			}
		}
	}

	void finish(uint8_t out[32]) {
		buf[buf_len++] = 0x80;
		if (buf_len > 56) {
			std::memset(buf + buf_len, 0, 64 - buf_len);
			transform(buf);
			buf_len = 0;
		}
		std::memset(buf + buf_len, 0, 56 - buf_len);
		for (int i = 0; i < 8; i++) {
			buf[56 + i] = static_cast<uint8_t>((total_bits >> ((7 - i) * 8)) & 0xFFULL);
		}
		transform(buf);

		for (int i = 0; i < 8; i++) {
			out[i * 4 + 0] = static_cast<uint8_t>((state[i] >> 24) & 0xFFU);
			out[i * 4 + 1] = static_cast<uint8_t>((state[i] >> 16) & 0xFFU);
			out[i * 4 + 2] = static_cast<uint8_t>((state[i] >> 8) & 0xFFU);
			out[i * 4 + 3] = static_cast<uint8_t>(state[i] & 0xFFU);
		}
		secure_zero_memory(buf, sizeof(buf));
		secure_zero_memory(state, sizeof(state));
	}

private:
	static constexpr uint32_t K[64] = {
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
		0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
		0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
		0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
		0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
	};

	uint32_t state[8] = {
		0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
		0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
	};
	uint8_t buf[64] = {};
	size_t buf_len = 0;
	uint64_t total_bits = 0;

	void transform(const uint8_t block[64]) {
		uint32_t w[64];
		for (int i = 0; i < 16; i++) {
			w[i] = (static_cast<uint32_t>(block[i * 4 + 0]) << 24)
				| (static_cast<uint32_t>(block[i * 4 + 1]) << 16)
				| (static_cast<uint32_t>(block[i * 4 + 2]) << 8)
				| static_cast<uint32_t>(block[i * 4 + 3]);
		}
		for (int i = 16; i < 64; i++) {
			uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
			uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
			w[i] = w[i - 16] + s0 + w[i - 7] + s1;
		}

		uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
		uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

		for (int i = 0; i < 64; i++) {
			uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
			uint32_t ch = (e & f) ^ ((~e) & g);
			uint32_t temp1 = h + s1 + ch + K[i] + w[i];
			uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
			uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
			uint32_t temp2 = s0 + maj;

			h = g;
			g = f;
			f = e;
			e = d + temp1;
			d = c;
			c = b;
			b = a;
			a = temp1 + temp2;
		}

		state[0] += a; state[1] += b; state[2] += c; state[3] += d;
		state[4] += e; state[5] += f; state[6] += g; state[7] += h;
	}
};

void hmac_sha256(
	const uint8_t* key,
	size_t key_len,
	const uint8_t* data,
	size_t data_len,
	uint8_t out[32]) {
	uint8_t key_block[64] = {};
	if (key_len > 64) {
		Sha256 kctx;
		kctx.update(key, key_len);
		kctx.finish(key_block);
	}
	else if (key_len > 0) {
		std::memcpy(key_block, key, key_len);
	}

	uint8_t ipad[64];
	uint8_t opad[64];
	for (int i = 0; i < 64; i++) {
		ipad[i] = key_block[i] ^ 0x36;
		opad[i] = key_block[i] ^ 0x5C;
	}

	uint8_t inner_hash[32];
	{
		Sha256 ictx;
		ictx.update(ipad, 64);
		ictx.update(data, data_len);
		ictx.finish(inner_hash);
	}
	{
		Sha256 octx;
		octx.update(opad, 64);
		octx.update(inner_hash, 32);
		octx.finish(out);
	}

	secure_zero_memory(key_block, sizeof(key_block));
	secure_zero_memory(ipad, sizeof(ipad));
	secure_zero_memory(opad, sizeof(opad));
	secure_zero_memory(inner_hash, sizeof(inner_hash));
}

} // namespace

void secure_zero_memory(void* ptr, size_t len) {
	if ((ptr != nullptr) && (len > 0)) {
		SecureZeroMemory(ptr, len);
	}
}

void secure_zero_string(std::string& str) {
	if (!str.empty()) {
		secure_zero_memory(str.data(), str.size());
		str.clear();
	}
}

std::vector<uint8_t> base64_decode(const std::string& input) {
	static constexpr int8_t TABLE[256] = {
		-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
		-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
		-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
		52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-2,-1,-1,
		-1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
		15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
		-1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
		41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
		-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
		-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
		-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
		-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
		-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
		-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
		-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
		-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
	};

	std::vector<uint8_t> out;
	out.reserve((input.size() * 3) / 4);

	uint32_t acc = 0;
	int bits = 0;
	bool saw_pad = false;

	for (unsigned char c : input) {
		if ((c == ' ') || (c == '\r') || (c == '\n') || (c == '\t')) continue;
		int8_t val = TABLE[c];
		if (val == -2) {
			saw_pad = true;
			continue;
		}
		if ((val < 0) || saw_pad) {
			throw std::runtime_error("无效的 Base64 数据。");
		}
		acc = (acc << 6) | static_cast<uint32_t>(val);
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			out.push_back(static_cast<uint8_t>((acc >> bits) & 0xFFU));
		}
	}

	return out;
}

std::vector<uint8_t> argon2id_hash_raw(
	const uint8_t* password,
	size_t password_len,
	const uint8_t* salt,
	size_t salt_len,
	uint32_t iterations,
	uint32_t memory_kb,
	uint32_t parallelism,
	uint32_t out_len) {
	if ((iterations == 0) || (parallelism == 0) || (out_len < 4)) {
		throw std::invalid_argument("Argon2id 参数无效。");
	}

	uint32_t memory_blocks = memory_kb;
	if (memory_blocks < (8U * parallelism)) {
		memory_blocks = 8U * parallelism;
	}

	uint32_t segment_length = memory_blocks / (parallelism * 4U);
	memory_blocks = segment_length * (parallelism * 4U);
	uint32_t lane_length = segment_length * 4U;

	// 计算初始哈希 H0 (64 bytes)
	uint8_t blockhash[72] = {};
	{
		Blake2b ctx(64);
		ctx.update_le32(parallelism);
		ctx.update_le32(out_len);
		ctx.update_le32(memory_kb);
		ctx.update_le32(iterations);
		ctx.update_le32(0x13U); // Argon2 v1.3
		ctx.update_le32(2U);    // Argon2id
		ctx.update_le32(static_cast<uint32_t>(password_len));
		ctx.update(password, password_len);
		ctx.update_le32(static_cast<uint32_t>(salt_len));
		ctx.update(salt, salt_len);
		ctx.update_le32(0U);    // secret len
		ctx.update_le32(0U);    // ad len
		ctx.finish(blockhash);
	}

	std::vector<Argon2Block> memory(memory_blocks);

	// 初始化每条 lane 的前 2 块
	uint8_t block_bytes[1024];
	for (uint32_t lane = 0; lane < parallelism; lane++) {
		store_le32(blockhash + 68, lane);

		store_le32(blockhash + 64, 0U);
		blake2b_long(block_bytes, 1024, blockhash, 72);
		for (int i = 0; i < 128; i++) {
			memory[lane * lane_length + 0].v[i] = load_le64(block_bytes + (i * 8));
		}

		store_le32(blockhash + 64, 1U);
		blake2b_long(block_bytes, 1024, blockhash, 72);
		for (int i = 0; i < 128; i++) {
			memory[lane * lane_length + 1].v[i] = load_le64(block_bytes + (i * 8));
		}
	}
	secure_zero_memory(block_bytes, sizeof(block_bytes));
	secure_zero_memory(blockhash, sizeof(blockhash));

	Argon2Block zero_block = {};
	Argon2Block input_block = {};
	Argon2Block address_block = {};

	// 按 pass -> slice -> lane 顺序填充所有块
	for (uint32_t pass = 0; pass < iterations; pass++) {
		for (uint32_t slice = 0; slice < 4U; slice++) {
			for (uint32_t lane = 0; lane < parallelism; lane++) {
				bool data_independent = (pass == 0) && (slice < 2U);
				if (data_independent) {
					std::memset(&input_block, 0, sizeof(input_block));
					input_block.v[0] = pass;
					input_block.v[1] = lane;
					input_block.v[2] = slice;
					input_block.v[3] = memory_blocks;
					input_block.v[4] = iterations;
					input_block.v[5] = 2U; // Argon2id
					input_block.v[6] = 0U;
				}

				uint32_t starting_index = 0;
				if ((pass == 0) && (slice == 0)) {
					starting_index = 2;
					if (data_independent) {
						next_addresses(address_block, input_block, zero_block);
					}
				}

				uint32_t curr_offset = (lane * lane_length) + (slice * segment_length) + starting_index;
				uint32_t prev_offset = ((curr_offset % lane_length) == 0)
					? (curr_offset + lane_length - 1)
					: (curr_offset - 1);

				for (uint32_t i = starting_index; i < segment_length; i++) {
					if ((curr_offset % lane_length) == 1) {
						prev_offset = curr_offset - 1;
					}

					uint64_t pseudo_rand = 0;
					if (data_independent) {
						if ((i % 128U) == 0) {
							next_addresses(address_block, input_block, zero_block);
						}
						pseudo_rand = address_block.v[i % 128U];
					}
					else {
						pseudo_rand = memory[prev_offset].v[0];
					}

					uint32_t ref_lane = static_cast<uint32_t>((pseudo_rand >> 32) % parallelism);
					if ((pass == 0) && (slice == 0)) {
						ref_lane = lane;
					}

					uint32_t ref_index = index_alpha(
						pass,
						slice,
						i,
						static_cast<uint32_t>(pseudo_rand & 0xFFFFFFFFULL),
						ref_lane == lane,
						lane_length,
						segment_length);

					uint32_t ref_offset = (ref_lane * lane_length) + ref_index;
					argon2_fill_block(memory[prev_offset], memory[ref_offset], memory[curr_offset], pass > 0);

					prev_offset = curr_offset;
					curr_offset++;
				}
			}
		}
	}

	// 异或所有 lane 的最后一块得到最终块 C
	Argon2Block final_block = memory[lane_length - 1];
	for (uint32_t lane = 1; lane < parallelism; lane++) {
		const Argon2Block& last = memory[(lane * lane_length) + (lane_length - 1)];
		for (int i = 0; i < 128; i++) {
			final_block.v[i] ^= last.v[i];
		}
	}

	uint8_t final_bytes[1024];
	for (int i = 0; i < 128; i++) {
		store_le64(final_bytes + (i * 8), final_block.v[i]);
	}

	std::vector<uint8_t> out(out_len);
	blake2b_long(out.data(), out_len, final_bytes, 1024);

	secure_zero_memory(final_bytes, sizeof(final_bytes));
	secure_zero_memory(&final_block, sizeof(final_block));
	secure_zero_memory(&input_block, sizeof(input_block));
	secure_zero_memory(&address_block, sizeof(address_block));
	secure_zero_memory(memory.data(), memory.size() * sizeof(Argon2Block));

	return out;
}

std::vector<uint8_t> hkdf_sha256(
	const uint8_t* ikm,
	size_t ikm_len,
	const uint8_t* salt,
	size_t salt_len,
	const uint8_t* info,
	size_t info_len,
	size_t out_len) {
	uint8_t zero_salt[32] = {};
	const uint8_t* actual_salt = ((salt == nullptr) || (salt_len == 0)) ? zero_salt : salt;
	size_t actual_salt_len = ((salt == nullptr) || (salt_len == 0)) ? 32 : salt_len;

	uint8_t prk[32];
	hmac_sha256(actual_salt, actual_salt_len, ikm, ikm_len, prk);

	std::vector<uint8_t> okm;
	okm.reserve(out_len);

	uint8_t t_prev[32] = {};
	size_t t_prev_len = 0;
	uint8_t counter = 1;

	std::vector<uint8_t> msg;
	while (okm.size() < out_len) {
		msg.clear();
		msg.insert(msg.end(), t_prev, t_prev + t_prev_len);
		if ((info != nullptr) && (info_len > 0)) {
			msg.insert(msg.end(), info, info + info_len);
		}
		msg.push_back(counter);

		hmac_sha256(prk, 32, msg.data(), msg.size(), t_prev);
		t_prev_len = 32;

		size_t take = std::min(static_cast<size_t>(32), out_len - okm.size());
		okm.insert(okm.end(), t_prev, t_prev + take);
		counter++;
	}

	secure_zero_memory(prk, sizeof(prk));
	secure_zero_memory(t_prev, sizeof(t_prev));
	secure_zero_vector(msg);
	return okm;
}

bool aes_256_gcm_decrypt(
	const uint8_t* key,
	size_t key_len,
	const uint8_t* nonce,
	size_t nonce_len,
	const uint8_t* ciphertext,
	size_t ciphertext_len,
	const uint8_t* tag,
	size_t tag_len,
	const uint8_t* aad,
	size_t aad_len,
	std::vector<uint8_t>& plaintext_out) {
	if ((key_len != 32) || (nonce_len != 12) || (tag_len != 16)) {
		throw std::invalid_argument("AES-256-GCM 密钥/Nonce/Tag 长度无效。");
	}

	BCRYPT_ALG_HANDLE alg = nullptr;
	BCRYPT_KEY_HANDLE key_handle = nullptr;

	NTSTATUS status = BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0);
	if (!BCRYPT_SUCCESS(status)) {
		throw std::runtime_error("无法打开 Windows CNG AES 算法提供程序。");
	}

	status = BCryptSetProperty(
		alg,
		BCRYPT_CHAINING_MODE,
		reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
		static_cast<ULONG>(sizeof(BCRYPT_CHAIN_MODE_GCM)),
		0);
	if (!BCRYPT_SUCCESS(status)) {
		BCryptCloseAlgorithmProvider(alg, 0);
		throw std::runtime_error("无法设置 AES-GCM 链模式。");
	}

	status = BCryptGenerateSymmetricKey(
		alg,
		&key_handle,
		nullptr,
		0,
		const_cast<PUCHAR>(key),
		static_cast<ULONG>(key_len),
		0);
	if (!BCRYPT_SUCCESS(status)) {
		BCryptCloseAlgorithmProvider(alg, 0);
		throw std::runtime_error("无法导入 AES-256 密钥。");
	}

	BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth_info;
	BCRYPT_INIT_AUTH_MODE_INFO(auth_info);
	auth_info.pbNonce = const_cast<PUCHAR>(nonce);
	auth_info.cbNonce = static_cast<ULONG>(nonce_len);
	auth_info.pbAuthData = const_cast<PUCHAR>(aad);
	auth_info.cbAuthData = static_cast<ULONG>(aad_len);
	auth_info.pbTag = const_cast<PUCHAR>(tag);
	auth_info.cbTag = static_cast<ULONG>(tag_len);

	plaintext_out.assign(ciphertext_len, 0);
	ULONG out_len = 0;

	status = BCryptDecrypt(
		key_handle,
		const_cast<PUCHAR>(ciphertext),
		static_cast<ULONG>(ciphertext_len),
		&auth_info,
		nullptr,
		0,
		plaintext_out.empty() ? nullptr : plaintext_out.data(),
		static_cast<ULONG>(plaintext_out.size()),
		&out_len,
		0);

	BCryptDestroyKey(key_handle);
	BCryptCloseAlgorithmProvider(alg, 0);

	if (!BCRYPT_SUCCESS(status)) {
		secure_zero_vector(plaintext_out);
		return false;
	}

	plaintext_out.resize(out_len);
	return true;
}

} // namespace secret_vault
