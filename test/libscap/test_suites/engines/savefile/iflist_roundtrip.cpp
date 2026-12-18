// SPDX-License-Identifier: Apache-2.0
/* Copyright (C) 2026 The Falco Authors. */

#include <gtest/gtest.h>
#include <libscap/scap.h>
#include <libscap/scap_engines.h>
#include <libscap/scap_platform.h>
#include <libscap/scap_platform_api.h>
#include <libscap/scap_savefile.h>
#include <libscap/scap_savefile_api.h>
#include <libscap/engine/savefile/savefile_public.h>

#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <vector>
#include <unistd.h>

namespace {
template<typename T>
void append(std::vector<uint8_t>& out, T value) {
	const auto* p = reinterpret_cast<const uint8_t*>(&value);
	out.insert(out.end(), p, p + sizeof(T));
}

template<typename T>
T load(const std::vector<uint8_t>& bytes, size_t pos) {
	T value{};
	std::memcpy(&value, bytes.data() + pos, sizeof(value));
	return value;
}

void block(std::vector<uint8_t>& out, uint32_t type, std::vector<uint8_t> body) {
	while(body.size() % 4 != 0) {
		body.push_back(0);
	}
	const uint32_t length = sizeof(block_header) + body.size() + sizeof(uint32_t);
	append(out, type);
	append(out, length);
	out.insert(out.end(), body.begin(), body.end());
	append(out, length);
}

struct temporary_file {
	char path[48] = "/tmp/iflist-roundtrip-XXXXXX";
	temporary_file() {
		const int fd = mkstemp(path);
		if(fd < 0) {
			throw std::runtime_error("mkstemp failed");
		}
		close(fd);
	}
	~temporary_file() { std::remove(path); }
};

struct reader {
	scap_platform* platform = nullptr;
	scap_t* handle = nullptr;
	char error[SCAP_LASTERR_SIZE]{};
	explicit reader(const char* path) {
		scap_savefile_engine_params params{};
		params.fname = path;
		scap_proc_callbacks callbacks{};
		callbacks.m_refresh_start_cb = default_refresh_start_end_callback;
		callbacks.m_refresh_end_cb = default_refresh_start_end_callback;
		platform = scap_savefile_alloc_platform(callbacks);
		params.platform = platform;
		scap_open_args args{};
		args.engine_params = &params;
		int32_t rc = SCAP_FAILURE;
		handle = scap_open(&args, &scap_savefile_engine, error, &rc);
	}
	~reader() {
		if(handle) {
			scap_close(handle);
		}
		if(platform) {
			scap_platform_close(platform);
			scap_platform_free(platform);
		}
	}
};

void roundtrip(bool framed, bool legacy, unsigned families) {
	std::vector<uint8_t> capture, header;
	append<uint32_t>(header, SHB_MAGIC);
	append<uint16_t>(header, CURRENT_MAJOR_VERSION);
	append<uint16_t>(header, CURRENT_MINOR_VERSION);
	append<uint64_t>(header, UINT64_MAX);
	block(capture, SHB_BLOCK_TYPE, header);
	std::vector<uint8_t> interfaces;
	for(unsigned family : {1u, 2u}) {
		if(!(families & family)) {
			continue;
		}
		std::vector<uint8_t> entry;
		const bool v4 = family == 1;
		append<uint16_t>(entry,
		                 v4 ? (legacy ? SCAP_II_IPV4_NOLINKSPEED : SCAP_II_IPV4)
		                    : (legacy ? SCAP_II_IPV6_NOLINKSPEED : SCAP_II_IPV6));
		const std::string name = v4 ? "x" : "v6long";
		append<uint16_t>(entry, name.size());
		for(unsigned address = 0; address < 3; ++address) {
			for(unsigned byte = 0; byte < (v4 ? 4u : 16u); ++byte) {
				append<uint8_t>(entry, 1 + address * 16 + byte);
			}
		}
		if(!legacy) {
			append<uint64_t>(entry, v4 ? 12345 : 67890);
		}
		entry.insert(entry.end(), name.begin(), name.end());
		if(framed) {
			append<uint32_t>(interfaces, entry.size());
		}
		interfaces.insert(interfaces.end(), entry.begin(), entry.end());
	}
	block(capture, framed ? IL_BLOCK_TYPE_V2 : IL_BLOCK_TYPE, interfaces);
	std::vector<uint8_t> event;
	append<uint16_t>(event, 0);
	append<uint64_t>(event, 1);
	append<uint64_t>(event, 123);
	append<uint32_t>(event, 26);
	append<uint16_t>(event, PPME_SOCKET_GETPEERNAME_X);
	append<uint32_t>(event, 0);
	block(capture, EV_BLOCK_TYPE_V2, event);
	temporary_file input, output;
	{
		std::ofstream stream(input.path, std::ios::binary);
		stream.write(reinterpret_cast<const char*>(capture.data()), capture.size());
		ASSERT_TRUE(stream.good());
	}
	reader source(input.path);
	ASSERT_NE(source.handle, nullptr) << source.error;
	const auto* before = scap_get_ifaddr_list(source.platform);
	ASSERT_NE(before, nullptr);
	ASSERT_EQ(before->n_v4_addrs, (families & 1) ? 1u : 0u);
	ASSERT_EQ(before->n_v6_addrs, (families & 2) ? 1u : 0u);
	char error[SCAP_LASTERR_SIZE]{};
	auto* dump = scap_dump_open(source.platform, output.path, SCAP_COMPRESSION_NONE, error);
	ASSERT_NE(dump, nullptr) << error;
	scap_evt* next = nullptr;
	uint16_t cpu = 0;
	uint32_t flags = 0;
	ASSERT_EQ(scap_next(source.handle, &next, &cpu, &flags), SCAP_SUCCESS);
	ASSERT_NE(next, nullptr);
	ASSERT_EQ(scap_dump(dump, next, cpu, flags), SCAP_SUCCESS);
	scap_dump_close(dump);
	std::ifstream stream(output.path, std::ios::binary);
	const std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(stream)), {});
	size_t position = 0;
	unsigned interface_blocks = 0;
	while(position < bytes.size()) {
		ASSERT_GE(bytes.size() - position, sizeof(block_header) + sizeof(uint32_t));
		const auto type = load<uint32_t>(bytes, position);
		const auto length = load<uint32_t>(bytes, position + sizeof(uint32_t));
		ASSERT_GE(length, sizeof(block_header) + sizeof(uint32_t));
		ASSERT_LE(length, bytes.size() - position);
		EXPECT_EQ(load<uint32_t>(bytes, position + length - sizeof(uint32_t)), length);
		if(type == IL_BLOCK_TYPE_V2) {
			++interface_blocks;
			uint32_t payload = 0;
			if(families & 1) {
				payload += sizeof(uint32_t) + sizeof(scap_ifinfo_ipv4) - SCAP_MAX_PATH_SIZE + 1;
				EXPECT_EQ(load<uint16_t>(bytes, position + sizeof(block_header) + sizeof(uint32_t)),
				          SCAP_II_IPV4);
			}
			if(families & 2) {
				payload += sizeof(uint32_t) + sizeof(scap_ifinfo_ipv6) - SCAP_MAX_PATH_SIZE + 6;
			}
			EXPECT_EQ(length, sizeof(block_header) + ((payload + 3) & ~3u) + sizeof(uint32_t));
		}
		position += length;
	}
	EXPECT_EQ(position, bytes.size());
	EXPECT_EQ(interface_blocks, 1u);
	reader destination(output.path);
	ASSERT_NE(destination.handle, nullptr) << destination.error;
	const auto* after = scap_get_ifaddr_list(destination.platform);
	ASSERT_NE(after, nullptr);
	ASSERT_EQ(after->n_v4_addrs, before->n_v4_addrs);
	ASSERT_EQ(after->n_v6_addrs, before->n_v6_addrs);
	if(families & 1) {
		const auto& a = before->v4list[0];
		const auto& b = after->v4list[0];
		EXPECT_EQ(static_cast<uint16_t>(b.type), SCAP_II_IPV4);
		EXPECT_EQ(static_cast<uint16_t>(b.ifnamelen), static_cast<uint16_t>(a.ifnamelen));
		EXPECT_STREQ(b.ifname, a.ifname);
		EXPECT_EQ(static_cast<uint32_t>(b.addr), static_cast<uint32_t>(a.addr));
		EXPECT_EQ(static_cast<uint32_t>(b.netmask), static_cast<uint32_t>(a.netmask));
		EXPECT_EQ(static_cast<uint32_t>(b.bcast), static_cast<uint32_t>(a.bcast));
		EXPECT_EQ(static_cast<uint64_t>(b.linkspeed), legacy ? 0u : 12345u);
	}
	if(families & 2) {
		const auto& a = before->v6list[0];
		const auto& b = after->v6list[0];
		EXPECT_EQ(static_cast<uint16_t>(b.type), SCAP_II_IPV6);
		EXPECT_EQ(static_cast<uint16_t>(b.ifnamelen), static_cast<uint16_t>(a.ifnamelen));
		EXPECT_STREQ(b.ifname, a.ifname);
		EXPECT_EQ(std::memcmp(b.addr, a.addr, SCAP_IPV6_ADDR_LEN), 0);
		EXPECT_EQ(std::memcmp(b.netmask, a.netmask, SCAP_IPV6_ADDR_LEN), 0);
		EXPECT_EQ(std::memcmp(b.bcast, a.bcast, SCAP_IPV6_ADDR_LEN), 0);
		EXPECT_EQ(static_cast<uint64_t>(b.linkspeed), legacy ? 0u : 67890u);
	}
}
}  // namespace

TEST(savefile_iflist, roundtrip_sizes_current_encoding_and_preserves_legacy_and_current_values) {
	for(bool framed : {false, true}) {
		for(bool legacy : {false, true}) {
			for(unsigned families : {0u, 1u, 2u, 3u}) {
				SCOPED_TRACE(::testing::Message() << framed << "/" << legacy << "/" << families);
				roundtrip(framed, legacy, families);
			}
		}
	}
}
