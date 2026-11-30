// SPDX-License-Identifier: Apache-2.0
/*
Copyright (C) 2024 The Falco Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

*/

#include <libsinsp/sinsp.h>
#include <libsinsp/filter_compare.h>
#include <libsinsp/value_parser.h>
#include <gtest/gtest.h>

#include <cstring>

#include <sinsp_with_test_input.h>

TEST_F(sinsp_with_test_input, net_ipv4_compare) {
	add_default_init_thread();
	open_inspector();
	auto* evt = generate_socket_exit_event();
	int64_t return_value = 0;

	sockaddr_in client = test_utils::fill_sockaddr_in(54321, "172.40.111.222");
	sockaddr_in server = test_utils::fill_sockaddr_in(443, "142.251.111.147");
	std::vector<uint8_t> socktuple =
	        test_utils::pack_socktuple(reinterpret_cast<sockaddr*>(&client),
	                                   reinterpret_cast<sockaddr*>(&server));
	std::vector<uint8_t> server_sockaddr =
	        test_utils::pack_sockaddr(reinterpret_cast<sockaddr*>(&server));
	evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_CONNECT_X,
	        4,
	        return_value,
	        scap_const_sized_buffer{socktuple.data(), socktuple.size()},
	        sinsp_test_input::socket_params::default_fd,
	        scap_const_sized_buffer{server_sockaddr.data(), server_sockaddr.size()});

	EXPECT_TRUE(eval_filter(evt, "fd.ip == 142.251.111.147"));
	EXPECT_TRUE(eval_filter(evt, "fd.sip == 142.251.111.147"));
	EXPECT_TRUE(eval_filter(evt, "fd.lip == 142.251.111.147"));

	EXPECT_TRUE(eval_filter(evt, "fd.rip == 172.40.111.222"));
	EXPECT_TRUE(eval_filter(evt, "fd.cip == 172.40.111.222"));

	EXPECT_FALSE(eval_filter(evt, "fd.ip != 142.251.111.147"));

	EXPECT_TRUE(eval_filter(evt, "fd.sip != 0:0:0:0:0:0:0:1"));
	EXPECT_FALSE(eval_filter(evt, "fd.sip == '0:0:0:0:0:0:0:1'"));

	EXPECT_TRUE(eval_filter(evt, "fd.net == 142.0.0.0/4"));
	EXPECT_TRUE(eval_filter(evt, "fd.net == 142.251.0.0/8"));
	EXPECT_TRUE(eval_filter(evt, "fd.net == 142.251.111.0/16"));
	EXPECT_TRUE(eval_filter(evt, "fd.net != 10.0.0.0/8"));
	EXPECT_TRUE(eval_filter(evt, "fd.net != 2001:db8:abcd:0012::0/64"));

	EXPECT_FALSE(eval_filter(evt, "fd.net == 10.0.0.0/8"));
	EXPECT_FALSE(eval_filter(evt, "fd.net == 2001:db8:abcd:0012::0/64"));
}

TEST_F(sinsp_with_test_input, net_modifier_ip_compare) {
	add_default_init_thread();
	open_inspector();
	auto* evt = generate_socket_exit_event();
	int64_t return_value = 0;

	sockaddr_in client = test_utils::fill_sockaddr_in(54321, "172.40.111.222");
	sockaddr_in server = test_utils::fill_sockaddr_in(443, "142.251.111.147");
	std::vector<uint8_t> socktuple =
	        test_utils::pack_socktuple(reinterpret_cast<sockaddr*>(&client),
	                                   reinterpret_cast<sockaddr*>(&server));
	std::vector<uint8_t> server_sockaddr =
	        test_utils::pack_sockaddr(reinterpret_cast<sockaddr*>(&server));
	evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_CONNECT_X,
	        4,
	        return_value,
	        scap_const_sized_buffer{socktuple.data(), socktuple.size()},
	        sinsp_test_input::socket_params::default_fd,
	        scap_const_sized_buffer{server_sockaddr.data(), server_sockaddr.size()});

	// anyof: matches if field equals any value in the list
	EXPECT_TRUE(eval_filter(evt, "fd.sip == anyof (142.251.111.147)"));
	EXPECT_TRUE(eval_filter(evt, "fd.sip == anyof (10.0.0.1, 142.251.111.147)"));
	EXPECT_FALSE(eval_filter(evt, "fd.sip == anyof (10.0.0.1, 192.168.0.1)"));

	// allof: for a single-valued field, matches only if the field equals every value in the list
	EXPECT_TRUE(eval_filter(evt, "fd.sip == allof (142.251.111.147)"));
	EXPECT_FALSE(eval_filter(evt, "fd.sip == allof (142.251.111.147, 10.0.0.1)"));

	// oneof: matches if exactly one RHS value matches
	EXPECT_TRUE(eval_filter(evt, "fd.sip == oneof (142.251.111.147)"));
	EXPECT_TRUE(eval_filter(evt, "fd.sip == oneof (10.0.0.1, 142.251.111.147)"));
	EXPECT_FALSE(eval_filter(evt, "fd.sip == oneof (10.0.0.1, 192.168.0.1)"));

	// ne with modifier: field is not equal to any value in the list
	EXPECT_TRUE(eval_filter(evt, "fd.sip != anyof (10.0.0.1)"));
	EXPECT_FALSE(eval_filter(evt, "fd.sip != anyof (142.251.111.147)"));
	EXPECT_TRUE(eval_filter(evt, "fd.sip != allof (10.0.0.1, 192.168.0.1)"));
}

TEST_F(sinsp_with_test_input, net_ipv6_compare) {
	add_default_init_thread();
	open_inspector();
	sinsp_evt* evt = NULL;

	evt = generate_socket_exit_event();

	int64_t return_value = 0;

	sockaddr_in6 client = test_utils::fill_sockaddr_in6(54321, "::1");
	sockaddr_in6 server1 = test_utils::fill_sockaddr_in6(443, "2001:4860:4860::8888");

	std::vector<uint8_t> server1_sockaddr =
	        test_utils::pack_sockaddr(reinterpret_cast<sockaddr*>(&server1));

	add_filtered_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_CONNECT_E,
	        2,
	        sinsp_test_input::socket_params::default_fd,
	        scap_const_sized_buffer{server1_sockaddr.data(), server1_sockaddr.size()});

	std::vector<uint8_t> socktuple =
	        test_utils::pack_socktuple(reinterpret_cast<sockaddr*>(&client),
	                                   reinterpret_cast<sockaddr*>(&server1));
	evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_CONNECT_X,
	        4,
	        return_value,
	        scap_const_sized_buffer{socktuple.data(), socktuple.size()},
	        sinsp_test_input::socket_params::default_fd,
	        scap_const_sized_buffer{server1_sockaddr.data(), server1_sockaddr.size()});

	EXPECT_TRUE(eval_filter(evt, "fd.ip == 2001:4860:4860::8888"));
	EXPECT_TRUE(eval_filter(evt, "fd.sip == 2001:4860:4860::8888"));
	EXPECT_TRUE(eval_filter(evt, "fd.lip == 2001:4860:4860::8888"));

	EXPECT_TRUE(eval_filter(evt, "fd.rip == ::1"));
	EXPECT_TRUE(eval_filter(evt, "fd.cip == ::1"));

	EXPECT_FALSE(eval_filter(evt, "fd.ip != 2001:4860:4860::8888"));

	EXPECT_TRUE(eval_filter(evt, "fd.sip != 127.0.0.1"));
	EXPECT_FALSE(eval_filter(evt, "fd.sip == '127.0.0.1'"));

	// The first four bytes of 2001:4860:4860::8888 spell 32.1.72.96, so an address of the wrong
	// family must be rejected for being the wrong width rather than compared as far as it goes.
	// fd.ip is the interesting one: it compares both endpoints itself, stating the concrete family
	// and leaving the length of the value to be understood.
	EXPECT_FALSE(eval_filter(evt, "fd.ip == 32.1.72.96"));
	EXPECT_TRUE(eval_filter(evt, "fd.ip != 32.1.72.96"));
	EXPECT_FALSE(eval_filter(evt, "fd.sip == 32.1.72.96"));
	EXPECT_TRUE(eval_filter(evt, "fd.sip != 32.1.72.96"));

	EXPECT_TRUE(eval_filter(evt, "fd.net == 2001::0/16"));
	EXPECT_TRUE(eval_filter(evt, "fd.net == 2001:4860::0/32"));
	EXPECT_TRUE(eval_filter(evt, "fd.net == 2001:4860:4860::8888/48"));
	EXPECT_TRUE(eval_filter(evt, "fd.net != 10::0/16"));
	EXPECT_TRUE(eval_filter(evt, "fd.net != 10.0.0.0/8"));

	EXPECT_FALSE(eval_filter(evt, "fd.net == 10.0.0.0/8"));
	EXPECT_FALSE(eval_filter(evt, "fd.net == 2001:db8:abcd:0012::0/64"));
}

// The left-hand side of an address or network comparison comes from the event, e.g. an
// `evt.rawarg.*` value, and can be shorter than the type. It must not be read past its length.
TEST(flt_compare, net_short_lhs_is_not_read_past_its_length) {
	auto parse = [](const char* str, ppm_param_type type, uint8_t* buf, size_t size) {
		return static_cast<uint32_t>(
		        sinsp_filter_value_parser::string_to_rawval(str, strlen(str), buf, size, type));
	};
	uint8_t v4net[sizeof(ipv4net)];
	const auto v4net_len = parse("10.0.0.0/8", PT_IPV4NET, v4net, sizeof(v4net));
	uint8_t v6addr[sizeof(ipv6addr)];
	const auto v6addr_len = parse("2001:db8::1", PT_IPV6ADDR, v6addr, sizeof(v6addr));
	uint8_t v6net[64];
	const auto v6net_len = parse("2001:db8::/32", PT_IPV6NET, v6net, sizeof(v6net));

	// Each left-hand buffer holds a matching value, but only its first byte is part of the
	// operand. Reading the whole type would see a match.
	uint8_t lhs4[sizeof(uint32_t)];
	const uint32_t ip4 = htonl(0x0a010203);  // 10.1.2.3
	memcpy(lhs4, &ip4, sizeof(ip4));
	EXPECT_TRUE(flt_compare(CO_EQ, PT_IPV4NET, lhs4, v4net, sizeof(lhs4), v4net_len));
	EXPECT_FALSE(flt_compare(CO_EQ, PT_IPV4NET, lhs4, v4net, 1, v4net_len));
	EXPECT_TRUE(flt_compare(CO_NE, PT_IPV4NET, lhs4, v4net, 1, v4net_len));

	EXPECT_TRUE(flt_compare(CO_EQ, PT_IPV6ADDR, v6addr, v6addr, sizeof(v6addr), v6addr_len));
	EXPECT_FALSE(flt_compare(CO_EQ, PT_IPV6ADDR, v6addr, v6addr, 1, v6addr_len));
	EXPECT_TRUE(flt_compare(CO_NE, PT_IPV6ADDR, v6addr, v6addr, 1, v6addr_len));

	EXPECT_TRUE(flt_compare(CO_EQ, PT_IPV6NET, v6addr, v6net, sizeof(v6addr), v6net_len));
	EXPECT_FALSE(flt_compare(CO_EQ, PT_IPV6NET, v6addr, v6net, 1, v6net_len));
	EXPECT_TRUE(flt_compare(CO_NE, PT_IPV6NET, v6addr, v6net, 1, v6net_len));

	// A length of 0 still means "not given" and reads the full width, as flt_cast does.
	EXPECT_TRUE(flt_compare(CO_EQ, PT_IPV4NET, lhs4, v4net, 0, v4net_len));
	EXPECT_TRUE(flt_compare(CO_EQ, PT_IPV6ADDR, v6addr, v6addr, 0, v6addr_len));
}
