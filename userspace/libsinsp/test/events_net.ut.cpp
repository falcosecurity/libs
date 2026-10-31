// SPDX-License-Identifier: Apache-2.0
/*
Copyright (C) 2023 The Falco Authors.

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

#include <gtest/gtest.h>

#include <sinsp_with_test_input.h>
#include <test_utils.h>
#include <arpa/inet.h>
#include <netinet/in.h>

int64_t return_value = 0;

/*
 * For all network tests we can use the prefix `net` for tests
 */
TEST_F(sinsp_with_test_input, net_socket) {
	add_default_init_thread();
	open_inspector();

	auto evt = generate_socket_exit_event();
	auto fdinfo = evt->get_fd_info();
	ASSERT_NE(fdinfo, nullptr);
	ASSERT_EQ(fdinfo->get_l4proto(), SCAP_L4_NA);  /// todo: probably this is not what we want
	ASSERT_TRUE(fdinfo->is_ipv4_socket());
	ASSERT_TRUE(fdinfo->is_tcp_socket());
	ASSERT_TRUE(fdinfo->is_role_none());
	ASSERT_FALSE(fdinfo->is_socket_pending());
	ASSERT_FALSE(fdinfo->is_socket_failed());
	ASSERT_FALSE(fdinfo->is_socket_connected());

	ASSERT_EQ(get_field_as_string(evt, "fd.connected"), "false");
	ASSERT_EQ(get_field_as_string(evt, "fd.l4proto"),
	          "<NA>");  /// todo: probably this is not what we want
	ASSERT_EQ(get_field_as_string(evt, "fd.name"), "");
	/* When the fd role is `none` all these fields return NULL */
	ASSERT_FALSE(field_has_value(evt, "fd.sip"));
	ASSERT_FALSE(field_has_value(evt, "fd.cip"));
	ASSERT_FALSE(field_has_value(evt, "fd.rip"));
	ASSERT_FALSE(field_has_value(evt, "fd.lip"));
	ASSERT_FALSE(field_has_value(evt, "fd.cport"));
	ASSERT_FALSE(field_has_value(evt, "fd.sport"));
	ASSERT_FALSE(field_has_value(evt, "fd.lport"));
	ASSERT_FALSE(field_has_value(evt, "fd.rport"));
}

TEST_F(sinsp_with_test_input, net_ipv4_connect) {
	add_default_init_thread();
	open_inspector();

	generate_socket_exit_event();

	sockaddr_in client =
	        test_utils::fill_sockaddr_in(DEFAULT_CLIENT_PORT, DEFAULT_IPV4_CLIENT_STRING);
	sockaddr_in server =
	        test_utils::fill_sockaddr_in(DEFAULT_SERVER_PORT, DEFAULT_IPV4_SERVER_STRING);

	std::vector<uint8_t> server_sockaddr =
	        test_utils::pack_sockaddr(reinterpret_cast<sockaddr*>(&server));

	const auto evt_ts = increasing_ts();
	add_filtered_event_advance_ts(
	        evt_ts,
	        INIT_TID,
	        PPME_SOCKET_CONNECT_E,
	        2,
	        sinsp_test_input::socket_params::default_fd,
	        scap_const_sized_buffer{server_sockaddr.data(), server_sockaddr.size()});

	/* See the `reset` logic for enter events with `EF_USES_FD` flag */
	auto* tinfo = m_inspector.m_thread_manager->find_thread(INIT_TID, true).get();
	ASSERT_NE(tinfo, nullptr);
	ASSERT_EQ(tinfo->m_lastevent_fd, sinsp_test_input::socket_params::default_fd);
	ASSERT_EQ(tinfo->m_lastevent_ts, evt_ts);

	/* Here we should recover the fdinfo from the thread info since the socket call has already
	 * added the fdinfo into the thread. See `reset` logic, the fdinfo is recovered from the
	 * `client_fd` (first parameter).
	 */
	const auto* fdinfo = tinfo->get_fd(sinsp_test_input::socket_params::default_fd);
	ASSERT_NE(fdinfo, nullptr);
	ASSERT_TRUE(fdinfo->is_ipv4_socket()); /* in `parse_connect_enter` we set `SCAP_FD_IPV4_SOCK` as
	                                          type */
	ASSERT_TRUE(fdinfo->is_role_none());   /* The connect enter event is not able to set a role */
	ASSERT_FALSE(fdinfo->is_role_client());
	ASSERT_FALSE(fdinfo->is_role_server());
	ASSERT_FALSE(fdinfo->is_socket_connected());
	ASSERT_FALSE(fdinfo->is_socket_failed());
	ASSERT_FALSE(fdinfo->is_socket_pending());

	/* Check that ip and port are not set. */
	ASSERT_EQ(fdinfo->m_sockinfo.m_ipv4info.m_fields.m_dip, 0);
	ASSERT_EQ(fdinfo->m_sockinfo.m_ipv4info.m_fields.m_dport, 0);

	/* Since the role of the fd is none, all these fields are null. The fdinfo state is updated but
	 * we cannot use these info in the filterchecks */
	ASSERT_EQ(fdinfo->m_name, "");
	ASSERT_FALSE(fdinfo->is_socket_connected());
	ASSERT_FALSE(fdinfo->m_sockinfo.m_ipv4serverinfo.m_ip);

	/* If the exit event is immediately consecutive we can obtain some info otherwise there is the
	 * risk we cannot update the fd */
	std::vector<uint8_t> socktuple =
	        test_utils::pack_socktuple(reinterpret_cast<sockaddr*>(&client),
	                                   reinterpret_cast<sockaddr*>(&server));
	auto* evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_CONNECT_X,
	        4,
	        (int64_t)0,
	        scap_const_sized_buffer{socktuple.data(), socktuple.size()},
	        sinsp_test_input::socket_params::default_fd,
	        scap_const_sized_buffer{server_sockaddr.data(), server_sockaddr.size()});

	fdinfo = evt->get_fd_info();
	ASSERT_NE(fdinfo, nullptr);
	ASSERT_TRUE(fdinfo->is_ipv4_socket());
	ASSERT_TRUE(
	        fdinfo->is_socket_connected()); /* in the parse exit we set the socket as connected */
	ASSERT_TRUE(fdinfo->is_role_client());  /* The connect exit set the client role */

	/* Check that ip and port are saved from the server socktuple */
	char ipv4_string[DEFAULT_IP_STRING_SIZE];
	inet_ntop(AF_INET, &fdinfo->m_sockinfo.m_ipv4info.m_fields.m_sip, ipv4_string, 100);
	ASSERT_STREQ(ipv4_string, DEFAULT_IPV4_CLIENT_STRING);
	inet_ntop(AF_INET, &fdinfo->m_sockinfo.m_ipv4info.m_fields.m_dip, ipv4_string, 100);
	ASSERT_STREQ(ipv4_string, DEFAULT_IPV4_SERVER_STRING);
	ASSERT_EQ(fdinfo->m_sockinfo.m_ipv4info.m_fields.m_dport, DEFAULT_SERVER_PORT);
	ASSERT_EQ(fdinfo->m_sockinfo.m_ipv4info.m_fields.m_sport, DEFAULT_CLIENT_PORT);

	ASSERT_EQ(get_field_as_string(evt, "fd.name"), DEFAULT_IPV4_FDNAME);
	ASSERT_EQ(get_field_as_string(evt, "fd.connected"), "true");
	ASSERT_EQ(get_field_as_string(evt, "fd.sip"), DEFAULT_IPV4_SERVER_STRING);

	/* The concept of remote ip is quite strange, we check if the client address is one of our
	 * interfaces, if yes the remote ip will be the server otherwise it will be the client! In this
	 * case, the client IP is completely random so it will be considered as remote, while the server
	 * ip will be local!
	 */
	ASSERT_EQ(get_field_as_string(evt, "fd.rip"), DEFAULT_IPV4_CLIENT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.cip"), DEFAULT_IPV4_CLIENT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.lip"), DEFAULT_IPV4_SERVER_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.sport"), DEFAULT_SERVER_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.cport"), DEFAULT_CLIENT_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.rport"), DEFAULT_CLIENT_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.lport"), DEFAULT_SERVER_PORT_STRING);
}

TEST_F(sinsp_with_test_input, net_ipv4_connect_with_intermediate_event) {
	add_default_init_thread();
	open_inspector();
	generate_socket_exit_event();

	sockaddr_in client =
	        test_utils::fill_sockaddr_in(DEFAULT_CLIENT_PORT, DEFAULT_IPV4_CLIENT_STRING);
	sockaddr_in server =
	        test_utils::fill_sockaddr_in(DEFAULT_SERVER_PORT, DEFAULT_IPV4_SERVER_STRING);
	std::vector<uint8_t> server_sockaddr =
	        test_utils::pack_sockaddr(reinterpret_cast<sockaddr*>(&server));
	add_filtered_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_CONNECT_E,
	        2,
	        sinsp_test_input::socket_params::default_fd,
	        scap_const_sized_buffer{server_sockaddr.data(), server_sockaddr.size()});
	std::vector<uint8_t> socktuple =
	        test_utils::pack_socktuple(reinterpret_cast<sockaddr*>(&client),
	                                   reinterpret_cast<sockaddr*>(&server));
	/* This should never happen but could cause strange outcomes */
	auto* evt = add_event_advance_ts(increasing_ts(),
	                                 1,
	                                 PPME_SOCKET_SENDTO_X,
	                                 5,
	                                 (int64_t)0,
	                                 scap_const_sized_buffer{nullptr, 0},
	                                 sinsp_test_input::socket_params::default_fd,
	                                 (uint32_t)102,
	                                 scap_const_sized_buffer{socktuple.data(), socktuple.size()});
	evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_CONNECT_X,
	        4,
	        return_value,
	        scap_const_sized_buffer{socktuple.data(), socktuple.size()},
	        sinsp_test_input::socket_params::default_fd,
	        scap_const_sized_buffer{server_sockaddr.data(), server_sockaddr.size()});

	/* We are able to recover the fdinfo in the connect exit event even when interleaved */
	auto fdinfo = evt->get_fd_info();
	ASSERT_NE(fdinfo, nullptr);

	ASSERT_EQ(get_field_as_string(evt, "fd.connected"), "true");
	ASSERT_EQ(get_field_as_string(evt, "fd.name"), "172.40.111.222:54321->142.251.111.147:443");
}

TEST_F(sinsp_with_test_input, net_ipv6_multiple_connects) {
	add_default_init_thread();
	open_inspector();
	sinsp_evt* evt = NULL;

	generate_socket_exit_event(sinsp_test_input::socket_params(PPM_AF_INET6, SOCK_DGRAM));

	sockaddr_in6 client =
	        test_utils::fill_sockaddr_in6(DEFAULT_CLIENT_PORT, DEFAULT_IPV6_CLIENT_STRING);

	sockaddr_in6 server1 =
	        test_utils::fill_sockaddr_in6(DEFAULT_SERVER_PORT, DEFAULT_IPV6_SERVER_STRING);
	std::vector<uint8_t> socktuple =
	        test_utils::pack_socktuple(reinterpret_cast<sockaddr*>(&client),
	                                   reinterpret_cast<sockaddr*>(&server1));
	std::vector<uint8_t> server1_sockaddr =
	        test_utils::pack_sockaddr(reinterpret_cast<sockaddr*>(&server1));

	/* The connect exit event populates the destination ip and the destination port thanks to the
	 * `server_sockaddr` */
	evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_CONNECT_X,
	        4,
	        (int64_t)0,
	        scap_const_sized_buffer{socktuple.data(), socktuple.size()},
	        sinsp_test_input::socket_params::default_fd,
	        scap_const_sized_buffer{server1_sockaddr.data(), server1_sockaddr.size()});

	ASSERT_EQ(get_field_as_string(evt, "fd.name"), DEFAULT_IPV6_FDNAME);
	ASSERT_EQ(get_field_as_string(evt, "fd.connected"), "true");
	ASSERT_EQ(get_field_as_string(evt, "fd.sip"), DEFAULT_IPV6_SERVER_STRING);

	/* The concept of remote ip is quite strange, we check if the client address is one of our
	 * interfaces, if yes the remote ip will be the server otherwise it will be the client! In this
	 * case, the client IP is completely random so it will be considered as remote, while the server
	 * ip will be local!
	 */
	ASSERT_EQ(get_field_as_string(evt, "fd.rip"), DEFAULT_IPV6_CLIENT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.cip"), DEFAULT_IPV6_CLIENT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.lip"), DEFAULT_IPV6_SERVER_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.sport"), DEFAULT_SERVER_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.cport"), DEFAULT_CLIENT_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.rport"), DEFAULT_CLIENT_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.lport"), DEFAULT_SERVER_PORT_STRING);

	/* Connection with the second server */
	int port_server2 = 8;
	std::string ipv6_server2 = "2001:4860:4860::8888";
	std::string port_server2_string = "8";
	sockaddr_in6 server2 = test_utils::fill_sockaddr_in6(port_server2, ipv6_server2.c_str());
	std::vector<uint8_t> server2_sockaddr =
	        test_utils::pack_sockaddr(reinterpret_cast<sockaddr*>(&server2));

	add_filtered_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_CONNECT_E,
	        2,
	        sinsp_test_input::socket_params::default_fd,
	        scap_const_sized_buffer{server2_sockaddr.data(), server2_sockaddr.size()});

	socktuple = test_utils::pack_socktuple(reinterpret_cast<sockaddr*>(&client),
	                                       reinterpret_cast<sockaddr*>(&server2));
	evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_CONNECT_X,
	        4,
	        (int64_t)0,
	        scap_const_sized_buffer{socktuple.data(), socktuple.size()},
	        sinsp_test_input::socket_params::default_fd,
	        scap_const_sized_buffer{server2_sockaddr.data(), server2_sockaddr.size()});
	ASSERT_EQ(get_field_as_string(evt, "fd.name_changed"), "true");
	std::string new_fd_name = std::string(DEFAULT_IPV6_CLIENT_STRING) + ":" +
	                          std::string(DEFAULT_CLIENT_PORT_STRING) + "->" + ipv6_server2 + ":" +
	                          port_server2_string;
	ASSERT_EQ(get_field_as_string(evt, "fd.name"), new_fd_name);

	scap_const_sized_buffer null_buf = scap_const_sized_buffer{nullptr, 0};
	evt = add_event_advance_ts(increasing_ts(),
	                           1,
	                           PPME_SOCKET_SENDTO_X,
	                           5,
	                           (int64_t)0,
	                           null_buf,
	                           sinsp_test_input::socket_params::default_fd,
	                           (uint32_t)6,
	                           null_buf);
	/* the tuple of `sendto` is empty so we won't update anything */
	ASSERT_EQ(get_field_as_string(evt, "fd.name"), new_fd_name);
}

/* test a basic server connection with ipv4 */
TEST_F(sinsp_with_test_input, net_bind_listen_accept_ipv4) {
	add_default_init_thread();
	open_inspector();
	sinsp_evt* evt = NULL;
	const sinsp_fdinfo* fdinfo = NULL;
	char ipv4_string[DEFAULT_IP_STRING_SIZE];

	generate_socket_exit_event();

	sockaddr_in server =
	        test_utils::fill_sockaddr_in(DEFAULT_SERVER_PORT, DEFAULT_IPV4_SERVER_STRING);
	std::vector<uint8_t> server_sockaddr =
	        test_utils::pack_sockaddr(reinterpret_cast<sockaddr*>(&server));

	evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_BIND_X,
	        3,
	        (int64_t)0,
	        scap_const_sized_buffer{server_sockaddr.data(), server_sockaddr.size()},
	        sinsp_test_input::socket_params::default_fd);
	fdinfo = evt->get_fd_info();
	ASSERT_NE(fdinfo, nullptr);
	ASSERT_FALSE(fdinfo->is_ipv4_socket());
	ASSERT_FALSE(fdinfo->is_role_none());
	ASSERT_FALSE(fdinfo->is_role_client());
	ASSERT_TRUE(fdinfo->is_role_server());
	ASSERT_FALSE(fdinfo->is_socket_connected());
	ASSERT_FALSE(fdinfo->is_socket_failed());
	ASSERT_FALSE(fdinfo->is_socket_pending());

	/* Check that ip and port are saved from the server sockaddr in the fdinfo */
	inet_ntop(AF_INET, (uint8_t*)&(fdinfo->m_sockinfo.m_ipv4serverinfo.m_ip), ipv4_string, 100);
	ASSERT_STREQ(ipv4_string, DEFAULT_IPV4_SERVER_STRING);
	ASSERT_EQ(fdinfo->m_sockinfo.m_ipv4serverinfo.m_port, DEFAULT_SERVER_PORT);

	/* The fdname is just the server ip + server port */
	std::string fdname =
	        std::string(DEFAULT_IPV4_SERVER_STRING) + ":" + std::string(DEFAULT_SERVER_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.name"), fdname);
	ASSERT_EQ(get_field_as_string(evt, "fd.is_server"), "true");
	ASSERT_EQ(get_field_as_string(evt, "fd.sip"), DEFAULT_IPV4_SERVER_STRING);
	ASSERT_FALSE(field_has_value(evt, "fd.cip")); /* we are not able to retrieve the client ip, the
	                                                 fdinfo type is SCAP_FD_IPV4_SERVSOCK */
	ASSERT_FALSE(field_has_value(evt, "fd.rip")); /* we are not able to retrieve remote ip, the
	                                                 fdinfo type is SCAP_FD_IPV4_SERVSOCK */
	ASSERT_FALSE(field_has_value(evt, "fd.lip")); /* we are not able to retrieve local ip, the
	                                                 fdinfo type is SCAP_FD_IPV4_SERVSOCK */
	ASSERT_EQ(get_field_as_string(evt, "fd.sport"), DEFAULT_SERVER_PORT_STRING);
	ASSERT_FALSE(field_has_value(evt, "fd.cport"));
	ASSERT_FALSE(field_has_value(evt, "fd.rport"));
	ASSERT_FALSE(field_has_value(evt, "fd.lport"));

	int64_t server_fd = sinsp_test_input::socket_params::default_fd;
	int32_t backlog = 5;
	add_event_advance_ts(increasing_ts(),
	                     1,
	                     PPME_SOCKET_LISTEN_X,
	                     3,
	                     return_value,
	                     server_fd,
	                     backlog);

	sockaddr_in client =
	        test_utils::fill_sockaddr_in(DEFAULT_CLIENT_PORT, DEFAULT_IPV4_CLIENT_STRING);

	std::vector<uint8_t> st = test_utils::pack_socktuple(reinterpret_cast<sockaddr*>(&client),
	                                                     reinterpret_cast<sockaddr*>(&server));

	int64_t new_connected_fd = 6;
	add_event_advance_ts(increasing_ts(),
	                     1,
	                     PPME_SOCKET_ACCEPT_5_X,
	                     5,
	                     new_connected_fd,
	                     scap_const_sized_buffer{st.data(), st.size()},
	                     (uint8_t)0,
	                     (uint32_t)0,
	                     (uint32_t)5);

	ASSERT_EQ(get_field_as_string(evt, "fd.name"), DEFAULT_IPV4_FDNAME);
	ASSERT_EQ(get_field_as_string(evt, "fd.sip"), DEFAULT_IPV4_SERVER_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.cip"), DEFAULT_IPV4_CLIENT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.rip"), DEFAULT_IPV4_CLIENT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.lip"), DEFAULT_IPV4_SERVER_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.cport"), DEFAULT_CLIENT_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.sport"), DEFAULT_SERVER_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.lport"), DEFAULT_SERVER_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.rport"), DEFAULT_CLIENT_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.l4proto"), "tcp");
}

/* test a basic server connection with ipv6 */
TEST_F(sinsp_with_test_input, net_bind_listen_accept_ipv6) {
	add_default_init_thread();
	open_inspector();
	sinsp_evt* evt = NULL;

	generate_socket_exit_event(sinsp_test_input::socket_params(PPM_AF_INET6, SOCK_STREAM));

	sockaddr_in6 server =
	        test_utils::fill_sockaddr_in6(DEFAULT_SERVER_PORT, DEFAULT_IPV6_SERVER_STRING);
	std::vector<uint8_t> server_sockaddr =
	        test_utils::pack_sockaddr(reinterpret_cast<sockaddr*>(&server));

	evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_BIND_X,
	        3,
	        (int64_t)0,
	        scap_const_sized_buffer{server_sockaddr.data(), server_sockaddr.size()},
	        sinsp_test_input::socket_params::default_fd);
	std::string fdname =
	        std::string(DEFAULT_IPV6_SERVER_STRING) + ":" + std::string(DEFAULT_SERVER_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.name"), fdname);
	ASSERT_EQ(get_field_as_string(evt, "fd.is_server"), "true");

	int64_t server_fd = sinsp_test_input::socket_params::default_fd;
	int32_t backlog = 5;
	add_event_advance_ts(increasing_ts(),
	                     1,
	                     PPME_SOCKET_LISTEN_X,
	                     3,
	                     return_value,
	                     server_fd,
	                     backlog);

	sockaddr_in6 client =
	        test_utils::fill_sockaddr_in6(DEFAULT_CLIENT_PORT, DEFAULT_IPV6_CLIENT_STRING);

	std::vector<uint8_t> st = test_utils::pack_socktuple(reinterpret_cast<sockaddr*>(&client),
	                                                     reinterpret_cast<sockaddr*>(&server));

	int64_t new_connected_fd = 6;
	add_event_advance_ts(increasing_ts(),
	                     1,
	                     PPME_SOCKET_ACCEPT_5_X,
	                     5,
	                     new_connected_fd,
	                     scap_const_sized_buffer{st.data(), st.size()},
	                     (uint8_t)0,
	                     (uint32_t)0,
	                     (uint32_t)5);

	ASSERT_EQ(get_field_as_string(evt, "fd.name"), DEFAULT_IPV6_FDNAME);
	ASSERT_EQ(get_field_as_string(evt, "fd.sip"), DEFAULT_IPV6_SERVER_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.cip"), DEFAULT_IPV6_CLIENT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.rip"), DEFAULT_IPV6_CLIENT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.lip"), DEFAULT_IPV6_SERVER_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.cport"), DEFAULT_CLIENT_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.sport"), DEFAULT_SERVER_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.lport"), DEFAULT_SERVER_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.rport"), DEFAULT_CLIENT_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.l4proto"), "tcp");
}

TEST_F(sinsp_with_test_input, net_connect_exit_event_fails) {
	add_default_init_thread();
	open_inspector();
	sinsp_evt* evt = NULL;
	const sinsp_fdinfo* fdinfo = NULL;

	generate_socket_exit_event();

	sockaddr_in client =
	        test_utils::fill_sockaddr_in(DEFAULT_CLIENT_PORT, DEFAULT_IPV4_CLIENT_STRING);
	sockaddr_in server =
	        test_utils::fill_sockaddr_in(DEFAULT_SERVER_PORT, DEFAULT_IPV4_SERVER_STRING);
	std::vector<uint8_t> socktuple =
	        test_utils::pack_socktuple(reinterpret_cast<sockaddr*>(&client),
	                                   reinterpret_cast<sockaddr*>(&server));
	std::vector<uint8_t> server_sockaddr =
	        test_utils::pack_sockaddr(reinterpret_cast<sockaddr*>(&server));

	/* First connection to populate the fdinfo */
	evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_CONNECT_X,
	        4,
	        (int64_t)0,
	        scap_const_sized_buffer{socktuple.data(), socktuple.size()},
	        sinsp_test_input::socket_params::default_fd,
	        scap_const_sized_buffer{server_sockaddr.data(), server_sockaddr.size()});

	fdinfo = evt->get_fd_info();
	ASSERT_NE(fdinfo, nullptr);
	ASSERT_STREQ(fdinfo->m_name.c_str(), DEFAULT_IPV4_FDNAME);
	ASSERT_EQ(get_field_as_string(evt, "fd.name"), DEFAULT_IPV4_FDNAME);

	/* Second connection with another server but in this case, the connect exit event fails */
	int port_server2 = 25632;
	std::string ipv4_server2 = "152.40.111.222";
	std::string port_server2_string = "25632";
	sockaddr_in server2 = test_utils::fill_sockaddr_in(port_server2, ipv4_server2.c_str());

	server_sockaddr = test_utils::pack_sockaddr(reinterpret_cast<sockaddr*>(&server2));
	add_filtered_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_CONNECT_E,
	        2,
	        sinsp_test_input::socket_params::default_fd,
	        scap_const_sized_buffer{server_sockaddr.data(), server_sockaddr.size()});

	socktuple = test_utils::pack_socktuple(reinterpret_cast<sockaddr*>(&client),
	                                       reinterpret_cast<sockaddr*>(&server2));
	evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_CONNECT_X,
	        4,
	        (int64_t)-2,
	        scap_const_sized_buffer{socktuple.data(), socktuple.size()},
	        sinsp_test_input::socket_params::default_fd,
	        scap_const_sized_buffer{server_sockaddr.data(), server_sockaddr.size()});

	/* Filterchecks will get an updated fdname since the extraction happens directly on the params,
	 * while the fdinfo fdname is not updated. Ip and port of the new server are updated by the
	 * PPME_SOCKET_CONNECT_X event so both filterchecks and internal state are aligned
	 */

	// note: as the inspector is not configured to track the connection status, the failed connect
	// events leave the fdinfo untouched.
	std::string fdname = DEFAULT_IPV4_FDNAME;
	ASSERT_EQ(get_field_as_string(evt, "fd.name"), fdname);
	ASSERT_EQ(get_field_as_string(evt, "fd.connected"), "true");
	ASSERT_EQ(get_field_as_string(evt, "fd.sip"), DEFAULT_IPV4_SERVER_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.cip"), DEFAULT_IPV4_CLIENT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.rip"), DEFAULT_IPV4_CLIENT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.lip"), DEFAULT_IPV4_SERVER_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.sport"), DEFAULT_SERVER_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.cport"), DEFAULT_CLIENT_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.rport"), DEFAULT_CLIENT_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.lport"), DEFAULT_SERVER_PORT_STRING);

	/* The parser is not able to obtain an updated fdname because the syscall fails and the parser
	 * flow is truncated */
	fdinfo = evt->get_fd_info();
	ASSERT_NE(fdinfo, nullptr);
	ASSERT_STREQ(fdinfo->m_name.c_str(), DEFAULT_IPV4_FDNAME);

	/* Addresses and ports are not updated. */
	char ipv4_string[DEFAULT_IP_STRING_SIZE];
	inet_ntop(AF_INET, &fdinfo->m_sockinfo.m_ipv4info.m_fields.m_dip, ipv4_string, 100);
	ASSERT_STREQ(ipv4_string, DEFAULT_IPV4_SERVER_STRING);

	inet_ntop(AF_INET, &fdinfo->m_sockinfo.m_ipv4info.m_fields.m_sip, ipv4_string, 100);
	ASSERT_STREQ(ipv4_string, DEFAULT_IPV4_CLIENT_STRING);

	ASSERT_EQ(fdinfo->m_sockinfo.m_ipv4info.m_fields.m_dport, DEFAULT_SERVER_PORT);
	ASSERT_EQ(fdinfo->m_sockinfo.m_ipv4info.m_fields.m_sport, DEFAULT_CLIENT_PORT);
}

TEST_F(sinsp_with_test_input, net_connect_enter_event_is_empty) {
	add_default_init_thread();
	open_inspector();

	generate_socket_exit_event(sinsp_test_input::socket_params(PPM_AF_INET, SOCK_DGRAM));

	sockaddr_in client =
	        test_utils::fill_sockaddr_in(DEFAULT_CLIENT_PORT, DEFAULT_IPV4_CLIENT_STRING);
	sockaddr_in server =
	        test_utils::fill_sockaddr_in(DEFAULT_SERVER_PORT, DEFAULT_IPV4_SERVER_STRING);
	std::vector<uint8_t> socktuple =
	        test_utils::pack_socktuple(reinterpret_cast<sockaddr*>(&client),
	                                   reinterpret_cast<sockaddr*>(&server));
	std::vector<uint8_t> server_sockaddr =
	        test_utils::pack_sockaddr(reinterpret_cast<sockaddr*>(&server));

	/* First connection to populate the fdinfo */
	add_event_advance_ts(increasing_ts(),
	                     1,
	                     PPME_SOCKET_CONNECT_X,
	                     4,
	                     (int64_t)0,
	                     scap_const_sized_buffer{socktuple.data(), socktuple.size()},
	                     sinsp_test_input::socket_params::default_fd,
	                     scap_const_sized_buffer{server_sockaddr.data(), server_sockaddr.size()});

	/* Second connection with an empty sockaddr in the PPME_SOCKET_CONNECT_E event, new client and
	 * new server */

	int port_client2 = 12;
	std::string ipv4_client2 = "80.9.11.45";
	std::string port_client2_string = "12";
	sockaddr_in client2 = test_utils::fill_sockaddr_in(port_client2, ipv4_client2.c_str());

	int port_server2 = 25632;
	std::string ipv4_server2 = "152.40.111.222";
	std::string port_server2_string = "25632";
	sockaddr_in server2 = test_utils::fill_sockaddr_in(port_server2, ipv4_server2.c_str());

	scap_const_sized_buffer null_buf = scap_const_sized_buffer{nullptr, 0};
	add_filtered_event_advance_ts(increasing_ts(),
	                              1,
	                              PPME_SOCKET_CONNECT_E,
	                              2,
	                              sinsp_test_input::socket_params::default_fd,
	                              null_buf);

	socktuple = test_utils::pack_socktuple(reinterpret_cast<sockaddr*>(&client2),
	                                       reinterpret_cast<sockaddr*>(&server2));
	auto* evt = add_event_advance_ts(increasing_ts(),
	                                 1,
	                                 PPME_SOCKET_CONNECT_X,
	                                 4,
	                                 (int64_t)-2,
	                                 scap_const_sized_buffer{socktuple.data(), socktuple.size()},
	                                 sinsp_test_input::socket_params::default_fd,
	                                 null_buf);

	/* Only filterchecks will see the new tuple in the fdname all the rest is not updated */
	std::string fdname = DEFAULT_IPV4_FDNAME;
	ASSERT_EQ(get_field_as_string(evt, "fd.name"), fdname);
	ASSERT_EQ(get_field_as_string(evt, "fd.sip"), DEFAULT_IPV4_SERVER_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.cip"), DEFAULT_IPV4_CLIENT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.rip"), DEFAULT_IPV4_CLIENT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.cip"), DEFAULT_IPV4_CLIENT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.lip"), DEFAULT_IPV4_SERVER_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.sport"), DEFAULT_SERVER_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.cport"), DEFAULT_CLIENT_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.rport"), DEFAULT_CLIENT_PORT_STRING);
	ASSERT_EQ(get_field_as_string(evt, "fd.lport"), DEFAULT_SERVER_PORT_STRING);

	/* The parser is not able to obtain an updated fdname because the syscall fails and the parser
	 * flow is truncated */
	auto* fdinfo = evt->get_fd_info();
	ASSERT_NE(fdinfo, nullptr);
	ASSERT_STREQ(fdinfo->m_name.c_str(), DEFAULT_IPV4_FDNAME);

	char ipv4_string[DEFAULT_IP_STRING_SIZE];
	inet_ntop(AF_INET, &fdinfo->m_sockinfo.m_ipv4info.m_fields.m_dip, ipv4_string, 100);
	ASSERT_STREQ(ipv4_string, DEFAULT_IPV4_SERVER_STRING);

	inet_ntop(AF_INET, &fdinfo->m_sockinfo.m_ipv4info.m_fields.m_sip, ipv4_string, 100);
	ASSERT_STREQ(ipv4_string, DEFAULT_IPV4_CLIENT_STRING);

	ASSERT_EQ(fdinfo->m_sockinfo.m_ipv4info.m_fields.m_dport, DEFAULT_SERVER_PORT);
	ASSERT_EQ(fdinfo->m_sockinfo.m_ipv4info.m_fields.m_sport, DEFAULT_CLIENT_PORT);
}

TEST_F(sinsp_with_test_input, net_connect_enter_event_is_missing) {
	add_default_init_thread();
	open_inspector();
	sinsp_evt* evt = NULL;
	const sinsp_fdinfo* fdinfo = NULL;
	char ipv4_string[DEFAULT_IP_STRING_SIZE];

	generate_socket_exit_event(sinsp_test_input::socket_params(PPM_AF_INET, SOCK_DGRAM));

	int port_client = 12;
	std::string ipv4_client = "80.9.11.45";
	std::string port_client_string = "12";
	sockaddr_in client = test_utils::fill_sockaddr_in(port_client, ipv4_client.c_str());

	int port_server = 25632;
	std::string ipv4_server = "152.40.111.222";
	std::string port_server_string = "25632";
	sockaddr_in server = test_utils::fill_sockaddr_in(port_server, ipv4_server.c_str());
	std::vector<uint8_t> server_sockaddr =
	        test_utils::pack_sockaddr(reinterpret_cast<sockaddr*>(&server));

	/* We dropped connect enter! */

	std::vector<uint8_t> socktuple =
	        test_utils::pack_socktuple(reinterpret_cast<sockaddr*>(&client),
	                                   reinterpret_cast<sockaddr*>(&server));
	evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_CONNECT_X,
	        4,
	        (int64_t)0,
	        scap_const_sized_buffer{socktuple.data(), socktuple.size()},
	        sinsp_test_input::socket_params::default_fd,
	        scap_const_sized_buffer{server_sockaddr.data(), server_sockaddr.size()});

	/* Check that everything is updated anyway, even if we lost connect enter */
	std::string fdname =
	        ipv4_client + ":" + port_client_string + "->" + ipv4_server + ":" + port_server_string;
	ASSERT_EQ(get_field_as_string(evt, "fd.name"), fdname);
	ASSERT_EQ(get_field_as_string(evt, "fd.sip"), ipv4_server);
	ASSERT_EQ(get_field_as_string(evt, "fd.cip"), ipv4_client);
	ASSERT_EQ(get_field_as_string(evt, "fd.rip"), ipv4_client);
	ASSERT_EQ(get_field_as_string(evt, "fd.cip"), ipv4_client);
	ASSERT_EQ(get_field_as_string(evt, "fd.lip"), ipv4_server);
	ASSERT_EQ(get_field_as_string(evt, "fd.sport"), port_server_string);
	ASSERT_EQ(get_field_as_string(evt, "fd.cport"), port_client_string);
	ASSERT_EQ(get_field_as_string(evt, "fd.rport"), port_client_string);
	ASSERT_EQ(get_field_as_string(evt, "fd.lport"), port_server_string);

	fdinfo = evt->get_fd_info();
	ASSERT_NE(fdinfo, nullptr);
	ASSERT_STREQ(fdinfo->m_name.c_str(), fdname.c_str());

	inet_ntop(AF_INET, (uint8_t*)&(fdinfo->m_sockinfo.m_ipv4info.m_fields.m_dip), ipv4_string, 100);
	ASSERT_STREQ(ipv4_string, ipv4_server.c_str());

	inet_ntop(AF_INET, (uint8_t*)&(fdinfo->m_sockinfo.m_ipv4info.m_fields.m_sip), ipv4_string, 100);
	ASSERT_STREQ(ipv4_string, ipv4_client.c_str());

	ASSERT_EQ(fdinfo->m_sockinfo.m_ipv4info.m_fields.m_dport, std::stoi(port_server_string));
	ASSERT_EQ(fdinfo->m_sockinfo.m_ipv4info.m_fields.m_sport, std::stoi(port_client_string));
}

TEST_F(sinsp_with_test_input, net_ipv4_mapped_ipv6_preserves_l4proto) {
	add_default_init_thread();
	open_inspector();

	/* Dual-stack socket: AF_INET6 carrying IPv4 traffic (TCP). */
	generate_socket_exit_event(sinsp_test_input::socket_params(PPM_AF_INET6, SOCK_STREAM));

	sockaddr_in6 client = test_utils::fill_sockaddr_in6(DEFAULT_CLIENT_PORT,
	                                                    "::ffff:" DEFAULT_IPV4_CLIENT_STRING);
	sockaddr_in6 server = test_utils::fill_sockaddr_in6(DEFAULT_SERVER_PORT,
	                                                    "::ffff:" DEFAULT_IPV4_SERVER_STRING);

	std::vector<uint8_t> socktuple =
	        test_utils::pack_socktuple(reinterpret_cast<sockaddr*>(&client),
	                                   reinterpret_cast<sockaddr*>(&server));
	std::vector<uint8_t> server_sockaddr =
	        test_utils::pack_sockaddr(reinterpret_cast<sockaddr*>(&server));

	auto* evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_CONNECT_X,
	        4,
	        (int64_t)0,
	        scap_const_sized_buffer{socktuple.data(), socktuple.size()},
	        sinsp_test_input::socket_params::default_fd,
	        scap_const_sized_buffer{server_sockaddr.data(), server_sockaddr.size()});

	ASSERT_EQ(get_field_as_string(evt, "fd.l4proto"), "tcp");
	ASSERT_EQ(get_field_as_string(evt, "fd.name"), DEFAULT_IPV4_FDNAME);

	const auto* fdinfo = evt->get_fd_info();
	ASSERT_NE(fdinfo, nullptr);
	ASSERT_EQ(fdinfo->get_l4proto(), SCAP_L4_TCP);
}

TEST_F(sinsp_with_test_input, net_ipv4_mapped_ipv6_preserves_l4proto_udp) {
	add_default_init_thread();
	open_inspector();

	/* Dual-stack socket: AF_INET6 carrying IPv4 traffic (UDP). */
	generate_socket_exit_event(sinsp_test_input::socket_params(PPM_AF_INET6, SOCK_DGRAM));

	sockaddr_in6 client = test_utils::fill_sockaddr_in6(DEFAULT_CLIENT_PORT,
	                                                    "::ffff:" DEFAULT_IPV4_CLIENT_STRING);
	sockaddr_in6 server = test_utils::fill_sockaddr_in6(DEFAULT_SERVER_PORT,
	                                                    "::ffff:" DEFAULT_IPV4_SERVER_STRING);

	std::vector<uint8_t> socktuple =
	        test_utils::pack_socktuple(reinterpret_cast<sockaddr*>(&client),
	                                   reinterpret_cast<sockaddr*>(&server));
	std::vector<uint8_t> server_sockaddr =
	        test_utils::pack_sockaddr(reinterpret_cast<sockaddr*>(&server));

	auto* evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_CONNECT_X,
	        4,
	        (int64_t)0,
	        scap_const_sized_buffer{socktuple.data(), socktuple.size()},
	        sinsp_test_input::socket_params::default_fd,
	        scap_const_sized_buffer{server_sockaddr.data(), server_sockaddr.size()});

	ASSERT_EQ(get_field_as_string(evt, "fd.l4proto"), "udp");
	ASSERT_EQ(get_field_as_string(evt, "fd.name"), DEFAULT_IPV4_FDNAME);

	const auto* fdinfo = evt->get_fd_info();
	ASSERT_NE(fdinfo, nullptr);
	ASSERT_EQ(fdinfo->get_l4proto(), SCAP_L4_UDP);
}

TEST_F(sinsp_with_test_input, net_ipv4_mapped_ipv6_preserves_l4proto_from_addr) {
	add_default_init_thread();
	open_inspector();

	/* Dual-stack socket: AF_INET6 connect exit without tuple (from addr fallback). */
	generate_socket_exit_event(sinsp_test_input::socket_params(PPM_AF_INET6, SOCK_STREAM));

	sockaddr_in6 server = test_utils::fill_sockaddr_in6(DEFAULT_SERVER_PORT,
	                                                    "::ffff:" DEFAULT_IPV4_SERVER_STRING);
	std::vector<uint8_t> server_sockaddr =
	        test_utils::pack_sockaddr(reinterpret_cast<sockaddr*>(&server));

	add_filtered_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_CONNECT_E,
	        2,
	        sinsp_test_input::socket_params::default_fd,
	        scap_const_sized_buffer{server_sockaddr.data(), server_sockaddr.size()});

	auto* evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_CONNECT_X,
	        4,
	        (int64_t)0,
	        scap_const_sized_buffer{nullptr, 0},
	        sinsp_test_input::socket_params::default_fd,
	        scap_const_sized_buffer{server_sockaddr.data(), server_sockaddr.size()});

	const auto* fdinfo = evt->get_fd_info();
	ASSERT_NE(fdinfo, nullptr);
	ASSERT_EQ(fdinfo->m_type, SCAP_FD_IPV4_SOCK);
	ASSERT_EQ(fdinfo->m_sockinfo.m_ipv4info.m_fields.m_l4proto, SCAP_L4_TCP);
}

TEST_F(sinsp_with_test_input, net_ipv4_mapped_ipv6_update_fd_preserves_l4proto) {
	add_default_init_thread();
	open_inspector();

	sockaddr_in6 client = test_utils::fill_sockaddr_in6(DEFAULT_CLIENT_PORT,
	                                                    "::ffff:" DEFAULT_IPV4_CLIENT_STRING);
	sockaddr_in6 server = test_utils::fill_sockaddr_in6(DEFAULT_SERVER_PORT,
	                                                    "::ffff:" DEFAULT_IPV4_SERVER_STRING);
	std::vector<uint8_t> mapped_socktuple =
	        test_utils::pack_socktuple(reinterpret_cast<sockaddr*>(&client),
			                           reinterpret_cast<sockaddr*>(&server));
	scap_const_sized_buffer null_buf = scap_const_sized_buffer{nullptr, 0};

	/* 1. Unconnected AF_INET6 TCP socket updated via sendto() -> SCAP_FD_IPV6_SOCK branch. */
	generate_socket_exit_event(sinsp_test_input::socket_params(PPM_AF_INET6, SOCK_STREAM));
	auto* evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_SENDTO_X,
	        5,
	        (int64_t)0,
	        null_buf,
	        sinsp_test_input::socket_params::default_fd,
	        (uint32_t)16,
	        scap_const_sized_buffer{mapped_socktuple.data(), mapped_socktuple.size()});
	const auto* fdinfo = evt->get_fd_info();
	ASSERT_NE(fdinfo, nullptr);
	ASSERT_EQ(fdinfo->m_type, SCAP_FD_IPV4_SOCK);
	ASSERT_EQ(fdinfo->get_l4proto(), SCAP_L4_TCP);

	/* 2. Bound AF_INET6 UDP socket (SCAP_FD_IPV6_SERVSOCK) -> IPv4-mapped sendto() ->
	 * follow-up IPv4-mapped sendto() (SCAP_FD_IPV4_SOCK). */
	int64_t udp_v6_fd = sinsp_test_input::socket_params::default_fd + 1;
	sinsp_test_input::socket_params udp_v6_params(PPM_AF_INET6, SOCK_DGRAM);
	udp_v6_params.fd = udp_v6_fd;
	generate_socket_exit_event(udp_v6_params);
	sockaddr_in6 bind_v6 =
	        test_utils::fill_sockaddr_in6(DEFAULT_SERVER_PORT, DEFAULT_IPV6_SERVER_STRING);
	std::vector<uint8_t> bind_v6_sockaddr =
	        test_utils::pack_sockaddr(reinterpret_cast<sockaddr*>(&bind_v6));
	add_event_advance_ts(increasing_ts(),
	                     1,
	                     PPME_SOCKET_BIND_X,
	                     3,
	                     (int64_t)0,
	                     scap_const_sized_buffer{bind_v6_sockaddr.data(), bind_v6_sockaddr.size()},
	                     udp_v6_fd);

	evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_SENDTO_X,
	        5,
	        (int64_t)0,
	        null_buf,
	        udp_v6_fd,
	        (uint32_t)16,
	        scap_const_sized_buffer{mapped_socktuple.data(), mapped_socktuple.size()});
	fdinfo = evt->get_fd_info();
	ASSERT_NE(fdinfo, nullptr);
	ASSERT_EQ(fdinfo->m_type, SCAP_FD_IPV4_SOCK);
	ASSERT_EQ(fdinfo->get_l4proto(), SCAP_L4_UDP);

	evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_SENDTO_X,
	        5,
	        (int64_t)0,
	        null_buf,
	        udp_v6_fd,
	        (uint32_t)16,
	        scap_const_sized_buffer{mapped_socktuple.data(), mapped_socktuple.size()});
	fdinfo = evt->get_fd_info();
	ASSERT_NE(fdinfo, nullptr);
	ASSERT_EQ(fdinfo->m_type, SCAP_FD_IPV4_SOCK);
	ASSERT_EQ(fdinfo->get_l4proto(), SCAP_L4_UDP);

	/* 3. Bound IPv4-mapped AF_INET6 UDP socket (SCAP_FD_IPV4_SERVSOCK) -> IPv4-mapped sendto(). */
	int64_t udp_mapped_fd = sinsp_test_input::socket_params::default_fd + 2;
	sinsp_test_input::socket_params udp_mapped_params(PPM_AF_INET6, SOCK_DGRAM);
	udp_mapped_params.fd = udp_mapped_fd;
	generate_socket_exit_event(udp_mapped_params);
	std::vector<uint8_t> bind_mapped_sockaddr =
	        test_utils::pack_sockaddr(reinterpret_cast<sockaddr*>(&server));
	add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_BIND_X,
	        3,
	        (int64_t)0,
	        scap_const_sized_buffer{bind_mapped_sockaddr.data(), bind_mapped_sockaddr.size()},
	        udp_mapped_fd);

	evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_SENDTO_X,
	        5,
	        (int64_t)0,
	        null_buf,
	        udp_mapped_fd,
	        (uint32_t)16,
	        scap_const_sized_buffer{mapped_socktuple.data(), mapped_socktuple.size()});
	fdinfo = evt->get_fd_info();
	ASSERT_NE(fdinfo, nullptr);
	ASSERT_EQ(fdinfo->m_type, SCAP_FD_IPV4_SOCK);
	ASSERT_EQ(fdinfo->get_l4proto(), SCAP_L4_UDP);

	/* 4. Bound AF_INET6 UDP socket (SCAP_FD_IPV6_SERVSOCK) -> native IPv6 sendto(). */
	int64_t udp_native_v6_fd = sinsp_test_input::socket_params::default_fd + 3;
	sinsp_test_input::socket_params udp_native_v6_params(PPM_AF_INET6, SOCK_DGRAM);
	udp_native_v6_params.fd = udp_native_v6_fd;
	generate_socket_exit_event(udp_native_v6_params);
	add_event_advance_ts(increasing_ts(),
	                     1,
	                     PPME_SOCKET_BIND_X,
	                     3,
	                     (int64_t)0,
	                     scap_const_sized_buffer{bind_v6_sockaddr.data(), bind_v6_sockaddr.size()},
	                     udp_native_v6_fd);

	sockaddr_in6 native_client =
	        test_utils::fill_sockaddr_in6(DEFAULT_CLIENT_PORT, DEFAULT_IPV6_CLIENT_STRING);
	sockaddr_in6 native_server =
	        test_utils::fill_sockaddr_in6(DEFAULT_SERVER_PORT, DEFAULT_IPV6_SERVER_STRING);
	std::vector<uint8_t> native_socktuple =
	        test_utils::pack_socktuple(reinterpret_cast<sockaddr*>(&native_client),
			                           reinterpret_cast<sockaddr*>(&native_server));
	evt = add_event_advance_ts(
	        increasing_ts(),
	        1,
	        PPME_SOCKET_SENDTO_X,
	        5,
	        (int64_t)0,
	        null_buf,
	        udp_native_v6_fd,
	        (uint32_t)16,
	        scap_const_sized_buffer{native_socktuple.data(), native_socktuple.size()});
	fdinfo = evt->get_fd_info();
	ASSERT_NE(fdinfo, nullptr);
	ASSERT_EQ(fdinfo->m_type, SCAP_FD_IPV6_SERVSOCK);
	ASSERT_EQ(fdinfo->m_sockinfo.m_ipv6info.m_fields.m_l4proto, SCAP_L4_UDP);
}

TEST_F(sinsp_with_test_input, net_ipv4_mapped_ipv6_sockinfo_to_str) {
	sinsp_sockinfo sinfo = {};
	ASSERT_EQ(inet_pton(AF_INET6,
	                    "::ffff:" DEFAULT_IPV4_CLIENT_STRING,
	                    sinfo.m_ipv6info.m_fields.m_sip.m_b),
	          1);
	ASSERT_EQ(inet_pton(AF_INET6,
	                    "::ffff:" DEFAULT_IPV4_SERVER_STRING,
	                    sinfo.m_ipv6info.m_fields.m_dip.m_b),
	          1);
	sinfo.m_ipv6info.m_fields.m_sport = DEFAULT_CLIENT_PORT;
	sinfo.m_ipv6info.m_fields.m_dport = DEFAULT_SERVER_PORT;
	sinfo.m_ipv6info.m_fields.m_l4proto = SCAP_L4_TCP;

	char buf[256] = {};
	ASSERT_TRUE(sinsp_utils::sockinfo_to_str(&sinfo, SCAP_FD_IPV6_SOCK, buf, sizeof(buf), false));
	ASSERT_STREQ(buf, DEFAULT_IPV4_FDNAME);
}
