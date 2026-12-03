// SPDX-License-Identifier: Apache-2.0

#include <cstring>
#include <gtest/gtest.h>
#include <libsinsp/sinsp.h>

TEST(procfs_metadata_cache, shares_only_matching_cgroups_in_the_same_process) {
	sinsp inspector;
	sinsp_threadinfo::procfs_metadata_cache cache;
	scap_threadinfo entry{};
	entry.pid = entry.tid = 100;
	constexpr char raw_cgroups[] = "cpu=/slice/service\0memory=/slice/service";
	std::memcpy(entry.cgroups.path, raw_cgroups, sizeof(raw_cgroups));
	entry.cgroups.len = sizeof(raw_cgroups);

	auto add_thread = [&](int64_t tid) {
		auto thread = inspector.get_threadinfo_factory().create();
		entry.tid = tid;
		cache.init(*thread, entry, false);
		return thread;
	};

	auto leader = add_thread(100);
	auto member = add_thread(101);
	ASSERT_EQ(leader->cgroups_view().size(), 2);
	EXPECT_EQ(&member->cgroups_view(), &leader->cgroups_view());

	entry.cgroups.path[sizeof(raw_cgroups) - 2] = 'X';
	auto different = add_thread(102);
	EXPECT_EQ(different->cgroups_view().back().second, "/slice/servicX");
	EXPECT_NE(&different->cgroups_view(), &leader->cgroups_view());
	EXPECT_EQ(leader->cgroups_view().back().second, "/slice/service");

	std::memcpy(entry.cgroups.path, raw_cgroups, sizeof(raw_cgroups));
	EXPECT_EQ(&add_thread(103)->cgroups_view(), &member->cgroups_view());

	entry.pid = 200;
	auto other_process = add_thread(200);
	EXPECT_EQ(other_process->cgroups_view(), member->cgroups_view());
	EXPECT_NE(&other_process->cgroups_view(), &member->cgroups_view());
}

TEST(procfs_metadata_cache, plugin_cgroup_writes_only_affect_the_selected_thread) {
	sinsp inspector;
	auto leader = inspector.get_threadinfo_factory().create();
	auto member = inspector.get_threadinfo_factory().create();
	scap_threadinfo entry{};
	entry.pid = entry.tid = 100;
	constexpr char raw_cgroups[] = "memory=/slice/service";
	std::memcpy(entry.cgroups.path, raw_cgroups, sizeof(raw_cgroups));
	entry.cgroups.len = sizeof(raw_cgroups);
	{
		sinsp_threadinfo::procfs_metadata_cache cache;
		cache.init(*leader, entry, false);
		entry.tid = 101;
		cache.init(*member, entry, false);
	}
	ASSERT_EQ(&leader->cgroups_view(), &member->cgroups_view());
	const auto& original = leader->cgroups_view();

	auto fields = sinsp_threadinfo::get_static_fields();
	auto accessor = fields.at("cgroups").into<libsinsp::state::base_table*>();
	auto* table =
	        dynamic_cast<libsinsp::state::built_in_table<uint64_t>*>(member->read_field(accessor));
	ASSERT_NE(table, nullptr);
	auto row = table->get_entry(0);
	ASSERT_NE(row, nullptr);
	auto field = table->get_field("second", SS_PLUGIN_ST_STRING).into<std::string>();
	row->write_field(field, std::string{"/slice/updated"});

	EXPECT_EQ(member->cgroups_view().front().second, "/slice/updated");
	EXPECT_EQ(original.front().second, "/slice/service");
	EXPECT_NE(&member->cgroups_view(), &leader->cgroups_view());
}

TEST(procfs_metadata_cache, cgroups_outlive_cache_and_first_thread) {
	sinsp inspector;
	auto member = inspector.get_threadinfo_factory().create();
	{
		sinsp_threadinfo::procfs_metadata_cache cache;
		auto leader = inspector.get_threadinfo_factory().create();
		scap_threadinfo entry{};
		entry.pid = entry.tid = 100;
		constexpr char raw_cgroups[] = "memory=/slice/service";
		std::memcpy(entry.cgroups.path, raw_cgroups, sizeof(raw_cgroups));
		entry.cgroups.len = sizeof(raw_cgroups);
		cache.init(*leader, entry, false);
		entry.tid = 101;
		cache.init(*member, entry, false);
	}
	ASSERT_EQ(member->cgroups_view().size(), 1);
	EXPECT_EQ(member->cgroups_view().front().second, "/slice/service");
	const auto& original_accessor = member->cgroups();
	member->set_cgroups(std::vector<std::string>{"memory=/slice/updated"});
	EXPECT_EQ(&member->cgroups(), &original_accessor);
	EXPECT_EQ(original_accessor.front().second, "/slice/updated");
}

TEST(procfs_metadata_cache, compares_args_and_cgroups_independently) {
	sinsp inspector;
	sinsp_threadinfo::procfs_metadata_cache cache;
	scap_threadinfo entry{};
	entry.pid = entry.tid = 100;
	constexpr char raw_args[] = "--long-option=value-for-command\0second";
	constexpr char raw_cgroups[] = "memory=/slice/service";
	std::memcpy(entry.args, raw_args, sizeof(raw_args));
	std::memcpy(entry.cgroups.path, raw_cgroups, sizeof(raw_cgroups));
	entry.args_len = sizeof(raw_args);
	entry.cgroups.len = sizeof(raw_cgroups);
	std::strcpy(entry.comm, "leader");

	auto add_thread = [&](int64_t tid) {
		auto thread = inspector.get_threadinfo_factory().create();
		entry.tid = tid;
		cache.init(*thread, entry, false);
		return thread;
	};

	auto leader = add_thread(100);
	auto same = add_thread(101);
	ASSERT_EQ(leader->args().size(), 2);
	EXPECT_EQ(&leader->args(), &same->args());
	EXPECT_EQ(&leader->cgroups_view(), &same->cgroups_view());

	std::strcpy(entry.comm, "worker");
	entry.cgroups.path[sizeof(raw_cgroups) - 2] = 'X';
	auto different_comm_and_cgroup = add_thread(102);
	EXPECT_EQ(&different_comm_and_cgroup->args(), &leader->args());
	EXPECT_NE(&different_comm_and_cgroup->cgroups_view(), &leader->cgroups_view());

	std::string cmdline;
	sinsp_threadinfo::populate_cmdline(cmdline, same.get());
	EXPECT_EQ(cmdline, "leader --long-option=value-for-command second");
	sinsp_threadinfo::populate_cmdline(cmdline, different_comm_and_cgroup.get());
	EXPECT_EQ(cmdline, "worker --long-option=value-for-command second");

	entry.args[sizeof(raw_args) - 2] = 'X';
	std::memcpy(entry.cgroups.path, raw_cgroups, sizeof(raw_cgroups));
	auto different_args = add_thread(103);
	EXPECT_NE(&different_args->args(), &leader->args());
	EXPECT_EQ(&different_args->cgroups_view(), &leader->cgroups_view());
	sinsp_threadinfo::populate_cmdline(cmdline, different_args.get());
	EXPECT_EQ(cmdline, "worker --long-option=value-for-command seconX");

	std::memcpy(entry.args, raw_args, sizeof(raw_args));
	entry.comm[0] = '\0';
	auto unnamed = add_thread(104);
	EXPECT_EQ(&unnamed->args(), &leader->args());
	sinsp_threadinfo::populate_cmdline(cmdline, unnamed.get());
	EXPECT_EQ(cmdline, " --long-option=value-for-command second");

	entry.pid = 200;
	auto other_process = add_thread(200);
	EXPECT_EQ(other_process->args(), leader->args());
	EXPECT_NE(&other_process->args(), &leader->args());
}

TEST(procfs_metadata_cache, args_outlive_cache_and_plugin_writes_are_isolated) {
	sinsp inspector;
	auto member = inspector.get_threadinfo_factory().create();
	auto sibling = inspector.get_threadinfo_factory().create();
	{
		sinsp_threadinfo::procfs_metadata_cache cache;
		auto leader = inspector.get_threadinfo_factory().create();
		scap_threadinfo entry{};
		entry.pid = entry.tid = 100;
		constexpr char raw_args[] = "--long-argument-kept-after-scan";
		std::strcpy(entry.comm, "worker");
		std::memcpy(entry.args, raw_args, sizeof(raw_args));
		entry.args_len = sizeof(raw_args);
		cache.init(*leader, entry, false);
		entry.tid = 101;
		cache.init(*member, entry, false);
		entry.tid = 102;
		cache.init(*sibling, entry, false);
	}

	ASSERT_EQ(&member->args(), &sibling->args());
	ASSERT_EQ(member->args().size(), 1);
	EXPECT_EQ(member->args().front(), "--long-argument-kept-after-scan");

	auto fields = sinsp_threadinfo::get_static_fields();
	auto accessor = fields.at("args").into<libsinsp::state::base_table*>();
	auto* table =
	        dynamic_cast<libsinsp::state::built_in_table<uint64_t>*>(member->read_field(accessor));
	ASSERT_NE(table, nullptr);
	auto row = table->get_entry(0);
	ASSERT_NE(row, nullptr);
	auto field = table->get_field("value", SS_PLUGIN_ST_STRING).into<std::string>();
	row->write_field(field, std::string{"--changed"});
	EXPECT_EQ(member->args().front(), "--changed");
	EXPECT_EQ(sibling->args().front(), "--long-argument-kept-after-scan");

	// Replacing args from the thread's own borrowed view must keep the source alive.
	sibling->set_args(sibling->args());
	EXPECT_EQ(sibling->args().front(), "--long-argument-kept-after-scan");
	std::string cmdline;
	sinsp_threadinfo::populate_cmdline(cmdline, sibling.get());
	EXPECT_EQ(cmdline, "worker --long-argument-kept-after-scan");
}
