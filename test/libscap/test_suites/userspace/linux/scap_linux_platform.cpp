// SPDX-License-Identifier: Apache-2.0
/*
Copyright (C) 2026 The Falco Authors.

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

#include <libscap/scap.h>
#include <libscap/strerror.h>
#include <libscap/scap_platform.h>
#include <libscap/linux/scap_linux_platform.h>

#include <cstring>

namespace {

int32_t failing_fetch_threads(scap_engine_handle, const scap_fetch_callbacks*, char* error) {
	return scap_errprintf(error, 0, "the task scan failed");
}

}  // namespace

// The message of a failed platform init has the reason why the scan of the processes failed.
TEST(scap_linux_platform, init_reports_why_the_proc_scan_failed) {
	scap_proc_callbacks callbacks{};
	callbacks.m_refresh_start_cb = default_refresh_start_end_callback;
	callbacks.m_refresh_end_cb = default_refresh_start_end_callback;
	callbacks.m_proc_entry_cb = default_proc_entry_callback;
	scap_platform* platform = scap_linux_alloc_platform(callbacks);
	ASSERT_NE(platform, nullptr);

	scap_linux_vtable vtable{};
	vtable.fetch_threads = failing_fetch_threads;
	auto* linux_platform = reinterpret_cast<scap_linux_platform*>(platform);
	linux_platform->m_linux_vtable = &vtable;

	char lasterr[SCAP_LASTERR_SIZE] = {};
	scap_open_args oargs{};
	EXPECT_NE(scap_platform_init(platform, lasterr, scap_engine_handle{}, &oargs), SCAP_SUCCESS);
	EXPECT_NE(strstr(lasterr, "error creating the process list: the task scan failed."), nullptr)
	        << lasterr;

	scap_platform_free(platform);
}
