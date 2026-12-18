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

#include <cinttypes>
#include <utility>

#include <libsinsp/sinsp.h>
#include <libsinsp/sinsp_int.h>
#include <libsinsp/utils.h>
#include <libscap/strl.h>
#include <libsinsp/sinsp_filtercheck.h>
#include <libsinsp/value_parser.h>

#include <re2/re2.h>

#include <libscap/scap_likely.h>

#define STRPROPERTY_STORAGE_SIZE 1024

std::string std::to_string(boolop b) {
	switch(b) {
	case BO_NONE:
		return "NONE";
	case BO_NOT:
		return "NOT";
	case BO_OR:
		return "OR";
	case BO_AND:
		return "AND";
	case BO_ORNOT:
		return "OR_NOT";
	case BO_ANDNOT:
		return "AND_NOT";
	};
	return "<unset>";
}

template<typename Ptr, typename... Params>
static inline void ensure_unique_ptr_allocated(Ptr& p, Params&&... args) {
	if(!p) {
		p = std::make_unique<typename Ptr::element_type>(std::forward<Params>(args)...);
	}
}

///////////////////////////////////////////////////////////////////////////////
// sinsp_filter_check implementation
///////////////////////////////////////////////////////////////////////////////
sinsp_filter_check::~sinsp_filter_check() = default;

sinsp_filter_check::sinsp_filter_check() {
	m_boolop = BO_NONE;
	m_inspector = NULL;
	m_field = NULL;
	m_val_storages_min_size = (std::numeric_limits<uint32_t>::max)();
	m_val_storages_max_size = (std::numeric_limits<uint32_t>::min)();
}

void sinsp_filter_check::set_inspector(sinsp* inspector) {
	m_inspector = inspector;
}

template<class T>
static inline T rawval_cast(uint8_t* rawval) {
	T val;
	memcpy(&val, rawval, sizeof(T));
	return val;
}

Json::Value sinsp_filter_check::rawval_to_json(uint8_t* rawval,
                                               ppm_param_type ptype,
                                               ppm_print_format print_format,
                                               uint32_t len) {
	ASSERT(rawval != NULL);

	switch(ptype) {
	case PT_INT8:
		if(print_format == PF_DEC || print_format == PF_ID) {
			return *(int8_t*)rawval;
		} else if(print_format == PF_OCT || print_format == PF_HEX) {
			return rawval_to_string(rawval, ptype, print_format, len);
		} else {
			ASSERT(false);
			return Json::nullValue;
		}

	case PT_INT16:
		if(print_format == PF_DEC || print_format == PF_ID) {
			return rawval_cast<int16_t>(rawval);
		} else if(print_format == PF_OCT || print_format == PF_HEX) {
			return rawval_to_string(rawval, ptype, print_format, len);
		} else {
			ASSERT(false);
			return Json::nullValue;
		}

	case PT_INT32:
		if(print_format == PF_DEC || print_format == PF_ID) {
			return rawval_cast<int32_t>(rawval);
		} else if(print_format == PF_OCT || print_format == PF_HEX) {
			return rawval_to_string(rawval, ptype, print_format, len);
		} else {
			ASSERT(false);
			return Json::nullValue;
		}
	case PT_DOUBLE:
		if(print_format == PF_DEC) {
			return (Json::Value::Int64)(int64_t)rawval_cast<double>(rawval);
		} else {
			return (Json::Value)rawval_cast<double>(rawval);
		}
	case PT_INT64:
	case PT_PID:
	case PT_FD:
		if(print_format == PF_DEC || print_format == PF_ID) {
			return (Json::Value::Int64)rawval_cast<int64_t>(rawval);
		} else {
			return rawval_to_string(rawval, ptype, print_format, len);
		}

	case PT_SIGTYPE:
		// evt.rawarg.* hands this over straight from the event, where an empty param still has a
		// pointer: don't read from it. rawval_to_string prints it as 0 too.
		if(len == 0 && (print_format == PF_DEC || print_format == PF_ID)) {
			return 0;
		}
		[[fallthrough]];
	case PT_L4PROTO:  // This can be resolved in the future
	case PT_UINT8:
	case PT_FLAGS8:
	case PT_ENUMFLAGS8:
		if(print_format == PF_DEC || print_format == PF_ID) {
			return *(uint8_t*)rawval;
		} else if(print_format == PF_OCT || print_format == PF_HEX) {
			return rawval_to_string(rawval, ptype, print_format, len);
		} else {
			ASSERT(false);
			return Json::nullValue;
		}

	case PT_PORT:  // This can be resolved in the future
	case PT_UINT16:
	case PT_FLAGS16:
	case PT_ENUMFLAGS16:
		if(print_format == PF_DEC || print_format == PF_ID) {
			return *(uint16_t*)rawval;
		} else if(print_format == PF_OCT || print_format == PF_HEX) {
			return rawval_to_string(rawval, ptype, print_format, len);
		} else {
			ASSERT(false);
			return Json::nullValue;
		}

	case PT_MODE:
	case PT_SIGSET:
		// evt.rawarg.* hands these over straight from the event, where the param can be empty
		// (and still have a pointer) or, in a malformed capture, shorter than 4 bytes.
		if(len != 0 && len < sizeof(uint32_t)) {
			return Json::nullValue;
		}
		if(len == 0 && (print_format == PF_DEC || print_format == PF_ID)) {
			return 0u;
		}
		[[fallthrough]];
	case PT_UINT32:
	case PT_FLAGS32:
	case PT_ENUMFLAGS32:
	case PT_UID:
	case PT_GID:
		if(print_format == PF_DEC || print_format == PF_ID) {
			return rawval_cast<uint32_t>(rawval);
		} else if(print_format == PF_OCT || print_format == PF_HEX) {
			return rawval_to_string(rawval, ptype, print_format, len);
		} else {
			ASSERT(false);
			return Json::nullValue;
		}

	case PT_UINT64:
	case PT_RELTIME:
	case PT_ABSTIME:
		if(print_format == PF_DEC || print_format == PF_ID) {
			return (Json::Value::UInt64)rawval_cast<uint64_t>(rawval);
		} else if(print_format == PF_10_PADDED_DEC || print_format == PF_OCT ||
		          print_format == PF_HEX) {
			return rawval_to_string(rawval, ptype, print_format, len);
		} else {
			ASSERT(false);
			return Json::nullValue;
		}

	case PT_SOCKADDR:
	case PT_SOCKFAMILY:
		ASSERT(false);
		return Json::nullValue;

	// evt.rawarg.* can hand us these, but they have no raw scalar representation.
	case PT_SOCKTUPLE:
	case PT_FDLIST:
	case PT_DYN:
	case PT_CHARBUFARRAY:
	case PT_CHARBUF_PAIR_ARRAY:
		return Json::nullValue;

	case PT_BOOL:
		return Json::Value((bool)(rawval_cast<uint32_t>(rawval) != 0));

	case PT_CHARBUF:
	case PT_FSPATH:
	case PT_BYTEBUF:
	case PT_IPV4ADDR:
	case PT_IPV6ADDR:
	case PT_IPADDR:
	case PT_IPNET:
	case PT_FSRELPATH:
		return rawval_to_string(rawval, ptype, print_format, len);
	default:
		ASSERT(false);
		throw sinsp_exception("wrong param type " + std::to_string((long long)ptype));
	}
}

char* sinsp_filter_check::rawval_to_string(uint8_t* rawval,
                                           ppm_param_type ptype,
                                           ppm_print_format print_format,
                                           uint32_t len) {
	char* prfmt;

	switch(ptype) {
	case PT_INT8:
		if(len == 0) {
			return (char*)"0";
		}
		if(print_format == PF_OCT) {
			prfmt = (char*)"%" PRIo8;
		} else if(print_format == PF_DEC || print_format == PF_ID) {
			prfmt = (char*)"%" PRId8;
		} else if(print_format == PF_HEX) {
			prfmt = (char*)"%" PRIX8;
		} else {
			ASSERT(false);
			return NULL;
		}

		m_getpropertystr_storage.resize(STRPROPERTY_STORAGE_SIZE);
		snprintf(m_getpropertystr_storage.data(),
		         STRPROPERTY_STORAGE_SIZE,
		         prfmt,
		         *(int8_t*)rawval);
		return m_getpropertystr_storage.data();
	case PT_INT16:
		if(len == 0) {
			return (char*)"0";
		}
		if(print_format == PF_OCT) {
			prfmt = (char*)"%" PRIo16;
		} else if(print_format == PF_DEC || print_format == PF_ID) {
			prfmt = (char*)"%" PRId16;
		} else if(print_format == PF_HEX) {
			prfmt = (char*)"%" PRIX16;
		} else {
			ASSERT(false);
			return NULL;
		}

		m_getpropertystr_storage.resize(STRPROPERTY_STORAGE_SIZE);
		snprintf(m_getpropertystr_storage.data(),
		         STRPROPERTY_STORAGE_SIZE,
		         prfmt,
		         rawval_cast<int16_t>(rawval));
		return m_getpropertystr_storage.data();
	case PT_INT32:
		if(len == 0) {
			return (char*)"0";
		}
		if(print_format == PF_OCT) {
			prfmt = (char*)"%" PRIo32;
		} else if(print_format == PF_DEC || print_format == PF_ID) {
			prfmt = (char*)"%" PRId32;
		} else if(print_format == PF_HEX) {
			prfmt = (char*)"%" PRIX32;
		} else {
			ASSERT(false);
			return NULL;
		}

		m_getpropertystr_storage.resize(STRPROPERTY_STORAGE_SIZE);
		snprintf(m_getpropertystr_storage.data(),
		         STRPROPERTY_STORAGE_SIZE,
		         prfmt,
		         rawval_cast<int32_t>(rawval));
		return m_getpropertystr_storage.data();
	case PT_INT64:
	case PT_PID:
	case PT_ERRNO:
	case PT_FD:
		if(len == 0) {
			return (char*)"0";
		}
		if(print_format == PF_OCT) {
			prfmt = (char*)"%" PRIo64;
		} else if(print_format == PF_DEC || print_format == PF_ID) {
			prfmt = (char*)"%" PRId64;
		} else if(print_format == PF_10_PADDED_DEC) {
			prfmt = (char*)"%09" PRId64;
		} else if(print_format == PF_HEX) {
			prfmt = (char*)"%" PRIX64;
		} else {
			prfmt = (char*)"%" PRId64;
		}

		m_getpropertystr_storage.resize(STRPROPERTY_STORAGE_SIZE);
		snprintf(m_getpropertystr_storage.data(),
		         STRPROPERTY_STORAGE_SIZE,
		         prfmt,
		         rawval_cast<int64_t>(rawval));
		return m_getpropertystr_storage.data();
	case PT_L4PROTO:  // This can be resolved in the future
	case PT_UINT8:
	case PT_FLAGS8:
	case PT_ENUMFLAGS8:
	case PT_SIGTYPE:
		if(len == 0) {
			return (char*)"0";
		}
		if(print_format == PF_OCT) {
			prfmt = (char*)"%" PRIo8;
		} else if(print_format == PF_DEC || print_format == PF_ID) {
			prfmt = (char*)"%" PRIu8;
		} else if(print_format == PF_HEX) {
			prfmt = (char*)"%" PRIX8;
		} else {
			ASSERT(false);
			return NULL;
		}

		m_getpropertystr_storage.resize(STRPROPERTY_STORAGE_SIZE);
		snprintf(m_getpropertystr_storage.data(),
		         STRPROPERTY_STORAGE_SIZE,
		         prfmt,
		         *(uint8_t*)rawval);
		return m_getpropertystr_storage.data();
	case PT_PORT:  // This can be resolved in the future
	case PT_UINT16:
	case PT_FLAGS16:
	case PT_ENUMFLAGS16:
		if(len == 0) {
			return (char*)"0";
		}
		if(print_format == PF_OCT) {
			prfmt = (char*)"%" PRIo16;
		} else if(print_format == PF_DEC || print_format == PF_ID) {
			prfmt = (char*)"%" PRIu16;
		} else if(print_format == PF_HEX) {
			prfmt = (char*)"%" PRIX16;
		} else {
			ASSERT(false);
			return NULL;
		}

		m_getpropertystr_storage.resize(STRPROPERTY_STORAGE_SIZE);
		snprintf(m_getpropertystr_storage.data(),
		         STRPROPERTY_STORAGE_SIZE,
		         prfmt,
		         rawval_cast<uint16_t>(rawval));
		return m_getpropertystr_storage.data();
	case PT_MODE:
	case PT_SIGSET:
		// evt.rawarg.* hands these over straight from the event, where a malformed capture can
		// leave the param shorter than 4 bytes: there is no value to print then.
		if(len != 0 && len < sizeof(uint32_t)) {
			return NULL;
		}
		[[fallthrough]];
	case PT_UINT32:
	case PT_FLAGS32:
	case PT_ENUMFLAGS32:
	case PT_UID:
	case PT_GID:
		if(len == 0) {
			return (char*)"0";
		}
		if(print_format == PF_OCT) {
			prfmt = (char*)"%" PRIo32;
		} else if(print_format == PF_DEC || print_format == PF_ID) {
			prfmt = (char*)"%" PRIu32;
		} else if(print_format == PF_HEX) {
			prfmt = (char*)"%" PRIX32;
		} else {
			ASSERT(false);
			return NULL;
		}

		m_getpropertystr_storage.resize(STRPROPERTY_STORAGE_SIZE);
		snprintf(m_getpropertystr_storage.data(),
		         STRPROPERTY_STORAGE_SIZE,
		         prfmt,
		         rawval_cast<uint32_t>(rawval));
		return m_getpropertystr_storage.data();
	case PT_UINT64:
	case PT_RELTIME:
	case PT_ABSTIME:
		if(len == 0) {
			return (char*)"0";
		}
		if(print_format == PF_OCT) {
			prfmt = (char*)"%" PRIo64;
		} else if(print_format == PF_DEC || print_format == PF_ID) {
			prfmt = (char*)"%" PRIu64;
		} else if(print_format == PF_10_PADDED_DEC) {
			prfmt = (char*)"%09" PRIu64;
		} else if(print_format == PF_HEX) {
			prfmt = (char*)"%" PRIX64;
		} else {
			ASSERT(false);
			return NULL;
		}

		m_getpropertystr_storage.resize(STRPROPERTY_STORAGE_SIZE);
		snprintf(m_getpropertystr_storage.data(),
		         STRPROPERTY_STORAGE_SIZE,
		         prfmt,
		         rawval_cast<uint64_t>(rawval));
		return m_getpropertystr_storage.data();
	case PT_CHARBUF:
	case PT_FSPATH:
	case PT_FSRELPATH:
		return (char*)rawval;
	case PT_BYTEBUF:
		m_getpropertystr_storage.resize(STRPROPERTY_STORAGE_SIZE);
		binary_buffer_to_string(m_getpropertystr_storage.data(),
		                        (const char*)rawval,
		                        (uint32_t)STRPROPERTY_STORAGE_SIZE - 1,
		                        len,
		                        m_inspector->get_buffer_format());
		return m_getpropertystr_storage.data();
	case PT_SOCKADDR:
		ASSERT(false);
		return NULL;
	case PT_SOCKFAMILY:
		ASSERT(false);
		return NULL;
	// evt.rawarg.* can hand us these, but they have no raw scalar representation.
	case PT_SOCKTUPLE:
	case PT_FDLIST:
	case PT_DYN:
	case PT_CHARBUFARRAY:
	case PT_CHARBUF_PAIR_ARRAY:
		return NULL;
	case PT_BOOL:
		if(rawval_cast<uint32_t>(rawval) != 0) {
			return (char*)"true";
		} else {
			return (char*)"false";
		}
	case PT_IPV4ADDR:
		m_getpropertystr_storage.resize(STRPROPERTY_STORAGE_SIZE);
		snprintf(m_getpropertystr_storage.data(),
		         STRPROPERTY_STORAGE_SIZE,
		         "%" PRIu8 ".%" PRIu8 ".%" PRIu8 ".%" PRIu8,
		         rawval[0],
		         rawval[1],
		         rawval[2],
		         rawval[3]);
		return m_getpropertystr_storage.data();
	case PT_IPV6ADDR: {
		char address[INET6_ADDRSTRLEN];

		if(NULL == inet_ntop(AF_INET6, rawval, address, INET6_ADDRSTRLEN)) {
			strlcpy(address, "<NA>", INET6_ADDRSTRLEN);
		}

		m_getpropertystr_storage.resize(STRPROPERTY_STORAGE_SIZE);
		strlcpy(m_getpropertystr_storage.data(), address, STRPROPERTY_STORAGE_SIZE);

		return m_getpropertystr_storage.data();
	}
	case PT_IPADDR:
		if(len == sizeof(struct in_addr)) {
			return rawval_to_string(rawval, PT_IPV4ADDR, print_format, len);
		} else if(len == sizeof(struct in6_addr)) {
			return rawval_to_string(rawval, PT_IPV6ADDR, print_format, len);
		} else {
			throw sinsp_exception("rawval_to_string called with IP address of incorrect size " +
			                      std::to_string(len));
		}

	case PT_DOUBLE:
		m_getpropertystr_storage.resize(STRPROPERTY_STORAGE_SIZE);
		snprintf(m_getpropertystr_storage.data(),
		         STRPROPERTY_STORAGE_SIZE,
		         "%.1lf",
		         rawval_cast<double>(rawval));
		return m_getpropertystr_storage.data();
	case PT_IPNET:
		m_getpropertystr_storage.resize(STRPROPERTY_STORAGE_SIZE);
		snprintf(m_getpropertystr_storage.data(), STRPROPERTY_STORAGE_SIZE, "<IPNET>");
		return m_getpropertystr_storage.data();
	default:
		ASSERT(false);
		throw sinsp_exception("wrong param type " + std::to_string((long long)ptype));
	}
}

char* sinsp_filter_check::tostring(sinsp_evt* evt) {
	m_extracted_values.clear();
	if(!extract(evt, m_extracted_values)) {
		return NULL;
	}

	auto ftype = get_transformed_field_info()->m_type;
	if(get_transformed_field_info()->m_flags & EPF_IS_LIST) {
		std::string res = "(";
		for(auto& val : m_extracted_values) {
			if(res.size() > 1) {
				res += ",";
			}
			res += rawval_to_string(val.ptr, ftype, m_field->m_print_format, val.len);
		}
		res += ")";
		m_getpropertystr_storage.resize(STRPROPERTY_STORAGE_SIZE);
		strlcpy(m_getpropertystr_storage.data(), res.c_str(), STRPROPERTY_STORAGE_SIZE);
		return m_getpropertystr_storage.data();
	}
	return rawval_to_string(m_extracted_values[0].ptr,
	                        ftype,
	                        m_field->m_print_format,
	                        m_extracted_values[0].len);
}

Json::Value sinsp_filter_check::tojson(sinsp_evt* evt) {
	uint32_t len;
	Json::Value jsonval = extract_as_js(evt, &len);

	if(jsonval == Json::nullValue) {
		m_extracted_values.clear();
		if(!extract(evt, m_extracted_values)) {
			return Json::nullValue;
		}

		auto ftype = get_transformed_field_info()->m_type;
		if(get_transformed_field_info()->m_flags & EPF_IS_LIST) {
			for(auto& val : m_extracted_values) {
				jsonval.append(rawval_to_json(val.ptr, ftype, m_field->m_print_format, val.len));
			}
			return jsonval;
		}
		return rawval_to_json(m_extracted_values[0].ptr,
		                      ftype,
		                      m_field->m_print_format,
		                      m_extracted_values[0].len);
	}

	return jsonval;
}

int32_t sinsp_filter_check::parse_field_name(std::string_view str,
                                             bool alloc_state,
                                             bool needed_for_filtering) {
	int32_t max_fldlen = -1;
	uint32_t max_flags = 0;

	ASSERT(m_info != nullptr);
	ASSERT(m_info->m_fields != NULL);
	ASSERT(m_info->m_nfields != -1);

	m_field_id = 0xffffffff;

	for(int32_t j = 0; j != m_info->m_nfields; ++j) {
		auto& fld = m_info->m_fields[j];
		int32_t fldlen = (int32_t)fld.m_name.size();
		if(fldlen <= max_fldlen) {
			continue;
		}

		/* Here we are searching for the longest match */
		if(str.compare(0, fldlen, fld.m_name) == 0) {
			/* we found some info about the required field, we save it in this way
			 * we don't have to loop again through the fields.
			 */
			m_field_id = j;
			m_field = &fld;
			max_fldlen = fldlen;
			max_flags = fld.m_flags;
		}
	}

	if(!needed_for_filtering) {
		if(max_flags & EPF_FILTER_ONLY) {
			throw sinsp_exception(std::string(str) +
			                      " is filter only and cannot be used as a display field");
		}
	}

	return max_fldlen;
}

void sinsp_filter_check::invalidate_resolved() {
	m_rhs_path = rhs_path::unresolved;
	m_fast_cmp = fast_cmp::unresolved;
	m_cmp_fn = nullptr;
	m_lhs_info = nullptr;
}

void sinsp_filter_check::add_filter_value(const char* str, uint32_t len, uint32_t i) {
	// A resolved shape holds the right-hand side it was resolved against.
	invalidate_resolved();

	if(has_filtercheck_value()) {
		throw sinsp_exception("can't add const field value: field '" +
		                      std::string(get_transformed_field_info()->m_name) +
		                      "' already has another field '" +
		                      m_rhs_filter_check->get_transformed_field_info()->m_name +
		                      "' as right-hand side value");
	}

	// create storage for the value at the given index, if not present
	while(i >= m_val_storages.size()) {
		m_val_storages.push_back(std::vector<uint8_t>(s_min_filter_value_buf_size));
	}

	// attempt parsing the value -- in case errors are found, it may be
	// that they are due to the underlying storage buffer for the value being
	// too short in size, so we retry by resizing it up until a certain max
	// size beyond which we just give up and propagate the errors thrown
	size_t parsed_len = 0;
	while(true) {
		try {
			parsed_len =
			        parse_filter_value(str, len, &(m_val_storages[i][0]), m_val_storages[i].size());
		} catch(sinsp_exception& e) {
			if(m_val_storages[i].size() >= s_max_filter_value_buf_size) {
				throw e;
			}
			m_val_storages[i].resize(m_val_storages[i].size() * 2);
			continue;
		}
		break;
	}

	// store the new value in the state
	filter_value_t item(&(m_val_storages[i][0]), parsed_len);
	m_vals.resize(i + 1);
	m_vals[i] = item;

	// populate operator-specific optimizations
	if(m_cmp.op == CO_IN || m_cmp.op == CO_INTERSECTS) {
		// If the operator is IN or INTERSECTS, populate the map search
		ensure_unique_ptr_allocated(m_val_storages_members);
		m_val_storages_members->insert(item);

		if(parsed_len < m_val_storages_min_size) {
			m_val_storages_min_size = parsed_len;
		}

		if(parsed_len > m_val_storages_max_size) {
			m_val_storages_max_size = parsed_len;
		}
	} else if(m_cmp.mod != CMPOP_MOD_NONE && (m_cmp.op == CO_EQ || m_cmp.op == CO_NE)) {
		// equality-based ops with a modifier use hash-set lookup:
		//   "== anyof (...)" → set membership in matches_any_rhs
		//   "!= allof (...)" → set non-membership in matches_all_rhs
		ensure_unique_ptr_allocated(m_val_storages_members);
		m_val_storages_members->insert(item);
	} else if(m_cmp.op == CO_PMATCH) {
		// If the operator is CO_PMATCH, also add the value to the paths set.
		ensure_unique_ptr_allocated(m_val_storages_paths);
		m_val_storages_paths->add_search_path(item);
	} else if(m_cmp.op == CO_REGEX) {
		auto re = std::make_unique<re2::RE2>(
		        re2::StringPiece(reinterpret_cast<const char*>(item.first), item.second),
		        re2::RE2::POSIX);
		if(scap_unlikely(!re->ok())) {
			throw sinsp_exception("invalid regex pattern: " + re->error());
		}
		m_val_regexes.push_back(std::move(re));
	}
}

void sinsp_filter_check::add_filter_value(std::unique_ptr<sinsp_filter_check> rhs_chk) {
	// A right-hand side that is a field resolves to the general path; one resolved before it was
	// added would not know that.
	invalidate_resolved();

	if(!get_filter_values().empty()) {
		throw sinsp_exception(
		        "can't add '" + std::string(rhs_chk->get_transformed_field_info()->m_name) +
		        "' as field value: field '" + std::string(get_transformed_field_info()->m_name) +
		        "' is already compared with other const values");
	}

	if(has_filtercheck_value()) {
		throw sinsp_exception(
		        "can't add '" + std::string(rhs_chk->get_transformed_field_info()->m_name) +
		        "' as field value: field '" + std::string(get_transformed_field_info()->m_name) +
		        "' is already compared with right-hand side field '" +
		        std::string(m_rhs_filter_check->get_transformed_field_info()->m_name) + "'");
	}

	if(m_cmp.op == CO_PMATCH || m_cmp.op == CO_REGEX) {
		throw sinsp_exception("operator '" + std::to_string(m_cmp.op) +
		                      "' doesn't support right-hand side fields");
	}

	if(get_transformed_field_info()->m_type == PT_IPNET ||
	   get_transformed_field_info()->m_type == PT_IPV4NET ||
	   get_transformed_field_info()->m_type == PT_IPV6NET) {
		throw sinsp_exception("field type 'IPNET' doesn't support right-hand side fields");
	}

	// For each filter check we need to answer 2 questions:
	// 1. Which filter checks cannot have a rhs filter check?
	// 2. Which filter checks cannot be used as a rhs filter check?
	//
	// There are the involved filter checks:
	//
	// 1. It has a custom comparison logic (no base `compare_nocache`) so we cannot use a rhs filter
	// check with this.
	// 2. It cannot be used as a rhs filter check because doesn't provide the extraction phase.
	// "fd.ip"
	//
	// 1. It has a custom comparison logic (no base `compare_nocache`) so we cannot use a rhs filter
	// check with this.
	// 2. It cannot be used as a rhs filter check because doesn't provide the extraction phase.
	// "fd.net"
	//
	// 1. It requires a netmask as a rhs value, we don't have filter checks that return a netmask in
	// the extraction phase
	// 2. It cannot be used as a rhs value filter check for other `PT_IPNET` filter checks, becuase
	// they expect a netmask while it returns an address "fd.cnet" "fd.snet" "fd.lnet" "fd.rnet"
	//
	// 1. It has a custom comparison logic (no base `compare_nocache`) so we cannot use a rhs filter
	// check with this.
	// 2. It is a PT_DYN we don't know which is the effective type value.
	// "evt.rawarg"
	//
	// 1. It has a custom comparison logic (no base `compare_nocache`) so we cannot use a rhs filter
	// check with this.
	// 2. It has no real sense to be used as a rhs (we can do if want, let's see)
	// "evt.around"
	//
	// 1. It has a custom comparison logic (no base `compare_nocache`) so we cannot use a rhs filter
	// check with this.
	// 2. It cannot be used as a rhs filter check because doesn't provide the extraction phase.
	// "fd.port"
	//
	// 1. It has a custom comparison logic (no base `compare_nocache`) so we cannot use a rhs filter
	// check with this.
	// 2. It cannot be used as a rhs filter check because doesn't provide the extraction phase.
	// "fd.proto"
	//
	// 1. It has a custom comparison logic (no base `compare_nocache`) so we cannot use a rhs filter
	// check with this.
	// 2. OK! (but not supported for simplicity)
	// "proc.apid"
	// "proc.aname"
	// "proc.aexe"
	// "proc.aexepath"
	// "proc.acmdline"
	// "proc.aenv"
	//
	// 1. It has a custom comparison logic (no base `compare_nocache`) so we cannot use a rhs filter
	// check with this.
	// 2. OK! (but not supported for simplicity)
	// "fd.cip.name"
	// "fd.sip.name"
	// "fd.lip.name"
	// "fd.rip.name"

	if(!get_transformed_field_info()->is_rhs_field_supported()) {
		throw sinsp_exception("field '" + std::string(get_transformed_field_info()->m_name) +
		                      "' doesn't support right-hand side fields");
	}

	if(!rhs_chk->get_transformed_field_info()->is_rhs_field_supported()) {
		throw sinsp_exception("field '" +
		                      std::string(rhs_chk->get_transformed_field_info()->m_name) +
		                      "' can't be used as a right-hand side field");
	}

	m_rhs_filter_check = std::move(rhs_chk);

	check_rhs_field_type_consistency();
}

size_t sinsp_filter_check::parse_filter_value(const char* str,
                                              uint32_t len,
                                              uint8_t* storage,
                                              uint32_t storage_len) {
	size_t parsed_len;

	// byte buffer, no parsing needed
	if(get_transformed_field_info()->m_type == PT_BYTEBUF) {
		if(len >= storage_len) {
			throw sinsp_exception("filter parameter too long (byte buf)");
		}
		memcpy(storage, str, len);
		return len;
	} else {
		parsed_len =
		        sinsp_filter_value_parser::string_to_rawval(str,
		                                                    len,
		                                                    storage,
		                                                    storage_len,
		                                                    get_transformed_field_info()->m_type);
	}

	return parsed_len;
}

void sinsp_filter_check::resolve_rhs_path(comparator cmp) {
	m_rhs_path_for = cmp;
	if(cmp.op == CO_EXISTS) {
		// note: sinsp_filter_check_*::compare already discard NULL values
		m_rhs_path = rhs_path::exists;
	} else if(get_transformed_field_info()->is_list()) {
		m_rhs_path = rhs_path::list;
	} else if(cmp.mod != CMPOP_MOD_NONE) {
		m_rhs_path = rhs_path::modifier;
	} else {
		m_rhs_path = rhs_path::single;
	}
}
bool sinsp_filter_check::no_single_value(const std::vector<extract_value_t>& values) {
	if(values.empty()) {
		return false;
	}
	ASSERT(false);
	throw sinsp_exception("non-list filter '" + std::string(m_info->m_fields[m_field_id].m_name) +
	                      "' expected to extract a single value, but " +
	                      std::to_string(values.size()) + " were found");
}
bool sinsp_filter_check::compare_rhs_multi(comparator cmp,
                                           ppm_param_type type,
                                           const std::vector<extract_value_t>& values) {
	if(m_rhs_path == rhs_path::exists) {
		return true;
	}
	if(m_rhs_path == rhs_path::list) {
		// NOTE: using m_val_storages_members.find(item) relies on memcmp to
		// compare filter_value_t values, and not the base-level flt_compare.
		// This has two main consequences. First, this only works for equality
		// comparison, which luckily is what we want for 'in' and 'intersects'.
		// Second, the comparison happens between the value parsed data, which
		// means it may not work for all the supported data types, since
		// flt_compare uses some additional logic for certain data types (e.g. ipv6).
		// None of the libsinsp internal filterchecks use list type fields for now.
		//
		// todo(jasondellaluce): refactor filter_value_t to actually use flt_compare instead of
		// memcmp.
		switch(type) {
		case PT_CHARBUF:
		case PT_UINT64:
		case PT_RELTIME:
		case PT_ABSTIME:
		case PT_BOOL:
		case PT_IPADDR:
		case PT_IPNET:
			break;
		default:
			throw sinsp_exception("list filters are not supported for type " +
			                      std::string(param_type_to_string(type)));
		}
		filter_value_t item(NULL, 0);
		switch(cmp.op) {
		case CO_EXISTS:
			// note: sinsp_filter_check_*::compare already discard NULL values
			return true;
		case CO_IN:
			for(const auto& it : values) {
				item.first = it.ptr;
				item.second = it.len;

				// note: PT_IPNET would not work with simple memcmp comparison
				// todo(jasondellaluce): refactor filter_value_t to actually use flt_compare instead
				// of memcmp.
				if(type == PT_IPNET) {
					bool found = false;
					for(const auto& m : m_vals) {
						if(::flt_compare(CO_EQ, type, item.first, m.first, item.second, m.second)) {
							found = true;
							break;
						}
					}
					if(!found) {
						return false;
					}
				} else {
					ensure_unique_ptr_allocated(m_val_storages_members);
					if(it.len < m_val_storages_min_size || it.len > m_val_storages_max_size ||
					   m_val_storages_members->find(item) == m_val_storages_members->end()) {
						return false;
					}
				}
			}
			return true;
		case CO_INTERSECTS:
			for(const auto& it : values) {
				item.first = it.ptr;
				item.second = it.len;

				// note: PT_IPNET would not work with simple memcmp comparison
				// todo(jasondellaluce): refactor filter_value_t to actually use flt_compare instead
				// of memcmp.
				if(type == PT_IPNET) {
					for(const auto& m : m_vals) {
						if(::flt_compare(CO_EQ, type, item.first, m.first, item.second, m.second)) {
							return true;
						}
					}
				} else {
					ensure_unique_ptr_allocated(m_val_storages_members);
					if(it.len >= m_val_storages_min_size && it.len <= m_val_storages_max_size &&
					   m_val_storages_members->find(item) != m_val_storages_members->end()) {
						return true;
					}
				}
			}
			return false;
		default:
			throw sinsp_exception("list filter '" +
			                      std::string(m_info->m_fields[m_field_id].m_name) +
			                      "' only supports operators 'exists', 'in' and 'intersects'");
		}
	}

	ASSERT(m_rhs_path == rhs_path::modifier);
	if(values.size() > 1) {
		ASSERT(false);
		throw sinsp_exception("non-list filter '" +
		                      std::string(m_info->m_fields[m_field_id].m_name) +
		                      "' expected to extract a single value, but " +
		                      std::to_string(values.size()) + " were found");
	}
	if(values.empty()) {
		return false;
	}
	return compare_rhs_with_mod(cmp, type, values);
}

inline filter_value_t sinsp_filter_check::craft_filter_value(const ppm_param_type type,
                                                             const void* value,
                                                             uint32_t len,
                                                             const cmpop op) {
	// For raw strings, the length may not be set. So we do a strlen to find it.
	switch(type) {
	case PT_CHARBUF:
	case PT_FSPATH:
	case PT_FSRELPATH:
		// set len if missing
		if(len == 0) {
			len = strlen((const char*)value);
		}

		// don't count terminator chars
		while(len > 0 && ((const char*)value)[len - 1] == '\0') {
			len--;
		}
		break;
	default:
		break;
	}

	// Only values supplied to regex require sanitization.
	if(op != CO_REGEX) {
		return filter_value_t{(uint8_t*)value, len};
	}

	const std::string_view str_to_sanitize{static_cast<const char*>(value), len};
	auto sanitized_str = utf8::sanitize_with_lazy_storage(str_to_sanitize, m_sanitized_str_storage);
	auto ptr = reinterpret_cast<unsigned char*>(const_cast<char*>(sanitized_str.data()));
	auto size = static_cast<uint32_t>(sanitized_str.size());
	return filter_value_t{ptr, size};
}

// Certain types only support equality-based comparison in flt_compare.
static bool flt_type_is_eq_only(ppm_param_type type) {
	switch(type) {
	case PT_IPV4NET:
	case PT_IPV6NET:
	case PT_IPNET:
	case PT_SOCKADDR:
	case PT_SOCKTUPLE:
	case PT_FDLIST:
	case PT_SIGSET:
		return true;
	default:
		return false;
	}
}

bool sinsp_filter_check::matches_rhs_regex(const filter_value_t& item,
                                           const uint16_t regex_idx) const {
	if(m_val_regexes.empty() || regex_idx >= m_val_regexes.size()) {
		ASSERT(false);
		return false;
	}

	const auto& regex = m_val_regexes[regex_idx];
	if(!regex) {
		ASSERT(false);
		return false;
	}

	const re2::StringPiece text(reinterpret_cast<const char*>(item.first), item.second);
	return regex->Match(text, 0, item.second, re2::RE2::Anchor::ANCHOR_BOTH, nullptr, 0);
}

// The operator, applied to values already widened to 64 bits. Both sides of a check's comparison
// are fixed by the filter, so this is all that is left of flt_compare's two switches.
static inline bool fast_compare_s64(cmpop op, int64_t lhs, int64_t rhs) {
	switch(op) {
	case CO_EQ:
		return lhs == rhs;
	case CO_NE:
		return lhs != rhs;
	case CO_LT:
		return lhs < rhs;
	case CO_LE:
		return lhs <= rhs;
	case CO_GT:
		return lhs > rhs;
	case CO_GE:
		return lhs >= rhs;
	default:
		// resolve_fast_cmp_kind gives an integer a shape only for the six operators above.
		ASSERT(false);
		return false;
	}
}

static inline bool fast_compare_u64(cmpop op, uint64_t lhs, uint64_t rhs) {
	switch(op) {
	case CO_EQ:
		return lhs == rhs;
	case CO_NE:
		return lhs != rhs;
	case CO_LT:
		return lhs < rhs;
	case CO_LE:
		return lhs <= rhs;
	case CO_GT:
		return lhs > rhs;
	case CO_GE:
		return lhs >= rhs;
	default:
		// resolve_fast_cmp_kind gives an integer a shape only for the six operators above.
		ASSERT(false);
		return false;
	}
}

void sinsp_filter_check::resolve_fast_cmp_kind(comparator cmp, ppm_param_type type) {
	m_fast_cmp_for = cmp;
	m_fast_cmp_type = type;
	m_fast_cmp = fast_cmp::none;

	// A right-hand side that is a FIELD is re-extracted into m_vals on every event (see
	// populate_filter_values_with_rhs_extracted_values), so nothing about it may be cached.
	if(has_filtercheck_value()) {
		return;
	}

	// One right-hand value, no modifier, and an operator that is an ordering, an equality, or one
	// of the three substring tests. Which of those a type admits is decided per family below.
	if(m_vals.size() != 1 || cmp.mod != CMPOP_MOD_NONE) {
		return;
	}
	switch(cmp.op) {
	case CO_EQ:
	case CO_NE:
	case CO_LT:
	case CO_LE:
	case CO_GT:
	case CO_GE:
	case CO_STARTSWITH:
	case CO_CONTAINS:
	case CO_ENDSWITH:
		break;
	default:
		return;
	}

	// Strings: the two equalities and the three substring tests, with the right-hand length (which
	// startswith and endswith need) measured once. The orderings stay general. The path types are
	// strings to flt_compare too -- all three reach flt_compare_string.
	if(type == PT_CHARBUF || type == PT_FSPATH || type == PT_FSRELPATH) {
		if(filter_value_p() == nullptr) {
			return;
		}
		m_fast_rhs_len = strlen((const char*)filter_value_p());
		switch(cmp.op) {
		case CO_EQ:
			m_fast_cmp = fast_cmp::str_eq;
			return;
		case CO_NE:
			m_fast_cmp = fast_cmp::str_ne;
			return;
		case CO_STARTSWITH:
			m_fast_cmp = fast_cmp::str_startswith;
			return;
		case CO_CONTAINS:
			m_fast_cmp = fast_cmp::str_contains;
			return;
		case CO_ENDSWITH:
			m_fast_cmp = fast_cmp::str_endswith;
			return;
		default:
			return;
		}
	}

	// Addresses and networks. Only equality and inequality reach here: `in` and `intersects` are
	// handled as set membership above, and nothing else is comparable for these types.
	//
	// Which of the four shapes this is comes from the type when the type names a family, and from
	// the width of the parsed right-hand side when it does not. The distinction matters twice: a
	// concrete type must not be talked out of its family by a right-hand side of the other one:
	// `fd.ip = 1.2.3.4` against an IPv6 socket is false, not a comparison of the first four bytes.
	if(type == PT_IPADDR || type == PT_IPNET || type == PT_IPV4ADDR || type == PT_IPV6ADDR ||
	   type == PT_IPV4NET || type == PT_IPV6NET) {
		if((cmp.op != CO_EQ && cmp.op != CO_NE) || filter_value_p() == nullptr) {
			return;
		}
		const auto rhs_len = filter_value_len();
		const bool v4_addr =
		        (type == PT_IPV4ADDR) || (type == PT_IPADDR && rhs_len == sizeof(struct in_addr));
		const bool v6_addr =
		        (type == PT_IPV6ADDR) || (type == PT_IPADDR && rhs_len == sizeof(ipv6addr));
		const bool v4_net =
		        (type == PT_IPV4NET) || (type == PT_IPNET && rhs_len == sizeof(ipv4net));
		if(v4_addr && rhs_len == sizeof(struct in_addr)) {
			uint32_t addr;
			memcpy(&addr, filter_value_p(), sizeof(addr));
			m_fast_rhs_u64 = addr;
			m_fast_cmp = fast_cmp::ip4;
		} else if(v6_addr && rhs_len == sizeof(ipv6addr)) {
			memcpy(m_fast_ip6, filter_value_p(), sizeof(m_fast_ip6));
			m_fast_cmp = fast_cmp::ip6;
		} else if(v4_net && rhs_len == sizeof(ipv4net)) {
			ipv4net net;
			memcpy(&net, filter_value_p(), sizeof(net));
			m_fast_mask4 = net.m_netmask;
			// flt_compare_ipv4net masks the network by its own netmask on every event, though both
			// are constants; here it happens once.
			m_fast_rhs_u64 = net.m_ip & net.m_netmask;
			m_fast_cmp = fast_cmp::net4;
		}
		// Anything else keeps the general path: a right-hand side of the other family (which
		// flt_compare answers from its width alone), and IPv6 networks, whose tail-bit handling in
		// ipv6net::in_cidr is not worth duplicating for the gain.
		return;
	}

	// A boolean is compared as a widened word, but only for equality: flt_compare_bool refuses an
	// ordering, and a fast path that answered one would be a different filter language.
	if(type == PT_BOOL && cmp.op != CO_EQ && cmp.op != CO_NE) {
		return;
	}

	// From here on only the orderings and the equalities have a shape. A substring test on a number
	// is refused when the filter is compiled; one that gets here anyway goes to flt_compare, which
	// throws, rather than being answered as some other operator.
	if(cmp.op == CO_STARTSWITH || cmp.op == CO_CONTAINS || cmp.op == CO_ENDSWITH) {
		return;
	}

	// The integer types, by the width flt_compare would have cast them through. The stored
	// right-hand side is read at that same width here, once.
	fast_cmp kind = fast_cmp::none;
	size_t width = 0;
	bool is_signed = false;
	switch(type) {
	case PT_INT8:
		kind = fast_cmp::s8;
		width = 1;
		is_signed = true;
		break;
	case PT_INT16:
		kind = fast_cmp::s16;
		width = 2;
		is_signed = true;
		break;
	case PT_INT32:
		kind = fast_cmp::s32;
		width = 4;
		is_signed = true;
		break;
	case PT_INT64:
	case PT_FD:
	case PT_PID:
	case PT_ERRNO:
		kind = fast_cmp::s64;
		width = 8;
		is_signed = true;
		break;
	case PT_FLAGS8:
	case PT_ENUMFLAGS8:
	case PT_UINT8:
	case PT_SIGTYPE:
		kind = fast_cmp::u8;
		width = 1;
		break;
	case PT_FLAGS16:
	case PT_ENUMFLAGS16:
	case PT_UINT16:
	case PT_PORT:
	case PT_SYSCALLID:
		kind = fast_cmp::u16;
		width = 2;
		break;
	case PT_FLAGS32:
	case PT_ENUMFLAGS32:
	case PT_UINT32:
	case PT_MODE:
	case PT_UID:
	case PT_GID:
	case PT_BOOL:
		kind = fast_cmp::u32;
		width = 4;
		break;
	case PT_UINT64:
	case PT_RELTIME:
	case PT_ABSTIME:
		kind = fast_cmp::u64;
		width = 8;
		break;
	default:
		return;
	}
	if(filter_value_p() == nullptr || filter_value_len() != width) {
		return;
	}

	// Read it at the width it was stored at and let the integer conversion widen it, which
	// is what flt_cast does. Copying `width` bytes into a uint64_t instead would put them at
	// the low-addressed end, which is the HIGH half on a big-endian target: an s390x `user.uid
	// = 1000` would compare against 1000 << 32. Sign extension comes from the conversion too.
	if(is_signed) {
		switch(width) {
		case 1:
			m_fast_rhs_s64 = rawval_cast<int8_t>(filter_value_p());
			break;
		case 2:
			m_fast_rhs_s64 = rawval_cast<int16_t>(filter_value_p());
			break;
		case 4:
			m_fast_rhs_s64 = rawval_cast<int32_t>(filter_value_p());
			break;
		case 8:
			m_fast_rhs_s64 = rawval_cast<int64_t>(filter_value_p());
			break;
		default:
			return;
		}
	} else {
		switch(width) {
		case 1:
			m_fast_rhs_u64 = rawval_cast<uint8_t>(filter_value_p());
			break;
		case 2:
			m_fast_rhs_u64 = rawval_cast<uint16_t>(filter_value_p());
			break;
		case 4:
			m_fast_rhs_u64 = rawval_cast<uint32_t>(filter_value_p());
			break;
		case 8:
			m_fast_rhs_u64 = rawval_cast<uint64_t>(filter_value_p());
			break;
		default:
			return;
		}
	}
	m_fast_cmp = kind;
}

template<typename T>
int8_t sinsp_filter_check::resolved_cmp_signed(sinsp_filter_check* chk,
                                               comparator cmp,
                                               const void* val,
                                               uint32_t len) {
	// A value extracted at another width (evt.rawarg.* can do that) is not ours.
	if(len != sizeof(T)) {
		return -1;
	}
	T v;
	memcpy(&v, val, sizeof(v));
	return fast_compare_s64(cmp.op, v, chk->m_fast_rhs_s64) ? 1 : 0;
}

template<typename T>
int8_t sinsp_filter_check::resolved_cmp_unsigned(sinsp_filter_check* chk,
                                                 comparator cmp,
                                                 const void* val,
                                                 uint32_t len) {
	// A value extracted at another width (evt.rawarg.* can do that) is not ours.
	if(len != sizeof(T)) {
		return -1;
	}
	T v;
	memcpy(&v, val, sizeof(v));
	return fast_compare_u64(cmp.op, v, chk->m_fast_rhs_u64) ? 1 : 0;
}

int8_t sinsp_filter_check::resolved_cmp_str_eq(sinsp_filter_check* chk,
                                               comparator,
                                               const void* val,
                                               uint32_t) {
	return strcmp((const char*)val, (const char*)chk->filter_value_p()) == 0 ? 1 : 0;
}

int8_t sinsp_filter_check::resolved_cmp_str_ne(sinsp_filter_check* chk,
                                               comparator,
                                               const void* val,
                                               uint32_t) {
	return strcmp((const char*)val, (const char*)chk->filter_value_p()) != 0 ? 1 : 0;
}

int8_t sinsp_filter_check::resolved_cmp_str_startswith(sinsp_filter_check* chk,
                                                       comparator,
                                                       const void* val,
                                                       uint32_t) {
	return strncmp((const char*)val, (const char*)chk->filter_value_p(), chk->m_fast_rhs_len) == 0
	               ? 1
	               : 0;
}

int8_t sinsp_filter_check::resolved_cmp_str_contains(sinsp_filter_check* chk,
                                                     comparator,
                                                     const void* val,
                                                     uint32_t) {
	return strstr((const char*)val, (const char*)chk->filter_value_p()) != nullptr ? 1 : 0;
}

int8_t sinsp_filter_check::resolved_cmp_str_endswith(sinsp_filter_check* chk,
                                                     comparator,
                                                     const void* val,
                                                     uint32_t) {
	return sinsp_utils::endswith((const char*)val,
	                             (const char*)chk->filter_value_p(),
	                             strlen((const char*)val),
	                             chk->m_fast_rhs_len)
	               ? 1
	               : 0;
}

int8_t sinsp_filter_check::resolved_cmp_ip4(sinsp_filter_check* chk,
                                            comparator cmp,
                                            const void* val,
                                            uint32_t len) {
	if(len != sizeof(struct in_addr)) {
		return -1;
	}
	uint32_t addr;
	memcpy(&addr, val, sizeof(addr));
	return (addr == static_cast<uint32_t>(chk->m_fast_rhs_u64)) == (cmp.op == CO_EQ) ? 1 : 0;
}

int8_t sinsp_filter_check::resolved_cmp_net4(sinsp_filter_check* chk,
                                             comparator cmp,
                                             const void* val,
                                             uint32_t len) {
	if(len != sizeof(struct in_addr)) {
		return -1;
	}
	uint32_t addr;
	memcpy(&addr, val, sizeof(addr));
	// The network was masked by its own netmask when the shape was resolved, so an event pays one
	// AND and one compare.
	return ((addr & chk->m_fast_mask4) == static_cast<uint32_t>(chk->m_fast_rhs_u64)) ==
	                       (cmp.op == CO_EQ)
	               ? 1
	               : 0;
}

int8_t sinsp_filter_check::resolved_cmp_ip6(sinsp_filter_check* chk,
                                            comparator cmp,
                                            const void* val,
                                            uint32_t len) {
	if(len != sizeof(ipv6addr)) {
		return -1;
	}
	uint64_t addr[2];
	memcpy(addr, val, sizeof(addr));
	return (addr[0] == chk->m_fast_ip6[0] && addr[1] == chk->m_fast_ip6[1]) == (cmp.op == CO_EQ)
	               ? 1
	               : 0;
}

sinsp_filter_check::resolved_cmp_fn sinsp_filter_check::resolved_cmp_for(fast_cmp kind) {
	switch(kind) {
	case fast_cmp::s8:
		return &resolved_cmp_signed<int8_t>;
	case fast_cmp::s16:
		return &resolved_cmp_signed<int16_t>;
	case fast_cmp::s32:
		return &resolved_cmp_signed<int32_t>;
	case fast_cmp::s64:
		return &resolved_cmp_signed<int64_t>;
	case fast_cmp::u8:
		return &resolved_cmp_unsigned<uint8_t>;
	case fast_cmp::u16:
		return &resolved_cmp_unsigned<uint16_t>;
	case fast_cmp::u32:
		return &resolved_cmp_unsigned<uint32_t>;
	case fast_cmp::u64:
		return &resolved_cmp_unsigned<uint64_t>;
	case fast_cmp::str_eq:
		return &resolved_cmp_str_eq;
	case fast_cmp::str_ne:
		return &resolved_cmp_str_ne;
	case fast_cmp::str_startswith:
		return &resolved_cmp_str_startswith;
	case fast_cmp::str_contains:
		return &resolved_cmp_str_contains;
	case fast_cmp::str_endswith:
		return &resolved_cmp_str_endswith;
	case fast_cmp::ip4:
		return &resolved_cmp_ip4;
	case fast_cmp::net4:
		return &resolved_cmp_net4;
	case fast_cmp::ip6:
		return &resolved_cmp_ip6;
	default:
		// none, and unresolved: there is no shape to call.
		return nullptr;
	}
}

void sinsp_filter_check::resolve_fast_cmp(comparator cmp, ppm_param_type type) {
	resolve_fast_cmp_kind(cmp, type);
	m_cmp_fn = resolved_cmp_for(m_fast_cmp);
}

bool sinsp_filter_check::compare_rhs(comparator cmp,
                                     ppm_param_type type,
                                     const void* operand1,
                                     uint32_t op1_len) {
	switch(cmp.op) {
	case CO_EXISTS:
		return true;
	case CO_IN:
	case CO_PMATCH:
	case CO_INTERSECTS: {
		// Certain filterchecks can't be done as a set
		// membership test/group match. For these, just loop over the
		// values and see if any value is equal.
		if(flt_type_is_eq_only(type)) {
			for(uint16_t i = 0; i < m_vals.size(); i++) {
				if(::flt_compare(CO_EQ,
				                 type,
				                 operand1,
				                 filter_value_p(i),
				                 op1_len,
				                 filter_value_len(i))) {
					return true;
				}
			}
			return false;
		} else {
			const auto item = craft_filter_value(type, operand1, op1_len, cmp.op);

			if(cmp.op == CO_IN || cmp.op == CO_INTERSECTS) {
				// CO_INTERSECTS is really more interesting when a filtercheck can extract
				// multiple values, and you're comparing the set of extracted values
				// against the set of rhs values. sinsp_filter_checks only extract a
				// single value, so CO_INTERSECTS is really the same as CO_IN.
				ensure_unique_ptr_allocated(m_val_storages_members);
				if(item.second >= m_val_storages_min_size &&
				   item.second <= m_val_storages_max_size &&
				   m_val_storages_members->find(item) != m_val_storages_members->end()) {
					return true;
				}
			} else {
				ensure_unique_ptr_allocated(m_val_storages_paths);
				if(m_val_storages_paths->match(item)) {
					return true;
				}
			}

			return false;
		}
		return false;
	}
	case CO_REGEX:
		switch(type) {
		case PT_CHARBUF:
		case PT_FSPATH:
		case PT_FSRELPATH:
			return matches_rhs_regex(craft_filter_value(type, operand1, op1_len, cmp.op), 0);
		default:
			ASSERT(false);
			return false;
		};
	default:
		// The shape of this comparison never changes, and resolving it once turns flt_compare's two
		// switches and two casts into a load and a compare. A compiled check's operator and
		// modifier never change either, so the shape is resolved on the first event and trusted
		// afterwards -- except for the type, which evt.rawarg.* rewrites per event.
		if(m_fast_cmp == fast_cmp::unresolved || type != m_fast_cmp_type) {
			resolve_fast_cmp(cmp, type);
		}
		ASSERT(m_cmp_fn == nullptr ||
		       (cmp.op == m_fast_cmp_for.op && cmp.mod == m_fast_cmp_for.mod));
		if(m_cmp_fn != nullptr) {
			const int8_t res = m_cmp_fn(this, cmp, operand1, op1_len);
			if(res >= 0) {
				return res != 0;
			}
		}
		return (::flt_compare(cmp, type, operand1, filter_value_p(), op1_len, filter_value_len()));
	}
}

bool sinsp_filter_check::matches_rhs_elem(const filter_value_t& item,
                                          uint16_t i,
                                          comparator cmp,
                                          ppm_param_type type) {
	// Returns true if item matches RHS element i.
	if(cmp.op == CO_REGEX) {
		return matches_rhs_regex(item, i);
	}
	return ::flt_compare(cmp,
	                     type,
	                     item.first,
	                     filter_value_p(i),
	                     item.second,
	                     filter_value_len(i));
}

bool sinsp_filter_check::matches_one_rhs(const filter_value_t& item,
                                         uint16_t n_rhs,
                                         comparator cmp,
                                         ppm_param_type type) {
	ASSERT(n_rhs > 0);
	int num_matches = 0;
	for(uint16_t i = 0; i < n_rhs; i++) {
		if(!matches_rhs_elem(item, i, cmp, type)) {
			continue;
		}
		if(++num_matches > 1) {
			return false;
		}
	}
	return num_matches == 1;
}

bool sinsp_filter_check::matches_any_rhs(const filter_value_t& item,
                                         uint16_t n_rhs,
                                         comparator cmp,
                                         ppm_param_type type) {
	ASSERT(n_rhs > 0);
	// "== anyof (...)" can be interpreted as "is in set {...}".
	if(cmp.op == CO_EQ && m_val_storages_members) {
		return m_val_storages_members->find(item) != m_val_storages_members->end();
	}

	for(uint16_t i = 0; i < n_rhs; i++) {
		if(matches_rhs_elem(item, i, cmp, type)) {
			return true;
		}
	}
	return false;
}

bool sinsp_filter_check::matches_all_rhs(const filter_value_t& item,
                                         uint16_t n_rhs,
                                         comparator cmp,
                                         ppm_param_type type) {
	ASSERT(n_rhs > 0);
	// "!= allof (...)" can be interpreted as "not in set {...}".
	if(cmp.op == CO_NE && m_val_storages_members) {
		return m_val_storages_members->find(item) == m_val_storages_members->end();
	}

	for(uint16_t i = 0; i < n_rhs; i++) {
		if(!matches_rhs_elem(item, i, cmp, type)) {
			return false;
		}
	}
	return true;
}

bool sinsp_filter_check::compare_rhs_with_mod(comparator cmp,
                                              ppm_param_type type,
                                              const std::vector<extract_value_t>& values) {
	// Certain types only support equality-based comparison in flt_compare (e.g. network
	// and socket types); for all others the full operator is used. This mirrors the
	// special-casing in compare_rhs for CO_IN/CO_INTERSECTS with those types. CO_NE
	// is preserved so matches_all_rhs can apply its "v ∉ R" fast path, and CO_REGEX
	// is preserved because it has its own per-element path.
	if(flt_type_is_eq_only(type) && cmp.op != CO_EQ && cmp.op != CO_NE && cmp.op != CO_REGEX) {
		cmp.op = CO_EQ;
	}
	const uint16_t n_rhs = cmp.op == CO_REGEX ? static_cast<uint16_t>(m_val_regexes.size())
	                                          : static_cast<uint16_t>(m_vals.size());
	if(n_rhs == 0) {
		return false;
	}

	ASSERT(values.size() == 1);
	const auto& [value_ptr, value_len] = values[0];
	const auto filter_value = craft_filter_value(type, value_ptr, value_len, cmp.op);
	switch(cmp.mod) {
	case CMPOP_MOD_ONEOF:
		return matches_one_rhs(filter_value, n_rhs, cmp, type);
	case CMPOP_MOD_ANYOF:
		return matches_any_rhs(filter_value, n_rhs, cmp, type);
	case CMPOP_MOD_ALLOF:
		return matches_all_rhs(filter_value, n_rhs, cmp, type);
	default:
		ASSERT(false);
		throw sinsp_exception("unexpected modifier in compare_rhs_with_mod");
	}
}

bool sinsp_filter_check::extract_nocache(sinsp_evt* evt,
                                         std::vector<extract_value_t>& values,
                                         std::vector<extract_offset_t>* offsets) {
	extract_value_t val;
	val.ptr = extract_single(evt, &val.len);
	if(val.ptr == NULL) {
		values.clear();
		if(offsets) {
			offsets->clear();
		}
		return false;
	}
	// Same story as the cache's: the vector holds one value from the previous event, so overwrite
	// it instead of going through clear() and push_back()'s capacity check.
	if(values.size() == 1) {
		values[0] = val;
	} else {
		values.clear();
		values.push_back(val);
	}
	if(offsets) {
		offsets->clear();
		offsets->emplace_back(extract_offset_t{UINT32_MAX, UINT32_MAX});
	}
	return true;
}

uint8_t* sinsp_filter_check::extract_single(sinsp_evt* evt, uint32_t* len) {
	return NULL;
}

bool sinsp_filter_check::extract(sinsp_evt* evt, std::vector<extract_value_t>& values) {
	return extract_with_offsets(evt, values, nullptr);
}

bool sinsp_filter_check::extract_with_offsets(sinsp_evt* evt,
                                              std::vector<extract_value_t>& values,
                                              std::vector<extract_offset_t>& offsets) {
	return extract_with_offsets(evt, values, &offsets);
}

bool sinsp_filter_check::extract_with_offsets(sinsp_evt* evt,
                                              std::vector<extract_value_t>& values,
                                              std::vector<extract_offset_t>* offsets) {
	if(m_cache_metrics != NULL) {
		m_cache_metrics->m_num_extract++;
	}

	// no cache is installed, so just default to non-cached extraction
	if(!m_extract_cache) {
		// extract values and apply transformers on top of them
		return extract_nocache(evt, values, offsets) && apply_transformers(values);
	}

	// cache is not valid for this event, so we perform a non-cached extraction
	// and update it for the next time. We cache both failed and succeeded extractions
	if(!m_extract_cache->is_valid(evt)) {
		// The cached values are shallow copies: each filtercheck keeps owning what they point at
		// across extractions.
		auto res = extract_nocache(evt, values, offsets) && apply_transformers(values);
		m_extract_cache->update(evt, res, values);
		return res;
	}

	// cache hit, so copy the values, update the metrics, and return
	values = m_extract_cache->values();
	if(m_cache_metrics != NULL) {
		m_cache_metrics->m_num_extract_cache++;
	}
	return m_extract_cache->result();
}

bool sinsp_filter_check::compare(sinsp_evt* evt) {
	if(m_cache_metrics != NULL) {
		m_cache_metrics->m_num_compare++;
	}

	// no cache is installed, so just default to non-cached comparison
	if(!m_compare_cache) {
		return compare_nocache(evt);
	}

	// cache is not valid for this event, so we perform a non-cached comparison
	// and update it for the next time. We cache both failed and succeeded comparison
	if(!m_compare_cache->is_valid(evt)) {
		auto res = compare_nocache(evt);
		m_compare_cache->update(evt, res);
		return res;
	}

	// cache hit, so copy the values, update the metrics, and return
	if(m_cache_metrics != NULL) {
		m_cache_metrics->m_num_compare_cache++;
	}
	return m_compare_cache->result();
}

bool sinsp_filter_check::compare_nocache(sinsp_evt* evt) {
	if(!extract_in_place(evt)) {
		return false;
	}
	// Where they are stays put across the right-hand side's extraction below. They are in the cache
	// only after a hit, and a hit means the cache already holds this event, so a right-hand side
	// sharing it hits too and does not write it. (Event number 0 never hits, so it never gets here
	// pointing into the cache.)
	const auto* values = m_values_in_place;

	auto lhs_type = lhs_info()->m_type;
	if(has_filtercheck_value()) {
		check_rhs_field_type_consistency();

		m_rhs_filter_check->m_extracted_values.clear();
		if(!m_rhs_filter_check->extract(evt, m_rhs_filter_check->m_extracted_values)) {
			return false;
		}

		populate_filter_values_with_rhs_extracted_values(m_rhs_filter_check->m_extracted_values);
	}

	return compare_rhs(m_cmp, lhs_type, *values);
}

void sinsp_filter_check::add_transformer(filter_transformer_type trtype) {
	auto original_type = get_field_info();
	if(!original_type) {
		throw sinsp_exception("transformer added to non-initialized field info");
	}

	if(!original_type->is_transformer_supported()) {
		throw sinsp_exception("field '" + std::string(get_field_info()->m_name) +
		                      "' does not support transformers");
	}

	// lazily allocate copy of the field's info to add transformations on top of
	// note: we (legitimately) assume that the original type will
	// never change after filtercheck creation, so we create a copy
	// only once and on-demand
	ensure_unique_ptr_allocated(m_transformed_field, *original_type);

	// apply type transformation, both as a feasibility check and
	// as an information to be returned later on
	auto tr = sinsp_filter_transformer_factory::create_transformer(trtype);
	if(!tr->transform_type(m_transformed_field->m_type, m_transformed_field->m_flags)) {
		throw sinsp_exception("can't add field transformer: type '" +
		                      std::string(param_type_to_string(m_transformed_field->m_type)) +
		                      "' is not supported by '" + filter_transformer_type_str(trtype) +
		                      "' transformer applied on " +
		                      (m_transformed_field->is_list() ? "list " : "") + "field '" +
		                      std::string(get_field_info()->m_name) + "'");
	}

	// Both resolved shapes described the field as it was before this transformer: transform_type
	// above may have changed its type and its flags, list-ness included.
	invalidate_resolved();

	// add transformer to the back of the list, they will be applied at
	// runtime from least-recently-added to most-recently-added. This is also
	// the same order by which type trasformations are applied in the block above
	m_transformers.push_back(std::move(tr));

	check_rhs_field_type_consistency();
}

bool sinsp_filter_check::apply_transformers(std::vector<extract_value_t>& values) {
	// Most checks have none, and then there is nothing to look up either.
	if(m_transformers.empty()) {
		return true;
	}

	const filtercheck_field_info* field_info = get_field_info();
	auto field_type = field_info->m_type;
	auto field_flags = field_info->m_flags;
	for(auto& tr : m_transformers) {
		if(!tr->transform_values(values, field_type, field_flags)) {
			return false;
		}
	}
	return true;
}

void sinsp_filter_check::populate_filter_values_with_rhs_extracted_values(
        const std::vector<extract_value_t>& values) {
	// The storage of the extracted values from the rhs filter check should
	// be handled by the filter check itself during the extraction.

	// Clean the previous comparison.
	m_vals.clear();

	// These are needed for In/Intersects
	if(m_cmp.op == CO_IN || m_cmp.op == CO_INTERSECTS) {
		ensure_unique_ptr_allocated(m_val_storages_members);
		m_val_storages_members->clear();
		m_val_storages_min_size = (std::numeric_limits<uint32_t>::max)();
		m_val_storages_max_size = (std::numeric_limits<uint32_t>::min)();
	}

	for(const auto& v : values) {
		filter_value_t item(v.ptr, v.len);
		m_vals.push_back(item);

		if(m_cmp.op == CO_IN || m_cmp.op == CO_INTERSECTS) {
			m_val_storages_members->insert(std::move(item));
			if(v.len < m_val_storages_min_size) {
				m_val_storages_min_size = v.len;
			}

			if(v.len > m_val_storages_max_size) {
				m_val_storages_max_size = v.len;
			}
		}
	}
}

void sinsp_filter_check::check_rhs_field_type_consistency() const {
	if(!has_filtercheck_value()) {
		return;
	}

	auto lhs_type = get_transformed_field_info()->m_type;
	auto lhs_list = get_transformed_field_info()->is_list();

	auto rhs_list = m_rhs_filter_check->get_transformed_field_info()->is_list();
	auto rhs_type = m_rhs_filter_check->get_transformed_field_info()->m_type;

	if(!(lhs_type == rhs_type && lhs_list == rhs_list)) {
		throw sinsp_exception(
		        "field '" + std::string(get_transformed_field_info()->m_name) + "' has type '" +
		        std::string(param_type_to_string(lhs_type)) + (lhs_list ? " (list)" : "") +
		        "' while the right-hand side field '" +
		        std::string(m_rhs_filter_check->get_transformed_field_info()->m_name) +
		        "' has incompatible type '" + std::string(param_type_to_string(rhs_type)) +
		        (rhs_list ? " (list)" : "") + "'");
	}
}
