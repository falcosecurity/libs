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

#include <libsinsp/filter/parser.h>
#include <gtest/gtest.h>

using namespace std;
using namespace libsinsp::filter;
using namespace libsinsp::filter::ast;

static void test_equal_ast(const string& in, expr* ast) {
	parser parser(in);
	try {
		auto res = parser.parse();
		if(!res->is_equal(ast)) {
			FAIL() << "parsed ast is not equal to the expected one" << std::endl
			       << "    expected: " << in << std::endl
			       << "    actual: " << as_string(res.get());
		}
	} catch(runtime_error& e) {
		auto pos = parser.get_pos();
		FAIL() << "at " << pos.as_string() << ": " << e.what() << " -> " << in;
	}
};

static void do_test_accept(const std::string& in, ast::pos_info* out_pos = NULL) {
	parser parser(in);
	try {
		parser.parse();
	} catch(runtime_error& e) {
		auto pos = parser.get_pos();
		FAIL() << "at " << pos.as_string() << ": " << e.what() << " -> " << in;
	}
	if(out_pos) {
		*out_pos = parser.get_pos();
	}
}

// if out_pos is not set, this will also play with whitespace combinations
// to make sure the parser is resilient to line breaks, tabs, etc...
static void test_accept(const std::string in, ast::pos_info* out_pos = NULL) {
	do_test_accept(in, out_pos);
	if(out_pos) {
		return;
	}

	// add front and back spaces
	auto new_input = " " + in + " ";
	do_test_accept(new_input, out_pos);

	// change all spaces to line breaks
	std::replace(new_input.begin(), new_input.end(), ' ', '\n');
	do_test_accept(new_input, out_pos);

	// change all spaces to tabs
	std::replace(new_input.begin(), new_input.end(), '\n', '\t');
	do_test_accept(new_input, out_pos);
}

static void test_reject(const std::string in) {
	parser parser(in);
	EXPECT_ANY_THROW(parser.parse()) << "filter: " << in;
}

static void test_reject_msg(const std::string& in, const std::string& msg) {
	parser parser(in);
	try {
		auto res = parser.parse();
		(void)res;
		FAIL() << "expected parse failure: " << in;
	} catch(const std::runtime_error& e) {
		EXPECT_EQ(std::string(e.what()), msg) << "filter: " << in;
	}
}

// Regression test for the unbounded-recursion DoS in the filter parser.
// Each recursive parse_* function instantiates a depth_guard to cap recursion
// (default 100). The guard used to be created as an unnamed temporary, so it
// was destroyed at the end of its own statement and never enforced the limit,
// letting deeply nested expressions exhaust the stack and crash the process.
// A crafted input must now be rejected with a clean error instead of crashing.
TEST(parser, recursion_depth_limit) {
	// A deeply nested expression must be rejected with a clean error, not
	// crash the process via stack exhaustion.
	test_reject_msg(std::string(100000, '('), "exceeded max depth limit of 100");

	// Reasonably nested, valid expressions must still parse.
	test_accept("((((((((((a))))))))))");
}

TEST(pos_info, equality_assignments) {
	pos_info a;
	pos_info b(5, 1, 3);
	ASSERT_EQ(a.idx, 0);
	ASSERT_EQ(a.line, 1);
	ASSERT_EQ(a.col, 1);
	ASSERT_EQ(b.idx, 5);
	ASSERT_EQ(b.line, 1);
	ASSERT_EQ(b.col, 3);
	ASSERT_NE(a, b);

	a = b;
	ASSERT_EQ(a.idx, 5);
	ASSERT_EQ(a.line, 1);
	ASSERT_EQ(a.col, 3);
	ASSERT_EQ(a, b);
}

TEST(parser, supported_operators) {
	static vector<string> expected_all = {
	        "=",          "==",       "!=",        "<=",         ">=",     "<",     ">",
	        "exists",     "contains", "icontains", "bcontains",  "glob",   "iglob", "bstartswith",
	        "startswith", "endswith", "in",        "intersects", "pmatch", "regex"};
	static vector<string> expected_list_only = {"in", "intersects", "pmatch"};

	auto actual_all = parser::supported_operators();
	ASSERT_EQ(actual_all.size(), expected_all.size());
	for(auto& op : expected_all) {
		if(count(actual_all.begin(), actual_all.end(), op) != 1) {
			FAIL() << "expected support for operator: " << op;
		}
	}

	auto actual_list_only = parser::supported_operators(true);
	ASSERT_EQ(actual_list_only.size(), actual_list_only.size());
	for(auto& op : expected_list_only) {
		if(count(actual_list_only.begin(), actual_list_only.end(), op) != 1) {
			FAIL() << "expected support for list operator: " << op;
		}
	}
}

TEST(parser, supported_field_transformers) {
	std::string expected_val = "val";
	std::vector<std::string> expected =
	        {"tolower", "toupper", "b64", "basename", "len", "join", "concat", "getopt"};

	auto actual = parser::supported_field_transformers();
	ASSERT_EQ(actual.size(), expected.size());
	for(auto& op : expected) {
		if(count(actual.begin(), actual.end(), op) != 1) {
			FAIL() << "expected support for field transformer: " << op;
		}
	}

	actual = parser::supported_field_transformers(true);
	expected.insert(expected.begin(), expected_val);
	ASSERT_EQ(actual.size(), expected.size());
	for(auto& op : expected) {
		if(count(actual.begin(), actual.end(), op) != 1) {
			FAIL() << "expected support for field transformer: " << op;
		}
	}
}

TEST(parser, parse_transformer_with_arg) {
	parser parser(R"(getopt(proc.args, "nt:")[t] = value)");
	auto expr = parser.parse();
	ASSERT_NE(expr, nullptr);
	EXPECT_EQ(libsinsp::filter::ast::as_string(expr.get()), R"(getopt(proc.args,nt:)[t] = value)");
}

TEST(parser, parse_shared_field_arg_syntax) {
	parser field_parser(R"(evt.arg[0] = value)");
	auto field_expr = field_parser.parse();
	ASSERT_NE(field_expr, nullptr);
	EXPECT_EQ(libsinsp::filter::ast::as_string(field_expr.get()), R"(evt.arg[0] = value)");

	parser transformer_parser(R"(getopt(proc.args, "nt:")["t"] = value)");
	auto transformer_expr = transformer_parser.parse();
	ASSERT_NE(transformer_expr, nullptr);
	EXPECT_EQ(libsinsp::filter::ast::as_string(transformer_expr.get()),
	          R"(getopt(proc.args,nt:)[t] = value)");
}

TEST(parser, parse_shared_field_arg_types) {
	parser bare_field_parser(R"(evt.arg[key] = value)");
	auto bare_field_expr = bare_field_parser.parse();
	ASSERT_NE(bare_field_expr, nullptr);
	EXPECT_EQ(libsinsp::filter::ast::as_string(bare_field_expr.get()), R"(evt.arg[key] = value)");

	parser quoted_field_parser(R"(evt.arg["key with space"] = value)");
	auto quoted_field_expr = quoted_field_parser.parse();
	ASSERT_NE(quoted_field_expr, nullptr);
	EXPECT_EQ(libsinsp::filter::ast::as_string(quoted_field_expr.get()),
	          R"(evt.arg["key with space"] = value)");

	parser bare_transformer_parser(R"(getopt(proc.args, "nt:")[t] = value)");
	auto bare_transformer_expr = bare_transformer_parser.parse();
	ASSERT_NE(bare_transformer_expr, nullptr);
	EXPECT_EQ(libsinsp::filter::ast::as_string(bare_transformer_expr.get()),
	          R"(getopt(proc.args,nt:)[t] = value)");

	parser quoted_transformer_parser(R"(getopt(proc.args, "nt:")["t"] = value)");
	auto quoted_transformer_expr = quoted_transformer_parser.parse();
	ASSERT_NE(quoted_transformer_expr, nullptr);
	EXPECT_EQ(libsinsp::filter::ast::as_string(quoted_transformer_expr.get()),
	          R"(getopt(proc.args,nt:)[t] = value)");
}

TEST(parser, filtercheck_arg_optional) {
	parser no_arg_parser(R"(test.str = value)");
	auto no_arg = no_arg_parser.parse();
	auto* no_arg_check = dynamic_cast<binary_check_expr*>(no_arg.get());
	ASSERT_NE(no_arg_check, nullptr);
	auto* no_arg_field = dynamic_cast<field_expr*>(no_arg_check->left.get());
	ASSERT_NE(no_arg_field, nullptr);
	EXPECT_FALSE(no_arg_field->arg);

	parser empty_arg_parser(R"(test.str[""] = value)");
	auto empty_arg = empty_arg_parser.parse();
	auto* empty_arg_check = dynamic_cast<binary_check_expr*>(empty_arg.get());
	ASSERT_NE(empty_arg_check, nullptr);
	auto* empty_arg_field = dynamic_cast<field_expr*>(empty_arg_check->left.get());
	ASSERT_NE(empty_arg_field, nullptr);
	ASSERT_TRUE(empty_arg_field->arg);
	EXPECT_EQ(*empty_arg_field->arg, "");

	EXPECT_FALSE(no_arg->is_equal(empty_arg.get()));
}

TEST(parser, transformer_arg_optional) {
	parser no_arg_parser(R"(getopt(proc.args, "nt:") = value)");
	auto no_arg = no_arg_parser.parse();
	auto* no_arg_check = dynamic_cast<binary_check_expr*>(no_arg.get());
	ASSERT_NE(no_arg_check, nullptr);
	auto* no_arg_transformer = dynamic_cast<field_transformer_expr*>(no_arg_check->left.get());
	ASSERT_NE(no_arg_transformer, nullptr);
	EXPECT_FALSE(no_arg_transformer->arg);

	parser empty_arg_parser(R"(getopt(proc.args, "nt:")[""] = value)");
	auto empty_arg = empty_arg_parser.parse();
	auto* empty_arg_check = dynamic_cast<binary_check_expr*>(empty_arg.get());
	ASSERT_NE(empty_arg_check, nullptr);
	auto* empty_arg_transformer =
	        dynamic_cast<field_transformer_expr*>(empty_arg_check->left.get());
	ASSERT_NE(empty_arg_transformer, nullptr);
	ASSERT_TRUE(empty_arg_transformer->arg);
	EXPECT_EQ(*empty_arg_transformer->arg, "");

	EXPECT_FALSE(no_arg->is_equal(empty_arg.get()));
}

TEST(parser, parse_shared_field_arg_exceptions) {
	test_reject_msg(R"(evt.arg[] = value)",
	                "expected a valid field argument: a quoted string or a bare string");
	test_reject_msg(R"(evt.arg["x" = value)", "expected a ']' token");
	test_reject_msg(R"(getopt(proc.args, "nt:")[] = value)",
	                "expected a valid field argument: a quoted string or a bare string");
	test_reject_msg(R"(getopt(proc.args, "nt:")["t" = value)", "expected a ']' token");
}

// Based on and extended Falco's parser smoke tests:
// https://github.com/falcosecurity/falco/blob/204f9ff875be035e620ca1affdf374dd1c610a98/userspace/engine/lua/parser-smoke.sh#L41
TEST(parser, parse_smoke_test) {
	// good
	test_accept("  a");
	test_accept("(a)");
	test_accept("a and b");
	test_accept("a and b and c");
	test_accept("a and b and(c)");
	test_accept("(a)and(b)and(c)");
	test_accept("(a and b)");
	test_accept("a or b");
	test_accept("a or b or c");
	test_accept("a or b or(c)");
	test_accept("(a)or(b)or(c)");
	test_accept("(a or b)");
	test_accept("(a.a exists and b)");
	test_accept("(a.a exists) and (b)");
	test_accept("a.a exists and b");
	test_accept("a.a=1 or b.b=2 and c");
	test_accept("not (a)");
	test_accept("not(a)");
	test_accept("not (not (a))");
	test_accept("not (a.b=1)");
	test_accept("not (a.a exists)");
	test_accept("not a");
	test_accept("a.b = 1 and not a");
	test_accept("not not a");
	test_accept("(not not a)");
	test_accept("not not(a)");
	test_accept("not(not(a))");
	test_accept("not(a)and(not(b))");
	test_accept("not a.b=1");
	test_accept("not a.a exists");
	test_accept("a.b = bla");
	test_accept("a.b = 'bla'");
	test_accept("a.b = not");
	test_accept("a.b contains bla");
	test_accept("a.b icontains 'bla'");
	test_accept("a.g in (1, 'a', b)");
	test_accept("fd.name=*.log");
	test_accept("a.g in (1, 'a', b.c)");
	test_accept("a.b = a.a");
	test_accept("a and notb");
	test_accept("a or notb");
	test_accept("notz and a and b");
	test_accept("macro and not_macro");
	test_accept("macro and not not_macro");
	test_accept("macro and not(not_macro)");
	test_accept("((macro) and (not_macro))");
	test_accept("macro and and_macro");
	test_accept("((macro) and (and_macro))");
	test_accept("macro and or_macro");
	test_accept("((macro) and (or_macro))");

	// marked as bad in Falco smoke checks, but they should be good instead
	test_accept("evt.arg[0] contains /bin");
	test_accept("evt.arg[a] contains /bin");

	// bad
	test_reject("a andb");
	test_reject("aand b");
	test_reject("a and b and");
	test_reject("a and b or");
	test_reject("a and b not");
	test_reject("and a");
	test_reject("or a");
	test_reject("a or b and");
	test_reject("a or b or");
	test_reject("a or b not");
	test_reject("a not b and");
	test_reject("a not b or");
	test_reject("a not b not");
	test_reject("a orb");
	test_reject("aor b");
	test_reject("a and or b");
	test_reject("a andor b");
	test_reject("a not b");
	test_reject("a notb");
	test_reject("anot b");
	test_reject("a andnot b");
	test_reject("a andnotb");
	test_reject("(a)andnot(b)");
	test_reject("a ornot b");
	test_reject("a ornotb");
	test_reject("(a)ornot(b)");
	test_reject("evt.arg[] contains /bin");
	test_reject("a.b = b = 1");
	test_reject("(a.b = 1");
	test_reject("a.a invalidoperator xxx");
	test_reject("macro > 12");

	// marked as good in Falco smoke checks, but they should be bad instead
	test_reject("a.g in ( 1 ,, , b)");
	test_reject("#a and b; a and b");
	test_reject("#a and b; # ; ; a and b");
	test_reject("fd.name=/var/lo);g/httpd.log");
}

TEST(parser, parse_str) {
	ast::pos_info tmp_pos{};

	// valid bare strings
	test_accept("test.str = testval");
	test_accept("test.str = 0a!@#456:/\\.;!$%^&*[]{}|");

	// valid quoted strings
	test_accept("test.str = \"\"");
	test_accept("test.str = ''");
	test_accept("test.str = \"0a!@#456:/.; !$%^&*[]{}|\"");
	test_accept("test.str = \"test value\"");
	test_accept("test.str = 'test value'");

	// valid field args
	test_accept("test.str[0a!@#456:/\\.;!$%^&*(){}|] = testval");
	test_accept("test.str[aaaa1] = a");
	test_accept("test.str[1234] = a");
	test_accept("test.str[+0.25e+10] = a");
	test_accept("test.str[\"\"] = empty");
	test_accept("test.str['a aa'] = a");
	test_accept("test.str[\"test \\\"with\\\"escaping\"] = a");

	// valid string escaping
	test_accept("test.str = \"escape double quote \\\" \"");
	test_accept("test.str = \"escape double quote \\\" \"");
	test_accept("test.str = 'escape single quote \\' '");
	test_accept("test.str = 'multiple escape single quote \\' \\\\'");
	test_accept("test.str = \"foo\\\\\"");
	test_accept("test.str = 'foo\\\\'");
	test_accept("test.str = \"a\\\\\\\\\"");
	test_accept("test.str = \"a\\\\\\\"b\"");
	test_accept("test.str = 'mixed \"'");
	test_accept("test.str = \"mixed '\"");
	test_accept("test.str = \"bad escape \\ \" ", &tmp_pos);  // todo(jasondellaluce): reject this
	                                                          // case in the future

	// invalid bare strings
	test_reject("test.str = a,");
	test_reject("test.str = a=");
	test_reject("test.str = a('\")");

	// invalid quoted strings
	test_reject("test.str = '");
	test_reject("test.str = \"");
	test_reject("test.str = '\"");
	test_reject("test.str = \"'");

	// invalid string escaping
	test_reject("test.str = missing start quote");
	test_reject("test.str = 'missing end quote");
	test_reject("test.str = \"broken escape double quote\"\"");
	test_reject("test.str = 'broken escape single quote''");
	test_reject("test.str = \"mixed \\\'\"");
	test_reject("test.str = 'mixed \\\"'");
	test_reject("test.str = \"foo\\\"");
	test_reject("test.str = \"foo\\\\\\\"");

	// invalid field args
	test_reject("test.str[0a!@#456:/\\.;!$%^&*[]{}] = testval");
	test_reject("test.str[] = testval");
	test_reject("test.str[[] = testval");
	test_reject("test.str[]] = testval");
	test_reject("test.str['''] = a");
	test_reject("test.str[aaa\"] = a");
	test_reject("test.str[   test   ] = testval");
	test_reject("test.str[ = testval");
	test_reject("test.str] = testval");
}

TEST(parser, escaped_backslash_before_closing_quote) {
	auto check = [](const std::string& in, const std::string& expected) {
		auto ast = binary_check_expr::create(field_expr::create("test.str"),
		                                     "=",
		                                     value_expr::create(expected));
		test_equal_ast(in, ast.get());
	};
	check("test.str = \"foo\\\\\"", "foo\\");
	check("test.str = 'foo\\\\'", "foo\\");
	check("test.str = \"a\\\\\\\\\"", "a\\\\");
	check("test.str = \"a\\\\\\\"b\"", "a\\\"b");
}

TEST(parser, parse_numbers) {
	// valid numbers
	test_accept("test.num > 1000");
	test_accept("test.num < +1");
	test_accept("test.num >= -1");
	test_accept("test.num <= 0x12345");
	test_accept("test.num <= 0XaB00AB");
	test_accept("test.num > 1.2");
	test_accept("test.num < -1.2");
	test_accept("test.num > -0.1222e+10");

	// treat numbers as strings
	// (the operator does not restrict the scope to only numbers)
	test_accept("test.str = !0.1222e+10");
	test_accept("test.str = 0xAAA.1");
	test_accept("test.str = 0aaaaa");
	test_accept("test.str = a");

	// invalid numbers
	test_reject("test.num > !0.1222e+10");
	test_reject("test.num < 0xAAA.1");
	test_reject("test.num >= 0aaaaa");
	test_reject("test.num <= a");
}

TEST(parser, parse_lists) {
	// valid list
	test_accept("test.list in ()");
	test_accept("test.list in (a)");
	test_accept("test.list in ('single-quoted')");
	test_accept("test.list in (\"double-quoted\")");
	test_accept("test.list in (0a!@#456:/\\.;!$%^&*[]{}|)");
	test_accept("test.list in (0a!@#456:/\\.;!$%^&*[]{}|, value)");
	test_accept("test.list in (value, \"value\", 'value')");

	// valid list operators
	test_accept("test.list in (value)");
	test_accept("test.list intersects (value)");
	test_accept("test.list pmatch (value)");

	// invalid list
	test_reject("test.list in (");
	test_reject("test.list in )");
	test_reject("test.list in (value,)");
	test_reject("test.list in (value,,)");
	test_reject("test.list in (,)");
	test_reject("test.list in (,   ,)");

	// invalid list operators
	test_reject("test.list > (value)");
	test_reject("test.list = (value)");
	test_reject("test.list < (value)");
	test_reject("test.list startswith (value)");
	test_reject("test.list bstartswith (value)");
	test_reject("test.list contains (value)");
	test_reject("test.list icontains (value)");
}

TEST(parser, parse_operators) {
	// valid operators
	test_accept("test.op exists and macro");
	test_accept("test.op exists");
	test_accept("test.op = value");
	test_accept("test.op =value");
	test_accept("test.op == value");
	test_accept("test.op ==value");
	test_accept("test.op != value");
	test_accept("test.op !=value");
	test_accept("test.op glob value");
	test_accept("test.op iglob value");
	test_accept("test.op contains value");
	test_accept("test.op icontains value");
	test_accept("test.op bcontains 48545450");
	test_accept("test.op startswith value");
	test_accept("test.op bstartswith 12ab001fc5");
	test_accept("test.op endswith value");
	test_accept("test.op > 1");
	test_accept("test.op >1");
	test_accept("test.op < 1");
	test_accept("test.op <1");
	test_accept("test.op >= 1");
	test_accept("test.op >=1");
	test_accept("test.op <= 1");
	test_accept("test.op <=1");
	test_accept("test.op in ()");
	test_accept("test.op in()");
	test_accept("test.op intersects ()");
	test_accept("test.op intersects()");
	test_accept("test.op pmatch ()");
	test_accept("test.op pmatch()");

	// invalid operators
	test_accept("test.op existsand macro");
	test_reject("test.op ExIsTs");
	test_reject("test.op exists something");
	test_reject("test.op ===");
	test_reject("test.op === value");
	test_reject("test.op !==");
	test_reject("test.op !== value");
	test_reject("test.op startswithvalue");
	test_reject("test.op bstartswithvalue");
	test_reject("test.op endswithvalue");
	test_reject("test.op containsvalue");
	test_reject("test.op icontainsvalue");
	test_reject("test.op bcontainsvalue");
	test_reject("test.op globvalue");
	test_reject("test.op iglobvalue");
	test_reject("test.op >");
	test_reject("test.op <");
	test_reject("test.op >=");
	test_reject("test.op <=");
	test_reject("test.op in");
	test_reject("test.op intersects");
	test_reject("test.op pmatch");
}

TEST(parser, parse_transformers_left_hand) {
	// testing supported transformers
	test_accept("tolower(test.field) exists");
	test_accept("toupper(test.field) exists");
	test_accept("b64(test.field) exists");

	// testing that left-hand transformers work with supported operators
	test_accept("b64(test.field) exists");
	test_accept("b64(test.field) = value");
	test_accept("b64(test.field) == value");
	test_accept("b64(test.field) != value");
	test_accept("b64(test.field) glob value");

	// testing left-hand transformers in an expression
	test_accept("(b64(test.field) exists)");
	test_accept("b64(test.field) exists and b64(test.field) contains 'a'");
	test_accept("b64(test.field) exists or b64(test.field) contains 'a'");
	test_accept("not b64(test.field) exists or b64(test.field) contains 'a'");
	test_accept("b64(test.field) exists or not b64(test.field) contains 'a'");
	test_accept("b64(test.field) exists or (b64(test.field) contains 'a')");
	test_accept("not (b64(test.field) exists or b64(test.field) contains 'a')");

	// valid uses of left-hand transformers (mixed, nested, with spaces)
	test_accept("b64(toupper(test.field)) exists");
	test_accept("toupper(b64(test.field)) exists");
	test_accept("b64( test.field) exists");
	test_accept("b64(test.field ) exists");
	test_accept("b64(test.field)  exists");
	test_accept("b64(b64(test.field)) exists");
	test_accept("b64( b64(test.field)) exists");
	test_accept("b64(b64( test.field)) exists");
	test_accept("b64(b64(test.field )) exists");
	test_accept("b64(b64(test.field) ) exists");
	test_accept("b64(b64(test.field))  exists");

	// invalid use of "val" left-hand transformers (can't be used in left-hand fields)
	test_reject("val(test.field) exists");
	test_reject("val(val(test.field)) exists");
	test_reject("val(b64(test.field)) exists");
	test_reject("b64(val(test.field)) exists");

	// invalid uses of left-hand transformers
	test_reject("b64(test.field [1]) exists");
	test_reject("some_fake_transformer(test.field) exists");
	test_reject("some_fake_transformer (test.field) exists");
	test_reject("some.fake.transformer(test.field) exists");
	test_reject("b64 (test.field) exists");  // no space is allowed before '('
	test_reject("b64,(test.field) exists");
	test_reject("b64(testfield)) exists");
	test_reject("b64(test_field)) exists");
	test_reject("b64(b64)) exists");
	test_reject("b64\n(test.field) exists");
	test_reject("b64(test.field exists");
	test_reject("test.field) exists");
	test_reject("b64(b64(test.field exists");
	test_reject("b64(b64(test.field) exists");
	test_reject("b64(test.field)) exists");
	test_reject("(test.field) exists");
	test_reject("(test.field exists");
	test_reject("test.field) exists");
	test_reject("a(test.field) exists");
	test_reject("aaaa(test.field) exists");
	test_reject("a(b(test.field)) exists");
}

TEST(parser, parse_transformers_right_hand) {
	// note: using a field as right-hand without using any transformer
	// will end up making the parser read it as a bare string value, and not
	// as an actual field. This is something we can't catch or distinguish
	// at the grammar/parser level, so this syntax is legit. However, we should
	// consider emitting a warning at the compiler level (we can't error,
	// otherwise we may introduce very unpredictable breaking changes).
	test_accept("some.field = test.field");

	// testing supported transformers
	test_accept("some.field = val(test.field)");
	test_accept("some.field = tolower(test.field)");
	test_accept("some.field = toupper(test.field)");
	test_accept("some.field = b64(test.field)");

	// testing that transformers work with all operators
	test_accept("some.field = val(test.field)");
	test_accept("some.field = b64(test.field)");
	test_accept("some.field == val(test.field)");
	test_accept("some.field == b64(test.field)");
	test_accept("some.field != val(test.field)");
	test_accept("some.field != b64(test.field)");
	test_accept("some.field glob val(test.field)");
	test_accept("some.field glob b64(test.field)");
	test_accept("some.field iglob val(test.field)");
	test_accept("some.field iglob b64(test.field)");
	test_accept("some.field contains val(test.field)");
	test_accept("some.field contains b64(test.field)");
	test_accept("some.field icontains val(test.field)");
	test_accept("some.field icontains b64(test.field)");
	test_accept("some.field bcontains val(test.field)");
	test_accept("some.field bcontains b64(test.field)");
	test_accept("some.field startswith val(test.field)");
	test_accept("some.field startswith b64(test.field)");
	test_accept("some.field bstartswith val(test.field)");
	test_accept("some.field bstartswith b64(test.field)");
	test_accept("some.field endswith val(test.field)");
	test_accept("some.field endswith b64(test.field)");
	test_accept("some.field > val(test.field)");
	test_accept("some.field > b64(test.field)");
	test_accept("some.field < val(test.field)");
	test_accept("some.field < b64(test.field)");
	test_accept("some.field >= val(test.field)");
	test_accept("some.field >= b64(test.field)");
	test_accept("some.field <= val(test.field)");
	test_accept("some.field <= b64(test.field)");
	test_accept("some.field in val(test.field)");
	test_accept("some.field in b64(test.field)");
	test_accept("some.field intersects val(test.field)");
	test_accept("some.field intersects b64(test.field)");
	test_accept("some.field pmatch val(test.field)");
	test_accept("some.field pmatch b64(test.field)");

	// testing right-hand transformers in an expression
	test_accept("(some.field = b64(test.field))");
	test_accept("some.field = b64(test.field) and some.field contains b64(test.field)");
	test_accept("some.field = b64(test.field) or some.field contains b64(test.field)");
	test_accept("not some.field = b64(test.field) or some.field contains b64(test.field)");
	test_accept("some.field = b64(test.field) or not some.field contains b64(test.field)");
	test_accept("some.field = b64(test.field) or (some.field contains b64(test.field))");
	test_accept("not (some.field = b64(test.field) or some.field contains b64(test.field))");

	// valid uses of right-hand transformers (mixed, nested, with spaces)
	test_accept("some.field = b64(toupper(test.field))");
	test_accept("some.field = toupper(b64(test.field))");
	test_accept("some.field = b64( test.field)");
	test_accept("some.field = b64(test.field )");
	test_accept("some.field = b64(test.field)");
	test_accept("some.field = b64(b64(test.field))");
	test_accept("some.field = b64( b64(test.field))");
	test_accept("some.field = b64(b64( test.field))");
	test_accept("some.field = b64(b64(test.field ))");
	test_accept("some.field = b64(b64(test.field) )");

	// testing left-hand transformers together with right-hand transformers
	test_accept("tolower(some.field) = b64(test.field)");
	test_accept(
	        "tolower(some.field) = b64(test.field) or tolower(other.field) = "
	        "tolower(anoter.field)");

	// these are non-transformer use cases that are a bit ambiguous
	test_reject("some.field = b64and(some_macro)");
	test_reject("some.field = b64or(some_macro)");
	test_accept("some.field = b64 and(some_macro)");
	test_accept("some.field = b64 or(some_macro)");
	test_accept("some.field = 'some_fake_transformer(some_macro)'");
	test_accept("some.field = \"some_fake_transformer(some_macro)\"");

	// invalid uses of right-hand transformers
	test_reject("some.field = val(test.field [1])");
	test_reject("some.field = some_fake_transformer(test.field)");
	test_reject("some.field = some_fake_transformer (test.field)");
	test_reject("some.field = some.fake.transformer(test.field)");
	test_reject("some.field = val(val(test.field))");  // val cannot have nested transformers
	test_reject("some.field = val(toupper(test.field))");
	test_reject("some.field = b64(val(test.field))");  // val can't be nested
	test_reject("some.field = b64 (test.field)");      // no space is allowed before '('
	test_reject("some.field = b64,(test.field)");
	test_reject("some.field = (b64(test.field))");
	test_reject("some.field = (b64(test.field)");
	test_reject("some.field = (b64(test.field");
	test_reject("some.field = b64(test.field))");
	test_reject("some.field = b64(testfield))");
	test_reject("some.field = b64(test_field))");
	test_reject("some.field = b64(b64))");
	test_reject("some.field = ((b64(test.field)))");
	test_reject("some.field = b64\n(test.field)");
	test_reject("some.field = b64(test.field");
	test_reject("some.field = test.field)");
	test_reject("some.field = b64(b64(test.field");
	test_reject("some.field = b64(b64(test.field)");
	test_reject("some.field = b64(test.field))");
	test_reject("some.field = (test.field)");
	test_reject("some.field = (test.field");
	test_reject("some.field = test.field)");
	test_reject("some.field = a(test.field)");
	test_reject("some.field = aaaa(test.field)");
	test_reject("some.field = a(b(test.field))");
	// can't use transformer as list values
	test_reject("some.field in (b64(test.field))");
	test_reject("some.field in (a, b64(test.field))");
	test_reject("some.field in (a, b, b64(test.field))");
}

TEST(parser, parse_position_info) {
	ast::pos_info pos;

	test_accept("a and b", &pos);
	EXPECT_EQ(pos.idx, 7);
	EXPECT_EQ(pos.line, 1);
	EXPECT_EQ(pos.col, pos.idx + 1);
	test_accept("a and b    ", &pos);
	EXPECT_EQ(pos.idx, 11);
	EXPECT_EQ(pos.line, 1);
	EXPECT_EQ(pos.col, pos.idx + 1);
	test_accept("not b", &pos);
	EXPECT_EQ(pos.idx, 5);
	EXPECT_EQ(pos.line, 1);
	EXPECT_EQ(pos.col, pos.idx + 1);
	test_accept("not b    ", &pos);
	EXPECT_EQ(pos.idx, 9);
	EXPECT_EQ(pos.line, 1);
	EXPECT_EQ(pos.col, pos.idx + 1);
	test_accept("a    ", &pos);
	EXPECT_EQ(pos.idx, 5);
	EXPECT_EQ(pos.line, 1);
	EXPECT_EQ(pos.col, pos.idx + 1);
	test_accept("a \n and \n  b", &pos);
	EXPECT_EQ(pos.idx, 12);
	EXPECT_EQ(pos.line, 3);
	EXPECT_EQ(pos.col, 4);
	test_accept("a \n and \n not \n b", &pos);
	EXPECT_EQ(pos.idx, 17);
	EXPECT_EQ(pos.line, 4);
	EXPECT_EQ(pos.col, 3);
}

// complex test case with all supported node types
TEST(parser, expr_all_node_types) {
	std::vector<std::unique_ptr<expr>> and_children;
	and_children.push_back(unary_check_expr::create(field_expr::create("evt.name"), "exists"));
	and_children.push_back(binary_check_expr::create(field_expr::create("evt.type"),
	                                                 "in",
	                                                 list_expr::create({"a", "b"})));

	std::vector<std::unique_ptr<expr>> or_children;
	or_children.push_back(and_expr::create(and_children));
	or_children.push_back(binary_check_expr::create(field_expr::create("proc.name"),
	                                                "=",
	                                                value_expr::create("cat")));

	std::unique_ptr<expr> ast = or_expr::create(or_children);

	test_equal_ast("evt.name exists and evt.type in (a, b) or proc.name=cat", ast.get());
}

TEST(parser, expr_transformers) {
	std::vector<std::unique_ptr<expr>> and_children;
	and_children.push_back(unary_check_expr::create(
	        field_transformer_expr::create("b64", field_expr::create("evt.name")),
	        "exists"));
	and_children.push_back(binary_check_expr::create(
	        field_transformer_expr::create(
	                "tolower",
	                field_transformer_expr::create("toupper", field_expr::create("evt.type"))),
	        "in",
	        field_transformer_expr::create("val", field_expr::create("some.field"))));

	std::vector<std::unique_ptr<expr>> or_children;
	or_children.push_back(and_expr::create(and_children));
	or_children.push_back(binary_check_expr::create(
	        field_expr::create("proc.name"),
	        "=",
	        field_transformer_expr::create(
	                "b64",
	                field_transformer_expr::create("tolower", field_expr::create("some.field")))));

	std::unique_ptr<expr> ast = or_expr::create(or_children);

	test_equal_ast(
	        "b64(evt.name) exists and tolower(toupper(evt.type)) in val(some.field) or "
	        "proc.name=b64(tolower(some.field))",
	        ast.get());
}

// complex example with parenthesis
TEST(parser, expr_parenthesis) {
	std::vector<std::unique_ptr<expr>> and_children;
	and_children.push_back(unary_check_expr::create(field_expr::create("evt.name"), "exists"));
	and_children.push_back(binary_check_expr::create(field_expr::create("evt.type"),
	                                                 "in",
	                                                 list_expr::create({"a", "b"})));

	std::vector<std::unique_ptr<expr>> or_children;
	or_children.push_back(and_expr::create(and_children));
	or_children.push_back(binary_check_expr::create(field_expr::create("proc.name"),
	                                                "=",
	                                                value_expr::create("cat")));

	std::unique_ptr<expr> ast = or_expr::create(or_children);

	test_equal_ast("evt.name exists and evt.type in (a, b) or proc.name=cat", ast.get());
}

// stressing nested negation and identifiers
TEST(parser, expr_multi_negation) {
	std::vector<std::unique_ptr<expr>> and_children;
	and_children.push_back(unary_check_expr::create(field_expr::create("evt.name"), "exists"));
	and_children.push_back(binary_check_expr::create(field_expr::create("evt.type"),
	                                                 "in",
	                                                 list_expr::create({"a", "b"})));

	std::vector<std::unique_ptr<expr>> or_children;
	or_children.push_back(and_expr::create(and_children));
	or_children.push_back(binary_check_expr::create(field_expr::create("proc.name"),
	                                                "=",
	                                                value_expr::create("cat")));

	std::unique_ptr<expr> ast = or_expr::create(or_children);

	test_equal_ast("evt.name exists and evt.type in (a, b) or proc.name=cat", ast.get());

	ast = not_expr::create(not_expr::create(identifier_expr::create("not_macro")));

	test_equal_ast("not not not not not(not not(not not_macro))", ast.get());
}

struct pos_visitor : public expr_visitor {
public:
	void visit(and_expr* e) override { visit_logical_op("and", e->get_pos(), e->children); };

	virtual void visit(or_expr* e) override { visit_logical_op("or", e->get_pos(), e->children); }

	virtual void visit(not_expr* e) override {
		m_str += "not";
		add_pos(e->get_pos());

		e->child->accept(this);
	}

	virtual void visit(identifier_expr* e) override {
		m_str += "identifier";
		add_pos(e->get_pos());
	}

	virtual void visit(value_expr* e) override {
		m_str += "value";
		add_pos(e->get_pos());
	}

	virtual void visit(list_expr* e) override {
		m_str += "list";
		add_pos(e->get_pos());
	}

	virtual void visit(transformer_list_expr* e) override {
		m_str += "transformer_list";
		add_pos(e->get_pos());
	}

	virtual void visit(unary_check_expr* e) override {
		m_str += "unary";
		add_pos(e->get_pos());
		e->left->accept(this);
	}

	virtual void visit(binary_check_expr* e) override {
		m_str += "binary";
		add_pos(e->get_pos());
		e->left->accept(this);
		e->right->accept(this);
	}

	virtual void visit(field_expr* e) override {
		m_str += "field";
		add_pos(e->get_pos());
	}

	virtual void visit(field_transformer_expr* e) override {
		m_str += "transformer";
		add_pos(e->get_pos());
		for(auto& c : e->values) {
			c->accept(this);
		}
	}

	const std::string& as_string() { return m_str; };

private:
	void visit_logical_op(const char* op,
	                      const pos_info& pos,
	                      const std::vector<std::unique_ptr<expr>>& children) {
		m_str += op;
		add_pos(pos);

		for(auto& c : children) {
			c->accept(this);
		}
	}

	void add_pos(const pos_info& pos) {
		m_str += std::to_string(pos.idx) + " " + std::to_string(pos.line) + " " +
		         std::to_string(pos.col);
	}

	std::string m_str;
};

TEST(parser, position_unary_check) {
	parser parser("proc.name exists");
	auto expr = parser.parse();
	pos_visitor pv;
	expr->accept(&pv);
	EXPECT_STREQ(pv.as_string().c_str(), "unary0 1 1field0 1 1");
}

TEST(parser, position_binary_check) {
	parser parser("proc.name=nginx");
	auto expr = parser.parse();
	pos_visitor pv;
	expr->accept(&pv);
	EXPECT_STREQ(pv.as_string().c_str(), "binary0 1 1field0 1 1value10 1 11");
}

TEST(parser, position_binary_check_params) {
	parser parser("proc.aname[3]=nginx");
	auto expr = parser.parse();
	pos_visitor pv;
	expr->accept(&pv);
	EXPECT_STREQ(pv.as_string().c_str(), "binary0 1 1field0 1 1value14 1 15");
}

TEST(parser, position_binary_check_space_before) {
	parser parser("proc.name =nginx");
	auto expr = parser.parse();
	pos_visitor pv;
	expr->accept(&pv);
	EXPECT_STREQ(pv.as_string().c_str(), "binary0 1 1field0 1 1value11 1 12");
}

TEST(parser, position_binary_check_space_after) {
	parser parser("proc.name= nginx");
	auto expr = parser.parse();
	pos_visitor pv;
	expr->accept(&pv);
	EXPECT_STREQ(pv.as_string().c_str(), "binary0 1 1field0 1 1value11 1 12");
}

TEST(parser, position_binary_check_space_both) {
	parser parser("proc.name = nginx");
	auto expr = parser.parse();
	pos_visitor pv;
	expr->accept(&pv);
	EXPECT_STREQ(pv.as_string().c_str(), "binary0 1 1field0 1 1value12 1 13");
}

TEST(parser, position_binary_check_list) {
	parser parser("proc.name in (nginx, apache)");
	auto expr = parser.parse();
	pos_visitor pv;
	expr->accept(&pv);
	EXPECT_STREQ(pv.as_string().c_str(), "binary0 1 1field0 1 1list13 1 14");
}

TEST(parser, position_binary_check_list_space_after) {
	parser parser("proc.name in ( nginx, apache)");
	auto expr = parser.parse();
	pos_visitor pv;
	expr->accept(&pv);
	EXPECT_STREQ(pv.as_string().c_str(), "binary0 1 1field0 1 1list13 1 14");
}

TEST(parser, position_not) {
	parser parser("not proc.name=nginx");
	auto expr = parser.parse();
	pos_visitor pv;
	expr->accept(&pv);
	EXPECT_STREQ(pv.as_string().c_str(), "not0 1 1binary4 1 5field4 1 5value14 1 15");
}

TEST(parser, position_or) {
	parser parser("proc.name=nginx or proc.name=apache");
	auto expr = parser.parse();
	pos_visitor pv;
	expr->accept(&pv);
	EXPECT_STREQ(pv.as_string().c_str(),
	             "or0 1 1binary0 1 1field0 1 1value10 1 11binary19 1 20field19 1 20value29 1 30");
}

TEST(parser, position_or_parens) {
	parser parser("(proc.name=nginx or proc.name=apache)");
	auto expr = parser.parse();
	pos_visitor pv;
	expr->accept(&pv);
	EXPECT_STREQ(pv.as_string().c_str(),
	             "or1 1 2binary1 1 2field1 1 2value11 1 12binary20 1 21field20 1 21value30 1 31");
}

TEST(parser, position_and) {
	parser parser("proc.name=nginx and proc.name=apache");
	auto expr = parser.parse();
	pos_visitor pv;
	expr->accept(&pv);
	EXPECT_STREQ(pv.as_string().c_str(),
	             "and0 1 1binary0 1 1field0 1 1value10 1 11binary20 1 21field20 1 21value30 1 31");
}

TEST(parser, position_and_parens) {
	parser parser("(proc.name=nginx and proc.name=apache)");
	auto expr = parser.parse();
	pos_visitor pv;
	expr->accept(&pv);
	EXPECT_STREQ(pv.as_string().c_str(),
	             "and1 1 2binary1 1 2field1 1 2value11 1 12binary21 1 22field21 1 22value31 1 32");
}

TEST(parser, position_complex) {
	parser parser(
	        "(proc.aname[2]=nginx and evt.type in (connect,accept)) or (not fd.name exists) or "
	        "(proc.name=apache and evt.type=switch)");
	auto expr = parser.parse();
	pos_visitor pv;
	expr->accept(&pv);
	EXPECT_STREQ(pv.as_string().c_str(),
	             "or0 1 1and1 1 2binary1 1 2field1 1 2value15 1 16binary25 1 26field25 1 "
	             "26list37 "
	             "1 38not59 1 60unary63 1 64field63 1 64and83 1 84binary83 1 84field83 1 84value93 "
	             "1 94binary104 1 105field104 1 105value113 1 114");
}

TEST(parser, position_complex_multiline) {
	const char* str = R"EOF(
(proc.aname[2]=nginx
     and evt.type in (connect,accept))
   or (not fd.name exists)
   or (proc.name=apache
       and evt.type=switch))EOF";

	parser parser(str);
	auto expr = parser.parse();
	pos_visitor pv;
	expr->accept(&pv);
	EXPECT_STREQ(pv.as_string().c_str(),
	             "or0 1 1and2 2 2binary2 2 2field2 2 2value16 2 16binary31 3 10field31 3 "
	             "10list43 "
	             "3 22not68 4 8unary72 4 12field72 4 12and95 5 8binary95 5 8field95 5 8value105 5 "
	             "18binary123 6 12field123 6 12value132 6 21");
}

TEST(parser, position_complex_transformers) {
	parser parser(
	        "b64(evt.name) exists and tolower(toupper(evt.type)) in val(some.field) or "
	        "proc.name=b64(tolower(some.field))");
	auto expr = parser.parse();
	pos_visitor pv;
	expr->accept(&pv);
	EXPECT_STREQ(pv.as_string().c_str(),
	             "or0 1 1and0 1 1unary0 1 1transformer0 1 1field4 1 5binary25 1 26transformer25 1 "
	             "26transformer33 1 34field41 1 42transformer55 1 56field59 1 60binary74 1 "
	             "75field74 1 75transformer84 1 85transformer88 1 89field96 1 97");
}

TEST(parser, parse_transformer_list_basic) {
	// valid transformer list with multiple fields
	test_accept("join(\"-\", (fd.name, fd.directory)) = /tmp/test");
	test_accept("join(\",\", (proc.name, proc.pid)) = \"myproc,123\"");
	test_accept("join(\":\", (evt.type, evt.dir)) contains connect");

	// transformer list with quoted string separator
	test_accept("join('-', (fd.name, fd.directory)) = /tmp/test");
	test_accept("join('-->', (fd.name, fd.directory)) = /tmp/test");

	// transformer list with single element
	test_accept("join(\"-\", (fd.name)) = /tmp/test");

	// transformer list with many elements
	test_accept("join(\"-\", (fd.name, fd.directory, proc.name, proc.pid)) = test");
}

TEST(parser, parse_transformer_list_nested_transformers) {
	// nested transformers within transformer list
	test_accept("join(\"-\", (tolower(fd.name), fd.directory)) = /tmp/test");
	test_accept("join(\"-\", (toupper(fd.name), b64(fd.directory))) = /tmp/test");
	test_accept("join(\"-\", (tolower(toupper(fd.name)), fd.directory)) = /tmp/test");

	// all elements with transformers
	test_accept("join(\"-\", (tolower(fd.name), toupper(fd.directory))) = /tmp/test");
}

TEST(parser, parse_transformer_list_with_values) {
	// transformer list with quoted strings
	test_accept("join(\"-\", (\"aaa\", \"bbb\")) = aaa-bbb");
	test_accept("join(\"-\", ('aaa', 'bbb')) = aaa-bbb");

	// transformer list with mixed fields and strings
	test_accept("join(\"-\", (fd.name, \"literal\")) = /tmp-literal");
	test_accept("join(\"-\", (\"prefix\", fd.name, \"suffix\")) = prefix-/tmp-suffix");

	// transformer list with numeric values
	test_accept("join(\"-\", (proc.pid, 123)) contains 123");
}

TEST(parser, parse_transformer_list_with_operators) {
	// transformer list with different operators
	test_accept("join(\"-\", (fd.name, fd.directory)) exists");
	test_accept("join(\"-\", (fd.name, fd.directory)) = value");
	test_accept("join(\"-\", (fd.name, fd.directory)) == value");
	test_accept("join(\"-\", (fd.name, fd.directory)) != value");
	test_accept("join(\"-\", (fd.name, fd.directory)) contains value");
	test_accept("join(\"-\", (fd.name, fd.directory)) startswith value");
	test_accept("join(\"-\", (fd.name, fd.directory)) endswith value");
	test_accept("join(\"-\", (fd.name, fd.directory)) glob value*");
	test_accept("join(\"-\", (fd.name, fd.directory)) in (a, b, c)");
}

TEST(parser, parse_transformer_list_in_expressions) {
	// transformer list in complex expressions
	test_accept("join(\"-\", (fd.name, fd.directory)) = /tmp and proc.name = cat");
	test_accept("join(\"-\", (fd.name, fd.directory)) = /tmp or proc.name = cat");
	test_accept("not join(\"-\", (fd.name, fd.directory)) = /tmp");
	test_accept("(join(\"-\", (fd.name, fd.directory)) = /tmp)");
	test_accept("proc.name = cat and join(\"-\", (fd.name, fd.directory)) = /tmp");

	// multiple transformer lists
	test_accept(
	        "join(\"-\", (fd.name, fd.directory)) = /tmp and join(\":\", (proc.name, proc.pid)) = "
	        "cat:123");
}

TEST(parser, parse_transformer_list_right_hand) {
	// nested transformers on right-hand side
	test_accept("evt.type = tolower(join(\"-\", (fd.name, fd.directory)))");
	test_accept("evt.type = b64(join(\"-\", (fd.name, fd.directory)))");
}

TEST(parser, parse_transformer_list_with_outer_transformer) {
	// Apply transformers on top of multivalue transformers (left-hand side)
	test_accept("toupper(join(\"-\", (fd.name, fd.directory))) = VALUE");
	test_accept("tolower(join(\"-\", (fd.name, fd.directory))) = value");
	test_accept("b64(join(\"-\", (fd.name, fd.directory))) = value");
	test_accept("len(join(\"-\", (fd.name, fd.directory))) = 10");
	test_accept("basename(join(\"/\", (fd.name, fd.directory))) = value");

	// Chain multiple transformers
	test_accept("toupper(tolower(join(\"-\", (fd.name, fd.directory)))) = VALUE");
	test_accept("b64(toupper(join(\"-\", (fd.name, fd.directory)))) = VALUE");
	test_accept("len(toupper(join(\"-\", (fd.name, fd.directory)))) = 10");

	// With different operators
	test_accept("toupper(join(\"-\", (fd.name, fd.directory))) contains VALUE");
	test_accept("toupper(join(\"-\", (fd.name, fd.directory))) startswith VALUE");
	test_accept("len(join(\"-\", (fd.name, fd.directory))) > 5");
	test_accept("len(join(\"-\", (fd.name, fd.directory))) >= 5");

	// In expressions
	test_accept("toupper(join(\"-\", (fd.name, fd.directory))) = VALUE and proc.name = cat");
	test_accept("not toupper(join(\"-\", (fd.name, fd.directory))) = VALUE");
}

TEST(parser, parse_transformer_list_with_spaces) {
	// spaces around elements
	test_accept("join(\"-\", ( fd.name, fd.directory )) = /tmp");
	test_accept("join(\"-\", (fd.name , fd.directory)) = /tmp");
	test_accept("join(\"-\", ( fd.name , fd.directory )) = /tmp");
	test_accept("join( \"-\", (fd.name, fd.directory)) = /tmp");
	test_accept("join(\"-\" , (fd.name, fd.directory)) = /tmp");
}

TEST(parser, parse_transformer_list_empty) {
	// empty transformer list is valid
	test_accept("join(\"-\", ()) = /tmp");
}

TEST(parser, parse_transformer_list_invalid) {
	// invalid transformer list syntax
	test_reject("join(\"-\", (fd.name, fd.directory) = /tmp");  // missing closing paren
	test_reject("join(\"-\", fd.name, fd.directory)) = /tmp");  // missing opening paren for list

	// malformed lists
	test_reject("join(\"-\", (,)) = /tmp");                      // only comma
	test_reject("join(\"-\", (,fd.name)) = /tmp");               // leading comma
	test_reject("join(\"-\", (fd.name,)) = /tmp");               // trailing comma
	test_reject("join(\"-\", (fd.name,,fd.directory)) = /tmp");  // double comma

	// invalid transformer list elements
	test_reject("join(\"-\", ((fd.name))) = /tmp");   // nested parens not allowed
	test_reject("join(\"-\", (macro)) = /tmp");       // identifiers not allowed in list
	test_reject("join(\"-\", (barestring)) = /tmp");  // bare strings not allowed
}

TEST(parser, position_transformer_list) {
	parser parser("join(\"-\", (fd.name, fd.directory)) = value");
	auto expr = parser.parse();
	pos_visitor pv;
	expr->accept(&pv);
	// Verify the transformer and its children have correct positions
	EXPECT_TRUE(pv.as_string().find("transformer0 1 1") != std::string::npos);
	EXPECT_TRUE(pv.as_string().find("transformer_list") != std::string::npos);
}

TEST(parser, parse_str_op_modifier_accept) {
	// all three modifiers with ==
	test_accept("proc.name == oneof (cat, nginx)");
	test_accept("proc.name == anyof (cat, nginx)");
	test_accept("proc.name == allof (cat, nginx)");

	// with = (alias for ==)
	test_accept("proc.name = oneof (cat, nginx)");
	test_accept("proc.name = anyof (cat, nginx)");
	test_accept("proc.name = allof (cat, nginx)");

	// with !=
	test_accept("proc.name != oneof (cat, nginx)");
	test_accept("proc.name != anyof (cat, nginx)");
	test_accept("proc.name != allof (cat, nginx)");

	// single-element and empty list
	test_accept("proc.name == oneof (cat)");
	test_accept("proc.name == oneof ()");

	// many values
	test_accept("proc.name == oneof (cat, nginx, apache, httpd)");

	// quoted values
	test_accept("proc.name == oneof ('single-quoted')");
	test_accept("proc.name == oneof (\"double-quoted\")");
	test_accept("proc.name == oneof ('cat', \"nginx\", bare)");

	// values with path-like special characters
	test_accept("proc.exepath == oneof (/usr/bin/bash, /bin/sh, /usr/sbin/sshd)");
	test_accept("fd.name == oneof (/var/log/auth.log, /etc/passwd)");

	// identifier (macro reference for list)
	test_accept("proc.name == oneof allowed_processes");
	test_accept("proc.name != allof my_list");

	// modifier keyword itself used as the identifier for the list
	// (oneof is only reserved as a modifier; it can still name a macro)
	test_accept("proc.name == oneof oneof");
	test_accept("proc.name == anyof anyof");

	// field with argument + modifier
	test_accept("evt.arg[0] == oneof (connect, accept)");
	test_accept("proc.aname[2] != oneof (bash, sh)");

	// left-hand transformer + modifier
	test_accept("tolower(proc.name) == oneof (cat, nginx)");
	test_accept("toupper(fd.name) != anyof (/TMP/A, /TMP/B)");
	// base64 values containing '=' must be quoted (bare strings exclude '=')
	test_accept("b64(proc.cmdline) == allof (\"dGVzdA==\")");

	// modifier as a plain quoted string value (no modifier semantics)
	test_accept("proc.name == 'oneof'");
	test_accept("proc.name == \"anyof\"");

	// bare modifier keywords not followed by a blank are plain string values
	test_accept("proc.name == oneof");
	test_accept("proc.name == anyof");
	test_accept("proc.name == allof");

	// words that merely start with a modifier prefix are also plain string values
	test_accept("proc.name == oneof_something");
	test_accept("proc.name == anyof_extra");

	// inside complex expressions (modifier with list)
	test_accept("proc.name == oneof (cat, nginx) and fd.name exists");
	test_accept("proc.name == oneof (cat, nginx) or fd.name exists");
	test_accept("not proc.name == oneof (cat, nginx)");
	test_accept("(proc.name == oneof (cat, nginx))");
	test_accept("proc.name == oneof (cat) and proc.name == anyof (nginx, apache)");
	test_accept("proc.name == oneof (cat) or proc.name != allof (nginx)");

	// bare modifier keyword followed by a boolean conjunction is parsed as a
	// plain string value; the conjunction is not mistaken for a list identifier
	test_accept("proc.name == anyof and fd.name exists");
	test_accept("proc.name == oneof or fd.name exists");
	test_accept("proc.name == allof and fd.name exists");
	test_accept("proc.name == anyof and proc.name == allof");
	test_accept("proc.name == oneof and proc.name == anyof (cat)");

	// bare modifier keyword followed by a closing paren is also a plain string value
	test_accept("(proc.name == oneof)");
	test_accept("(proc.name == anyof) and fd.name exists");
	test_accept("(proc.name == allof) or (proc.name == oneof)");

	// word-based string operators (contains, startswith, ...) also support modifiers;
	// the trailing blank in their token is consumed by the operator lexer so the
	// parser sees the modifier keyword immediately after
	test_accept("proc.name contains oneof (cat, nginx)");
	test_accept("proc.name contains anyof (cat, nginx)");
	test_accept("proc.name contains allof (cat)");
	test_accept("proc.name startswith oneof (/proc/, /sys/)");
	test_accept("proc.name startswith anyof (/proc/, /sys/)");
	test_accept("proc.name endswith allof (.so, .so.1)");
	test_accept("proc.name glob oneof (cat*, *dog)");
	test_accept("proc.name glob anyof (cat*, *nginx*)");
	test_accept("proc.name iglob allof (cat*)");
	test_accept("proc.name icontains anyof (cat, nginx)");
	test_accept("proc.name != oneof (a) and proc.name contains anyof (x, y)");
}

TEST(parser, parse_str_op_modifier_reject) {
	// bare modifier keywords without a following blank are parsed as plain string
	// values, so these are valid (they compare proc.name against the string "oneof" etc.)
	// test_accept equivalents appear in parse_str_op_modifier_accept

	// malformed list: trailing / double / leading commas
	test_reject("proc.name == oneof (cat,)");
	test_reject("proc.name == oneof (cat,,nginx)");
	test_reject("proc.name == oneof (,cat)");

	// missing closing paren
	test_reject("proc.name == oneof (cat, nginx");

	// a space between op and modifier is required; no space means the word is
	// parsed as a bare string value and the following "(" is leftover
	test_reject("proc.name ==oneof (cat, nginx)");
	test_reject("proc.name !=anyof (cat, nginx)");
	test_reject("proc.name =allof (cat, nginx)");
	// same rule: no space before modifier, no space before paren → also rejected
	test_reject("proc.name ==oneof(cat, nginx)");
	// a space between modifier and list is required; no space before the list
	// means the modifier keyword is parsed as a plain string value and "(cat)" is leftover
	test_reject("proc.name == oneof(cat, nginx)");
	test_reject("proc.name == anyof(cat, nginx)");
	test_reject("proc.name == allof(cat)");

	// modifier keywords are case-sensitive; uppercase variants are not modifiers
	// and end up parsed as bare string values, leaving "(cat)" as leftover
	test_reject("proc.name == ONEOF (cat)");
	test_reject("proc.name == Anyof (cat)");
	test_reject("proc.name == ALLOF (cat)");

	// a bare word starting with a modifier prefix but not followed by a space
	// is not consumed as a modifier keyword; it's parsed as a plain string value
	// test_accept equivalents appear in parse_str_op_modifier_accept

	// numeric operators cannot use modifiers
	test_reject("proc.num > oneof (1, 2)");
	test_reject("proc.num <= anyof (1, 2)");

	// word-based operators follow the same rules: no space before list paren →
	// modifier keyword is parsed as a plain string value and "(...)" is leftover
	test_reject("proc.name contains oneof(cat, nginx)");
	test_reject("proc.name startswith anyof(cat)");
	test_reject("proc.name endswith allof(.so)");

	// modifier keywords are case-sensitive for word-based operators too
	test_reject("proc.name contains ONEOF (cat)");
	test_reject("proc.name startswith Anyof (cat)");
	test_reject("proc.name endswith ALLOF (.so)");

	// words that merely start with a modifier prefix ("greedy prefix") are not
	// modifiers; they are plain string values, so a following "(...)" is leftover
	test_reject("proc.name == oneof_something (cat)");
	test_reject("proc.name startswith oneof_something (cat)");
	test_reject("proc.name contains anyof_extra (cat, nginx)");

	// list operators (in/intersects/pmatch) cannot use modifiers in this way;
	// "oneof" would be parsed as an identifier (macro name) and "(a)" would be
	// leftover, causing a parse error
	test_reject("proc.name in oneof (cat)");
	test_reject("proc.name intersects anyof (cat)");
	test_reject("proc.name pmatch allof (cat)");
}

TEST(parser, parse_str_op_modifier_ast) {
	// == oneof with list
	{
		auto check = binary_check_expr::create(field_expr::create("proc.name"),
		                                       "== oneof",
		                                       list_expr::create({"cat", "nginx"}));
		test_equal_ast("proc.name == oneof (cat, nginx)", check.get());
	}

	// != anyof with list
	{
		auto check = binary_check_expr::create(field_expr::create("proc.name"),
		                                       "!= anyof",
		                                       list_expr::create({"cat", "nginx"}));
		test_equal_ast("proc.name != anyof (cat, nginx)", check.get());
	}

	// = allof with single-element list
	{
		auto check = binary_check_expr::create(field_expr::create("proc.name"),
		                                       "= allof",
		                                       list_expr::create({"cat"}));
		test_equal_ast("proc.name = allof (cat)", check.get());
	}

	// modifier with empty list
	{
		auto check = binary_check_expr::create(field_expr::create("proc.name"),
		                                       "== oneof",
		                                       list_expr::create({}));
		test_equal_ast("proc.name == oneof ()", check.get());
	}

	// modifier with identifier (macro reference)
	{
		auto check = binary_check_expr::create(field_expr::create("proc.name"),
		                                       "== oneof",
		                                       value_expr::create("my_list"));
		test_equal_ast("proc.name == oneof my_list", check.get());
	}

	// modifier inside a compound expression
	{
		std::vector<std::unique_ptr<expr>> and_children;
		and_children.push_back(binary_check_expr::create(field_expr::create("proc.name"),
		                                                 "== oneof",
		                                                 list_expr::create({"cat", "nginx"})));
		and_children.push_back(unary_check_expr::create(field_expr::create("fd.name"), "exists"));
		test_equal_ast("proc.name == oneof (cat, nginx) and fd.name exists",
		               and_expr::create(and_children).get());
	}

	// bare modifier keyword followed by 'and'/'or' is a plain string value, not a list reference
	{
		std::vector<std::unique_ptr<expr>> and_children;
		and_children.push_back(binary_check_expr::create(field_expr::create("proc.name"),
		                                                 "==",
		                                                 value_expr::create("anyof")));
		and_children.push_back(unary_check_expr::create(field_expr::create("fd.name"), "exists"));
		test_equal_ast("proc.name == anyof and fd.name exists",
		               and_expr::create(and_children).get());
	}

	// mixing: first condition uses modifier with list, second uses bare modifier keyword
	{
		std::vector<std::unique_ptr<expr>> and_children;
		and_children.push_back(binary_check_expr::create(field_expr::create("proc.name"),
		                                                 "== oneof",
		                                                 list_expr::create({"cat"})));
		and_children.push_back(binary_check_expr::create(field_expr::create("proc.name"),
		                                                 "==",
		                                                 value_expr::create("anyof")));
		test_equal_ast("proc.name == oneof (cat) and proc.name == anyof",
		               and_expr::create(and_children).get());
	}

	// word-based operator with modifier
	{
		auto check = binary_check_expr::create(field_expr::create("proc.name"),
		                                       "contains oneof",
		                                       list_expr::create({"cat", "nginx"}));
		test_equal_ast("proc.name contains oneof (cat, nginx)", check.get());
	}

	{
		auto check = binary_check_expr::create(field_expr::create("proc.name"),
		                                       "startswith anyof",
		                                       list_expr::create({"/etc/", "/tmp/"}));
		test_equal_ast("proc.name startswith anyof (/etc/, /tmp/)", check.get());
	}
}

TEST(parser, parse_str_op_modifier_as_string) {
	// the as_string output round-trips through the parser
	{
		const string input = "proc.name == oneof (cat, nginx)";
		parser p1(input);
		auto e1 = p1.parse();
		string s1 = as_string(e1.get());

		parser p2(s1);
		auto e2 = p2.parse();
		string s2 = as_string(e2.get());

		EXPECT_EQ(s1, s2);
		EXPECT_TRUE(e1->is_equal(e2.get()));
	}

	{
		const string input = "proc.name != anyof (cat, nginx, apache)";
		parser p1(input);
		auto e1 = p1.parse();
		EXPECT_EQ(as_string(e1.get()), input);
	}

	// word-based operators with modifiers also round-trip
	{
		const string input = "proc.name contains oneof (cat, nginx)";
		parser p1(input);
		auto e1 = p1.parse();
		EXPECT_EQ(as_string(e1.get()), input);
	}

	{
		const string input = "proc.name startswith anyof (/etc/, /tmp/)";
		parser p1(input);
		auto e1 = p1.parse();
		EXPECT_EQ(as_string(e1.get()), input);
	}

	{
		const string input = "proc.name glob allof (cat*, *nginx*)";
		parser p1(input);
		auto e1 = p1.parse();
		EXPECT_EQ(as_string(e1.get()), input);
	}
}

TEST(parser, position_str_op_modifier) {
	// position of the binary_check_expr starts at the beginning of the field
	{
		parser p("proc.name == oneof (cat)");
		auto e = p.parse();
		pos_visitor pv;
		e->accept(&pv);
		// binary node at position 0
		EXPECT_TRUE(pv.as_string().find("binary0 1 1") != std::string::npos);
		// field node at position 0
		EXPECT_TRUE(pv.as_string().find("field0 1 1") != std::string::npos);
		// list node after "proc.name == oneof " (19 chars)
		EXPECT_TRUE(pv.as_string().find("list19 1 20") != std::string::npos);
	}
}
