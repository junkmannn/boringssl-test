#pragma once

#include <string> // std::string
#include <string_view> // std::wstring_view
#include <algorithm> // std::min()
#include <regex> // std::regex, std::regex_replace()
#include <cstring> // std::memcpy()
#include <cstddef> // std::size_t
#include <macros.h>
#include <win/str_conv.h>
#include <windows.h>

struct sys_err {
	static constexpr std::size_t fn_name_len = 64;
	static constexpr std::size_t msg_len = 1024;

	int code;
	char fn_name[fn_name_len];
	char msg[msg_len];

	template<std::size_t N>
	static sys_err create(const char(&fn_name)[N], int code);
	template<std::size_t N>
	static void create(const char(&fn_name)[N], int code, sys_err* err);
	template<std::size_t N>
	static sys_err create_from_last_err(const char(&fn_name)[N]);
	template<std::size_t N>
	static void create_from_last_err(const char(&fn_name)[N], sys_err* err);
};

template<std::size_t N>
sys_err sys_err::create(const char(&fn_name)[N], int code) {
	static_assert(N <= fn_name_len, XSTR(fn_name) " too long");

	sys_err err;

	err.code = code;
	std::memcpy(err.fn_name, fn_name, N * sizeof(char));

	wchar_t* u16_msg;
	int u16_msg_len = FormatMessage(
		FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
		nullptr, code, 0, (LPTSTR)&u16_msg, 0, nullptr);

	if (u16_msg_len > 0) {
		std::string u8_msg =
			win::str_conv::u16_wstring_to_u8_string(std::wstring_view(u16_msg, u16_msg_len));

		// Convert \r\n to \n
		std::string::iterator it = std::regex_replace(
			u8_msg.begin(), u8_msg.begin(), u8_msg.end(), std::regex("\r\n"), "\n");
		u8_msg.resize(it - u8_msg.begin());

		std::memcpy(err.msg, u8_msg.data(), std::min(msg_len, u8_msg.size() + 1));
		err.msg[msg_len - 1] = 0;

		LocalFree(u16_msg);
	} else {
		// FormatMessage failed.
		err.msg[0] = 0;
	}

	return err;
}

template<std::size_t N>
void sys_err::create(const char(&fn_name)[N], int code, sys_err* err) {
	if (err) {
		*err = sys_err::create(fn_name, code);
	}
}

template<std::size_t N>
sys_err sys_err::create_from_last_err(const char(&fn_name)[N]) {
	return sys_err::create(fn_name, GetLastError());
}

template<std::size_t N>
void sys_err::create_from_last_err(const char(&fn_name)[N], sys_err* err) {
	sys_err::create(fn_name, GetLastError(), err);
}
