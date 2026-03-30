#pragma once

#include <cstring> // std::memcpy(), std::strncpy()
#include <cstddef> // std::size_t
#include <macros.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

namespace net::ssl {

struct err {
	static constexpr std::size_t fn_name_len = 64;
	static constexpr std::size_t ssl_msg_len = 1024;
	static constexpr std::size_t msg_len = 1024;

	char fn_name[fn_name_len];
	int ssl_code;
	char ssl_msg[ssl_msg_len];
	int code;
	char msg[msg_len];

	template<std::size_t N>
	static err create(const char(&fn_name)[N], int ssl_code, int code);
	template<std::size_t N>
	static void create(const char(&fn_name)[N], int ssl_code, int code, err* err);
	template<std::size_t N>
	static err create(const char(&fn_name)[N], int code);
	template<std::size_t N>
	static void create(const char(&fn_name)[N], int code, err* err);
};

}

template<std::size_t N>
static net::ssl::err net::ssl::err::create(const char(&fn_name)[N], int ssl_code, int code) {
	static_assert(N <= fn_name_len, XSTR(fn_name) " too long");

	err err;

	std::memcpy(err.fn_name, fn_name, N * sizeof(char));
	err.ssl_code = ssl_code;
	err.ssl_msg[0] = 0;
	err.code = 0;
	err.msg[0] = 0;

	const char* ssl_msg = SSL_error_description(ssl_code);

	if (ssl_msg) {
		std::strncpy(err.ssl_msg, ssl_msg, ssl_msg_len);
		err.ssl_msg[ssl_msg_len - 1] = 0;
	}

	if ((ssl_code == SSL_ERROR_SSL || ssl_code == SSL_ERROR_SYSCALL) && code != 0) {
		err.code = code;
		ERR_error_string_n(code, err.msg, msg_len);
	}

	return err;
}

template<std::size_t N>
static void net::ssl::err::create(const char(&fn_name)[N], int ssl_code, int code, err* err) {
	if (err) {
		*err = err::create(fn_name, ssl_code, code);
	}
}

template<std::size_t N>
static net::ssl::err net::ssl::err::create(const char(&fn_name)[N], int code) {
	static_assert(N <= fn_name_len, XSTR(fn_name) " too long");

	err err;

	std::memcpy(err.fn_name, fn_name, N * sizeof(char));
	err.ssl_code = 0;
	err.ssl_msg[0] = 0;
	err.code = code;
	err.msg[0] = 0;

	if (code != 0) {
		ERR_error_string_n(code, err.msg, msg_len);
	}

	return err;
}

template<std::size_t N>
void net::ssl::err::create(const char(&fn_name)[N], int code, err* err) {
	if (err) {
		*err = err::create(fn_name, code);
	}
}
