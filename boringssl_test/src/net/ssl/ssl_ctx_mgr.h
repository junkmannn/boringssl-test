#pragma once

#include <cstddef> // std::size_t
#include <cstdint> // std::uint8_t
#include <net/ssl/ssl_client_socket.h>
#include <net/ssl/ssl_err.h>
#include <openssl/ssl.h>

namespace net::ssl {

class ctx_mgr {
public:
	ctx_mgr(const ctx_mgr&) = delete;
	ctx_mgr(ctx_mgr&&) = delete;
	ctx_mgr& operator=(const ctx_mgr&) = delete;
	ctx_mgr& operator=(ctx_mgr&&) = delete;
	bool init(err* err = nullptr);
	SSL_CTX& get_ctx();
	bool set_client_socket(SSL& ssl, const client_socket& socket, err* err = nullptr);
	static ctx_mgr& instance();

private:
	ctx_mgr();
	client_socket* get_client_socket(const SSL& ssl, err* err = nullptr);
	static void message_cb(
		int is_write, int version, int content_type,
		const void* buf, std::size_t len, SSL* ssl, void* arg
	);
	static int new_session_cb(SSL* ssl, SSL_SESSION* session);
	static int client_cert_request_cb(SSL* ssl, void* arg);
	static ssl_verify_result_t verify_cert_cb(SSL* ssl, std::uint8_t* out_alert);

	bool initialized;
	SSL_CTX* ctx;
	CRYPTO_BUFFER_POOL* pool;
	int client_socket_data_idx;
};

}
