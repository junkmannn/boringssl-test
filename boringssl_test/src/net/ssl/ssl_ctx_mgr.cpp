#include <net/ssl/ssl_ctx_mgr.h>

#include <memory> // std::unique_ptr
#include <cstddef> // std::size_t
#include <cstdint> // std::uint8_t
#include <cassert> // assert()
#include <macros.h>
#include <net/ssl/ssl_deleters.h>
#include <net/ssl/ssl_client_socket.h>
#include <net/ssl/ssl_err.h>
#include <openssl/ssl.h>
#include <openssl/pool.h>
#include <openssl/err.h>

net::ssl::ctx_mgr::ctx_mgr() :
	initialized(false),
	ctx(nullptr),
	pool(nullptr),
	client_socket_data_idx(-1)
{

}

bool net::ssl::ctx_mgr::init(err* err) {
	assert(!initialized);

	std::unique_ptr<SSL_CTX, SSL_CTX_deleter> ctx;
	std::unique_ptr<CRYPTO_BUFFER_POOL, CRYPTO_BUFFER_POOL_deleter> pool;
	int client_socket_data_idx;

	ctx.reset(SSL_CTX_new(TLS_with_buffers_method()));

	if (!ctx) {
		err::create(XSTR(SSL_CTX_new), ERR_peek_error(), err);
		return false;
	}

	// TODO: Remove once we use TLS_method()
	// --------------------------------------------------------------------------------------------
	pool.reset(CRYPTO_BUFFER_POOL_new());

	if (!pool) {
		err::create(XSTR(CRYPTO_BUFFER_POOL_new), ERR_peek_error(), err);
		return false;
	}
	// --------------------------------------------------------------------------------------------

	client_socket_data_idx = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);

	if (client_socket_data_idx == -1) {
		err::create(XSTR(SSL_get_ex_new_index), ERR_peek_error(), err);
		return false;
	}

	SSL_CTX_set_cert_cb(ctx.get(), client_cert_request_cb, nullptr);
	SSL_CTX_set_reverify_on_resume(ctx.get(), 1);

	// TODO: Remove once we use TLS_method()
	SSL_CTX_set_custom_verify(ctx.get(), SSL_VERIFY_PEER, verify_cert_cb);

	// TODO:
	// Check if we can disable caching without getting caught by Cloudflare.
	// It will probably make things a whole lot easier.
    // SSL_CTX_set_session_cache_mode(ssl_ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL);
	SSL_CTX_set_session_cache_mode(ctx.get(), SSL_SESS_CACHE_OFF);

	SSL_CTX_sess_set_new_cb(ctx.get(), new_session_cb);
	SSL_CTX_set_timeout(ctx.get(), 1 * 60 * 60 /* one hour */);
	SSL_CTX_set_grease_enabled(ctx.get(), 1);

	// TODO: Remove once we use TLS_method()
	SSL_CTX_set0_buffer_pool(ctx.get(), pool.get());

	SSL_CTX_set_msg_callback(ctx.get(), message_cb);

	// Do as if NET_DISABLE_BROTLI is defined

	// Do as if !base::FeatureList::IsEnabled(features::kPostQuantumCECPQ2)

	initialized = true;
	this->ctx = ctx.release();
	this->pool = pool.release();
	this->client_socket_data_idx = client_socket_data_idx;

	return true;
}

SSL_CTX& net::ssl::ctx_mgr::get_ctx() {
	assert(initialized);
	return *ctx;
}

net::ssl::client_socket* net::ssl::ctx_mgr::get_client_socket(const SSL& ssl, err* err) {
	assert(initialized);

	client_socket* socket = (client_socket*)SSL_get_ex_data(&ssl, client_socket_data_idx);

	if (socket) {
		return socket;
	}

	err::create(XSTR(SSL_get_ex_data), ERR_peek_error(), err);

	return nullptr;
}

bool net::ssl::ctx_mgr::set_client_socket(SSL& ssl, const client_socket& socket, err* err) {
	assert(initialized);

	if (SSL_set_ex_data(&ssl, client_socket_data_idx, (void*)&socket) != 0) {
		return true;
	}

	err::create(XSTR(SSL_set_ex_data), ERR_peek_error(), err);

	return false;
}

net::ssl::ctx_mgr& net::ssl::ctx_mgr::instance() {
	static ctx_mgr instance;
	return instance;
}

void net::ssl::ctx_mgr::message_cb(
	int is_write, int version, int content_type,
	const void* buf, std::size_t len, SSL* ssl, void* arg
) {
	assert(ssl);
	client_socket* socket = ctx_mgr::instance().get_client_socket(*ssl);
	assert(socket);
	socket->message_cb(is_write, version, content_type, buf, len, ssl, arg);
}

int net::ssl::ctx_mgr::new_session_cb(SSL* ssl, SSL_SESSION* session) {
	assert(ssl);
	client_socket* socket = ctx_mgr::instance().get_client_socket(*ssl);
	assert(socket);
	return socket->new_session_cb(ssl, session);
}

int net::ssl::ctx_mgr::client_cert_request_cb(SSL* ssl, void* arg) {
	assert(ssl);
	client_socket* socket = ctx_mgr::instance().get_client_socket(*ssl);
	assert(socket);
	return socket->client_cert_request_cb(ssl, arg);
}

ssl_verify_result_t net::ssl::ctx_mgr::verify_cert_cb(SSL* ssl, std::uint8_t* out_alert) {
	assert(ssl);
	client_socket* socket = ctx_mgr::instance().get_client_socket(*ssl);
	assert(socket);
	return socket->verify_cert_cb(ssl, out_alert);
}
