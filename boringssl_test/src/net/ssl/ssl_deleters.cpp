#include <net/ssl/ssl_deleters.h>

#include <openssl/ssl.h>
#include <openssl/bio.h>
#include <openssl/pool.h>

void net::ssl::SSL_deleter::operator()(SSL* ssl) const {
	SSL_free(ssl);
}

void net::ssl::BIO_deleter::operator()(BIO* bio) const {
	BIO_free(bio);
}

void net::ssl::SSL_CTX_deleter::operator()(SSL_CTX* ssl_ctx) const {
	SSL_CTX_free(ssl_ctx);
}

void net::ssl::CRYPTO_BUFFER_POOL_deleter::operator()(
	CRYPTO_BUFFER_POOL* crypto_buffer_pool
) const {
	CRYPTO_BUFFER_POOL_free(crypto_buffer_pool);
}
