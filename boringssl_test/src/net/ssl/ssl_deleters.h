#pragma once

#include <openssl/ssl.h>

namespace net::ssl {

struct SSL_deleter {
	void operator()(SSL* ssl) const;
};

struct BIO_deleter {
	void operator()(BIO* bio) const;
};

struct SSL_CTX_deleter {
	void operator()(SSL_CTX* ssl_ctx) const;
};

struct CRYPTO_BUFFER_POOL_deleter {
	void operator()(CRYPTO_BUFFER_POOL* crypto_buffer_pool) const;
};

}
