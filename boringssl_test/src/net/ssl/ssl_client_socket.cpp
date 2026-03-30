#include <net/ssl/ssl_client_socket.h>

#include <string> // std::string
#include <array> // std::array
#include <vector> // std::vector
#include <functional> // std::function, std::bind()
#include <optional> // std::optional, std::nullopt
#include <utility> // std::move()
#include <memory> // std::unique_ptr
#include <algorithm> // std::min(), std::fill(), std::count_if()
#include <cstddef> // std::size_t
#include <cstdint> // std::uint8_t, std::uint32_t
#include <cassert> // assert()
#include <macros.h>
#include <sys_err.h>
#include <utils.h>
#include <thread/event_loop.h>
#include <net/ip_addr.h>
#include <net/client_socket.h>
#include <net/ssl/ssl_err.h>
#include <net/ssl/ssl_ctx_mgr.h>
#include <net/ssl/ssl_deleters.h>
#include <openssl/ssl.h>
#include <openssl/bio.h>
#include <openssl/err.h>

net::ssl::client_socket::client_socket(
	net::client_socket&& socket, SSL*&& ssl, BIO*&& ssl_bio, BIO*&& net_bio
) :
	state(state::created),
	ssl_in_error(false),
	ssl_in_error_reported(false),
	send_in_progress(false),
	send_incomplete(false),
	recv_in_progress(false),
	shutdown_in_progress(false),
	shutdown_complete(false),
	socket(std::move(socket)),
	ssl(std::move(ssl)),
	ssl_bio(std::move(ssl_bio)),
	net_bio(std::move(net_bio))
{
	assert(ctx_mgr::instance().set_client_socket(*this->ssl, *this));
}

net::ssl::client_socket::client_socket(client_socket&& other) noexcept :
	state(std::move(other.state)),
	ssl_in_error(std::move(other.ssl_in_error)),
	ssl_in_error_reported(std::move(other.ssl_in_error_reported)),
	send_in_progress(std::move(other.send_in_progress)),
	send_incomplete(std::move(other.send_incomplete)),
	recv_in_progress(std::move(other.recv_in_progress)),
	shutdown_in_progress(std::move(other.shutdown_in_progress)),
	shutdown_complete(std::move(other.shutdown_complete)),
	socket(std::move(other.socket)),
	ssl(std::move(other.ssl)),
	ssl_bio(std::move(other.ssl_bio)),
	net_bio(std::move(other.net_bio)),
	handshake_ctx(std::move(other.handshake_ctx)),
	send_ctx(std::move(other.send_ctx)),
	recv_ctx(std::move(other.recv_ctx)),
	shutdown_ctx(std::move(other.shutdown_ctx)),
	flush_net_bio_ctx(std::move(other.flush_net_bio_ctx)),
	fill_net_bio_ctx(std::move(other.fill_net_bio_ctx)),
	close_cb(std::move(other.close_cb))
{
	assert(!has_pending_io());
	assert(ctx_mgr::instance().set_client_socket(*this->ssl, *this));

	other.state = state::moved;
}

net::ssl::client_socket::~client_socket() {
	assert(!has_pending_io());

	if (state == state::moved) {
		return;
	}

	SSL_free(ssl);
	BIO_free(ssl_bio);
	BIO_free(net_bio);
}

const net::ip_addr& net::ssl::client_socket::get_local_ip_addr() {
	return socket.get_local_ip_addr();
}

unsigned short net::ssl::client_socket::get_local_port() {
	return socket.get_local_port();
}

const net::ip_addr* net::ssl::client_socket::get_remote_ip_addr() {
	return socket.get_remote_ip_addr();
}

const unsigned short* net::ssl::client_socket::get_remote_port() {
	return socket.get_remote_port();
}

bool net::ssl::client_socket::has_pending_io() {
	return state == state::connecting || state == state::handshaking || state == state::closing
		|| send_in_progress || recv_in_progress || shutdown_in_progress;
}

void net::ssl::client_socket::connect(
	const ip_addr& remote_ip_addr, unsigned short remote_port,
	std::function<void(connect_stat, sys_err*)>&& cb
) {
	assert(state == state::created);
	assert(socket.get_local_ip_addr().ver == remote_ip_addr.ver);

	state = state::connecting;

	auto connect_cb = [this, cb = std::move(cb)](
		net::client_socket::connect_stat stat, sys_err* err
	) {
		connect_stat ssl_stat;

		switch (stat) {
		case net::client_socket::connect_stat::ok:
			ssl_stat = connect_stat::ok;
			break;
		case net::client_socket::connect_stat::aborted:
			ssl_stat = connect_stat::aborted;
			break;
		case net::client_socket::connect_stat::sys_err_unexpected:
			ssl_stat = connect_stat::sys_err_unexpected;
			break;
		case net::client_socket::connect_stat::sys_err_timed_out:
			ssl_stat = connect_stat::sys_err_timed_out;
			break;
		case net::client_socket::connect_stat::sys_err_conn_refused:
			ssl_stat = connect_stat::sys_err_conn_refused;
			break;
		case net::client_socket::connect_stat::sys_err_unreachable:
			ssl_stat = connect_stat::sys_err_unreachable;
			break;
		case net::client_socket::connect_stat::sys_err_bad_addr_or_port:
			ssl_stat = connect_stat::sys_err_bad_addr_or_port;
			break;
		case net::client_socket::connect_stat::sys_err_addr_in_use:
			ssl_stat = connect_stat::sys_err_addr_in_use;
			break;
		default:
			assert(false && "Not implemented");
			break;
		}

		if (state != state::closing) {
			state = ssl_stat == connect_stat::ok ? state::connected : state::created;
		}

		cb(ssl_stat, err);
	};

	socket.connect(remote_ip_addr, remote_port, std::move(connect_cb));
}

void net::ssl::client_socket::abort_connect() {
	assert(state == state::connecting);

	socket.abort_connect();
}

void net::ssl::client_socket::handshake(std::function<void(handshake_stat, const void*)>&& cb) {
	assert(state == state::connected);
	assert(!ssl_in_error);
	assert(!handshake_ctx.cb);

	state = state::handshaking;

	handshake_ctx = {
		std::move(cb),
		false
	};

	do_handshake_loop();
}

void net::ssl::client_socket::abort_handshake() {
	assert(state == state::handshaking);

	if (!handshake_ctx.aborted) {
		handshake_ctx.aborted = true;
		abort_bio_operation(initiator::handshake);
	}
}

void net::ssl::client_socket::send(
	unsigned char* buf, int buf_size, std::function<void(send_stat, const void*)>&& cb
) {
	assert(state == state::securely_connected);
	assert(!ssl_in_error || !ssl_in_error_reported);
	assert(!send_in_progress);
	assert(!(SSL_get_shutdown(ssl) & SSL_SENT_SHUTDOWN));
	assert(buf);
	assert(buf_size >= 0);
	assert(!send_incomplete || buf == send_ctx.buf && buf_size == send_ctx.buf_size);
	assert(!send_ctx.cb);

	if (buf_size == 0) {
		// SSL_write() doesn't allow a buf_size of 0.
		cb(send_stat::ok, nullptr);
		return;
	}

	send_in_progress = true;

	if (!send_incomplete) {
		send_ctx = {
			std::move(cb),
			false,
			buf,
			buf_size,
			false,
			false,
			0
		};
	} else {
		send_ctx.cb = std::move(cb);
		send_ctx.aborted = false;
		send_ctx.initiated_bio_operation = false;
	}

	if (!ssl_in_error) {
		do_send_loop();
	}
}

void net::ssl::client_socket::abort_send() {
	assert(state == state::securely_connected);

	abort_send_internal();
}

void net::ssl::client_socket::recv(
	unsigned char* buf, int buf_size, std::function<void(int, recv_stat, const void*)>&& cb
) {
	assert(state == state::securely_connected);
	assert(!ssl_in_error || !ssl_in_error_reported);
	assert(!recv_in_progress);
	assert(buf);
	assert(buf_size >= 0);
	assert(!recv_ctx.cb);

	if (buf_size == 0) {
		cb(0, recv_stat::ok, nullptr);
		return;
	}

	recv_in_progress = true;

	recv_ctx = {
		std::move(cb),
		false,
		buf,
		buf_size,
		false
	};

	if (!ssl_in_error) {
		do_recv_loop();
	}
}

void net::ssl::client_socket::abort_recv() {
	assert(state == state::securely_connected);

	abort_recv_internal();
}

void net::ssl::client_socket::shutdown(std::function<void(shutdown_stat, const void*)>&& cb) {
	assert(state == state::securely_connected);
	assert(!ssl_in_error || !ssl_in_error_reported);
	assert(!send_in_progress);
	// TODO: !send_in_progress isn't enough if we don't use SSL_MODE_ENABLE_PARTIAL_WRITE.
	// We also need !send_incomplete. Otherwise the close_notify won't be able to be sent
	// due to pending application data. Or simply use SSL_MODE_ENABLE_PARTIAL_WRITE and avoid
	// all these issues. I think we should use SSL_MODE_ENABLE_PARTIAL_WRITE for other reasons too.
	// One of them being that SSL_read won't be able to make progress (keep returning
	// SSL_ERROR_WANT_WRITE) if it wants to send an alert and SSL_write is incomplete.
	// To be tested out in the real world, but by looking at the source code that's how it seems
	// to be.
	assert(!shutdown_in_progress);
	assert(!shutdown_complete);
	assert(!shutdown_ctx.cb);

	shutdown_ctx.cb = std::move(cb);
	shutdown_ctx.aborted = false;
	shutdown_ctx.initiated_bio_operation = false;

	if (!ssl_in_error) {
		do_shutdown_loop();
	}
}

void net::ssl::client_socket::abort_shutdown() {
	assert(state == state::securely_connected);

	abort_shutdown_internal();
}

void net::ssl::client_socket::close(std::function<void()>&& cb) {
	switch (state) {
	case state::created:
	case state::connected:
		state = state::closed;
		socket.close(std::move(cb));
		break;
	case state::handshaking:
		handshake_ctx.aborted = true;
		[[fallthrough]];
	case state::connecting:
		state = state::closing;
		socket.close([this, cb = std::move(cb)]() {
			state = state::closed;
			cb();
		});
		break;
	case state::securely_connected:
		if (!send_in_progress && !recv_in_progress && !shutdown_in_progress) {
			state = state::closed;
			socket.close(std::move(cb));
		} else {
			state = state::closing;
			close_cb = [this, cb = std::move(cb)]() mutable {
				state = state::closed;
				socket.close(std::move(cb));
			};
			abort_send_internal();
			abort_recv_internal();
			abort_shutdown_internal();
		}
		break;
	default:
		assert(false && "close is not allowed in this state");
		break;
	}
}

void net::ssl::client_socket::do_handshake_loop() {
	auto flush_net_bio_wrapper = [&]<typename F>(F&& success_cb) {
		auto flush_net_bio_cb = [this, success_cb = std::move(success_cb)](
			int, flush_net_bio_stat stat, const void* err
		) {
			switch (stat) {
			case flush_net_bio_stat::ok:
				success_cb();
				break;
			case flush_net_bio_stat::aborted:
				finalize_handshake(handshake_stat::aborted, err);
				break;
			case flush_net_bio_stat::sys_err_unexpected:
				finalize_handshake(handshake_stat::sys_err_unexpected, err);
				break;
			case flush_net_bio_stat::sys_err_conn_failed:
				finalize_handshake(handshake_stat::sys_err_conn_failed, err);
				break;
			default:
				assert(false && "Not implemented");
				break;
			}
		};

		flush_net_bio(initiator::handshake, std::move(flush_net_bio_cb));
	};

	auto fill_net_bio_wrapper = [&]<typename F>(F&& success_cb) {
		auto fill_net_bio_cb = [this, success_cb = std::move(success_cb)](
			int num_bytes_recv, fill_net_bio_stat stat, const void* err
		) {
			switch (stat) {
			case fill_net_bio_stat::ok:
				success_cb();
				break;
			case fill_net_bio_stat::aborted:
				finalize_handshake(handshake_stat::aborted, err);
				break;
			case fill_net_bio_stat::sys_err_unexpected:
				finalize_handshake(handshake_stat::sys_err_unexpected, err);
				break;
			case fill_net_bio_stat::sys_err_conn_failed:
				finalize_handshake(handshake_stat::sys_err_conn_failed, err);
				break;
			default:
				assert(false && "Not implemented");
				break;
			}
		};

		fill_net_bio(initiator::handshake, std::move(fill_net_bio_cb));
	};

	std::size_t num_bytes_pending = BIO_pending(net_bio);
	// TODO: Check if SSL_do_handshake() keeps returning 0 after it returned 0 the first time.
	// We need to know in case flush_net_bio() fails after SSL_do_handshake() returns 0
	// and handshake() is retried.
	int rv = SSL_do_handshake(ssl);
	std::size_t num_bytes_written = BIO_pending(net_bio) - num_bytes_pending;

	if (rv <= 0) {
		int ssl_err_code = SSL_get_error(ssl, rv);

		switch (ssl_err_code) {
		case SSL_ERROR_WANT_READ:
			if (num_bytes_written > 0) {
				flush_net_bio_wrapper(
					std::bind(&client_socket::continue_handshake_if_possible, this));
			} else {
				fill_net_bio_wrapper(
					std::bind(&client_socket::continue_handshake_if_possible, this));
			}
			break;
		case SSL_ERROR_WANT_WRITE:
			flush_net_bio_wrapper(std::bind(&client_socket::continue_handshake_if_possible, this));
			break;
		case SSL_ERROR_SSL:
		case SSL_ERROR_SYSCALL:
		case SSL_ERROR_EARLY_DATA_REJECTED:
		{
			ssl_in_error = true;

			auto cb = [this, ssl_err_code, err_code = ERR_peek_error()](
				int, flush_net_bio_stat, const void*
			) {
				ssl_in_error_reported = true;
				err err = err::create(XSTR(SSL_do_handshake), ssl_err_code, err_code);
				finalize_handshake(handshake_stat::ssl_err_unexpected, &err);
			};

			flush_net_bio(initiator::handshake, std::move(cb));
			break;
		}
		default:
			assert(false && "Unexpected ssl error");
			break;
		}
	} else {
		flush_net_bio_wrapper(
			std::bind(&client_socket::finalize_handshake, this, handshake_stat::ok, nullptr));
	}
}

void net::ssl::client_socket::do_send_loop() {
	auto flush_net_bio_wrapper = [&]<typename F>(F&& cb, bool handle_errors) {
		send_ctx.initiated_bio_operation = true;

		auto flush_net_bio_cb = [this, cb = std::move(cb), handle_errors](
			int, flush_net_bio_stat stat, const void* err
		) {
			if (!handle_errors) {
				cb();
				return;
			}

			switch (stat) {
			case flush_net_bio_stat::ok:
				cb();
				break;
			case flush_net_bio_stat::aborted:
				finalize_send(send_stat::aborted, err);
				break;
			case flush_net_bio_stat::sys_err_unexpected:
				finalize_send(send_stat::sys_err_unexpected, err);
				break;
			case flush_net_bio_stat::sys_err_conn_failed:
				finalize_send(send_stat::sys_err_conn_failed, err);
				break;
			default:
				assert(false && "Not implemented");
				break;
			}
		};

		flush_net_bio(initiator::send, std::move(flush_net_bio_cb));
	};

	auto fill_net_bio_wrapper = [&]<typename F>(F&& cb, bool handle_errors) {
		send_ctx.initiated_bio_operation = true;

		auto fill_net_bio_cb = [this, cb = std::move(cb), handle_errors](
			int num_bytes_recv, fill_net_bio_stat stat, const void* err
		) {
			if (!handle_errors) {
				cb();
				return;
			}

			switch (stat) {
			case fill_net_bio_stat::ok:
				cb();
				break;
			case fill_net_bio_stat::aborted:
				finalize_send(send_stat::aborted, err);
				break;
			case fill_net_bio_stat::sys_err_unexpected:
				finalize_send(send_stat::sys_err_unexpected, err);
				break;
			case fill_net_bio_stat::sys_err_conn_failed:
				finalize_send(send_stat::sys_err_conn_failed, err);
				break;
			default:
				assert(false && "Not implemented");
				break;
			}
		};

		fill_net_bio(initiator::send, std::move(fill_net_bio_cb));
	};

	send_ctx.initiated_bio_operation = false;

	std::size_t num_bytes_pending = BIO_pending(net_bio);
	int rv;

	if (!send_ctx.ssl_write_complete
		&& (rv = SSL_write(ssl, send_ctx.buf, send_ctx.buf_size)) <= 0) {
		std::size_t num_bytes_written = BIO_pending(net_bio) - num_bytes_pending;
		int ssl_err_code = SSL_get_error(ssl, rv);

		switch (ssl_err_code) {
		case SSL_ERROR_WANT_WRITE:
			flush_net_bio_wrapper(std::bind(&client_socket::continue_send_if_possible, this),
				!flush_net_bio_ctx.aborting);
			break;
		case SSL_ERROR_WANT_READ:
			if (num_bytes_written > 0) {
				flush_net_bio_wrapper(std::bind(&client_socket::continue_send_if_possible, this),
					!flush_net_bio_ctx.aborting);
			} else {
				fill_net_bio_wrapper(std::bind(&client_socket::continue_send_if_possible, this),
					!fill_net_bio_ctx.aborting);
			}
			break;
		case SSL_ERROR_SSL:
		case SSL_ERROR_SYSCALL:
		{
			ssl_in_error = true;

			auto cb = [this, ssl_err_code, err_code = ERR_peek_error()]() {
				ssl_in_error_reported = true;
				err err = err::create(XSTR(SSL_write), ssl_err_code, err_code);
				finalize_send(send_stat::ssl_err_unexpected, &err);
			};

			flush_net_bio_wrapper(std::move(cb), false);
			break;
		}
		default:
			assert(false && "Unexpected ssl error");
			break;
		}
	} else {
		if (!send_ctx.ssl_write_complete) {
			send_ctx.ssl_write_complete = true;
			send_ctx.ssl_write_completely_flushed_at =
				socket.get_total_num_bytes_sent() + BIO_pending(net_bio);
		}

		if (socket.get_total_num_bytes_sent() >= send_ctx.ssl_write_completely_flushed_at) {
			finalize_send(send_stat::ok, nullptr);
		} else {
			flush_net_bio_wrapper(
				std::bind(&client_socket::finalize_send, this, send_stat::ok, nullptr),
				!flush_net_bio_ctx.aborting);
		}
	}
}

void net::ssl::client_socket::do_recv_loop() {
	auto flush_net_bio_wrapper = [&]<typename F>(F&& cb, bool handle_errors) {
		recv_ctx.initiated_bio_operation = true;

		auto flush_net_bio_cb = [this, cb = std::move(cb), handle_errors](
			int, flush_net_bio_stat stat, const void* err
		) {
			if (!handle_errors) {
				cb();
				return;
			}

			switch (stat) {
			case flush_net_bio_stat::ok:
				cb();
				break;
			case flush_net_bio_stat::aborted:
				finalize_recv(0, recv_stat::aborted, err);
				break;
			case flush_net_bio_stat::sys_err_unexpected:
				finalize_recv(0, recv_stat::sys_err_unexpected, err);
				break;
			case flush_net_bio_stat::sys_err_conn_failed:
				finalize_recv(0, recv_stat::sys_err_conn_failed, err);
				break;
			default:
				assert(false && "Not implemented");
				break;
			}
		};

		flush_net_bio(initiator::recv, std::move(flush_net_bio_cb));
	};

	auto fill_net_bio_wrapper = [&]<typename F>(F&& cb, bool handle_errors) {
		recv_ctx.initiated_bio_operation = true;

		auto fill_net_bio_cb = [this, cb = std::move(cb), handle_errors](
			int num_bytes_recv, fill_net_bio_stat stat, const void* err
		) {
			if (!handle_errors) {
				cb();
				return;
			}

			switch (stat) {
			case fill_net_bio_stat::ok:
				cb();
				break;
			case fill_net_bio_stat::aborted:
				finalize_recv(0, recv_stat::aborted, err);
				break;
			case fill_net_bio_stat::sys_err_unexpected:
				finalize_recv(0, recv_stat::sys_err_unexpected, err);
				break;
			case fill_net_bio_stat::sys_err_conn_failed:
				finalize_recv(0, recv_stat::sys_err_conn_failed, err);
				break;
			default:
				assert(false && "Not implemented");
				break;
			}
		};

		fill_net_bio(initiator::recv, std::move(fill_net_bio_cb));
	};

	recv_ctx.initiated_bio_operation = false;

	std::size_t num_bytes_pending = BIO_pending(net_bio);
	int rv = SSL_read(ssl, recv_ctx.buf, recv_ctx.buf_size);
	std::size_t num_bytes_written = BIO_pending(net_bio) - num_bytes_pending;

	if (rv <= 0) {
		int ssl_err_code = SSL_get_error(ssl, rv);

		switch (ssl_err_code) {
		case SSL_ERROR_WANT_READ:
			if (num_bytes_written > 0) {
				flush_net_bio_wrapper(std::bind(&client_socket::continue_recv_if_possible, this),
					!flush_net_bio_ctx.aborting);
			} else {
				fill_net_bio_wrapper(std::bind(&client_socket::continue_recv_if_possible, this),
					!fill_net_bio_ctx.aborting);
			}
			break;
		case SSL_ERROR_WANT_WRITE:
			flush_net_bio_wrapper(std::bind(&client_socket::continue_recv_if_possible, this),
				!flush_net_bio_ctx.aborting);
			break;
		case SSL_ERROR_ZERO_RETURN:
			// TODO: Check if SSL_read() keeps returning this "error" forever. Looking at
			// OpenSSL source code, it appears to do so. If it doesn't, we will need a new
			// class variable to prevent recv() from being called again.
			finalize_recv(0, recv_stat::ok, nullptr);
			break;
		case SSL_ERROR_SSL:
		case SSL_ERROR_SYSCALL:
		{
			ssl_in_error = true;

			auto cb = [this, ssl_err_code, err_code = ERR_peek_error()]() {
				ssl_in_error_reported = true;
				err err = err::create(XSTR(SSL_read), ssl_err_code, err_code);
				finalize_recv(0, recv_stat::ssl_err_unexpected, &err);
			};

			flush_net_bio_wrapper(std::move(cb), false);
			break;
		}
		default:
			assert(false && "Unexpected ssl error");
			break;
		}
	} else {
		finalize_recv(rv, recv_stat::ok, nullptr);
	}
}

void net::ssl::client_socket::do_shutdown_loop() {
	auto flush_net_bio_wrapper = [&]<typename F>(F&& cb, bool handle_errors) {
		shutdown_ctx.initiated_bio_operation = true;

		auto flush_net_bio_cb = [this, cb = std::move(cb), handle_errors](
			int, flush_net_bio_stat stat, const void* err
		) {
			if (!handle_errors) {
				cb();
				return;
			}

			switch (stat) {
			case flush_net_bio_stat::ok:
				cb();
				break;
			case flush_net_bio_stat::aborted:
				finalize_shutdown(shutdown_stat::aborted, err);
				break;
			case flush_net_bio_stat::sys_err_unexpected:
				finalize_shutdown(shutdown_stat::sys_err_unexpected, err);
				break;
			case flush_net_bio_stat::sys_err_conn_failed:
				finalize_shutdown(shutdown_stat::sys_err_conn_failed, err);
				break;
			default:
				assert(false && "Not implemented");
				break;
			}
		};

		flush_net_bio(initiator::shutdown, std::move(flush_net_bio_cb));
	};

	auto fill_net_bio_wrapper = [&]<typename F>(F&& cb, bool handle_errors) {
		shutdown_ctx.initiated_bio_operation = true;

		auto fill_net_bio_cb = [this, cb = std::move(cb), handle_errors](
			int num_bytes_recv, fill_net_bio_stat stat, const void* err
		) {
			if (!handle_errors) {
				cb();
				return;
			}

			switch (stat) {
			case fill_net_bio_stat::ok:
				cb();
				break;
			case fill_net_bio_stat::aborted:
				finalize_shutdown(shutdown_stat::aborted, err);
				break;
			case fill_net_bio_stat::sys_err_unexpected:
				finalize_shutdown(shutdown_stat::sys_err_unexpected, err);
				break;
			case fill_net_bio_stat::sys_err_conn_failed:
				finalize_shutdown(shutdown_stat::sys_err_conn_failed, err);
				break;
			default:
				assert(false && "Not implemented");
				break;
			}
		};

		fill_net_bio(initiator::shutdown, std::move(fill_net_bio_cb));
	};

	shutdown_ctx.initiated_bio_operation = false;

	std::size_t num_bytes_pending = BIO_pending(net_bio);
	int rv;

	if (!shutdown_ctx.ssl_shutdown_complete && (rv = SSL_shutdown(ssl)) < 0) {
		std::size_t num_bytes_written = BIO_pending(net_bio) - num_bytes_pending;
		int ssl_err_code = SSL_get_error(ssl, rv);

		switch (ssl_err_code) {
		case SSL_ERROR_WANT_WRITE:
			flush_net_bio_wrapper(std::bind(&client_socket::continue_shutdown_if_possible, this),
				!flush_net_bio_ctx.aborting);
			break;
		case SSL_ERROR_WANT_READ:
			if (num_bytes_written > 0) {
				flush_net_bio_wrapper(
					std::bind(&client_socket::continue_shutdown_if_possible, this),
					!flush_net_bio_ctx.aborting);
			} else {
				fill_net_bio_wrapper(
					std::bind(&client_socket::continue_shutdown_if_possible, this),
					!fill_net_bio_ctx.aborting);
			}
			break;
		case SSL_ERROR_SSL:
		case SSL_ERROR_SYSCALL:
		{
			ssl_in_error = true;

			auto cb = [this, ssl_err_code, err_code = ERR_peek_error()]() {
				ssl_in_error_reported = true;
				err err = err::create(XSTR(SSL_shutdown), ssl_err_code, err_code);
				finalize_shutdown(shutdown_stat::ssl_err_unexpected, &err);
			};

			flush_net_bio_wrapper(std::move(cb), false);
			break;
		}
		default:
			assert(false && "Unexpected ssl error");
			break;
		}
	} else if (shutdown_ctx.step == shutdown_step::ssl_shutdown) {
		shutdown_ctx.ssl_shutdown_complete = true;

		flush_net_bio_wrapper([this]() {
			shutdown_ctx.step = shutdown_step::tcp_shutdown;
			continue_shutdown_if_possible();
		}, !flush_net_bio_ctx.aborting);
	} else {
		sys_err err;

		switch (socket.shutdown(&err)) {
		case net::client_socket::shutdown_stat::ok:
			finalize_shutdown(shutdown_stat::ok, nullptr);
			break;
		case net::client_socket::shutdown_stat::sys_err_conn_failed:
			finalize_shutdown(shutdown_stat::sys_err_conn_failed, &err);
			break;
		case net::client_socket::shutdown_stat::sys_err_unexpected:
			finalize_shutdown(shutdown_stat::sys_err_unexpected, &err);
			break;
		default:
			assert(false && "Not implemented");
			break;
		}
	}
}

void net::ssl::client_socket::finalize_handshake(handshake_stat stat, const void* err) {
	if (state != state::closing) {
		state = stat == handshake_stat::ok ? state::securely_connected : state::connected;
	}

	utils::move_and_empty_fn(handshake_ctx.cb)(stat, err);
}

void net::ssl::client_socket::finalize_send(send_stat stat, const void* err) {
	send_in_progress = false;
	send_incomplete = stat != send_stat::ok;

	if (!recv_in_progress) {
		if (state == state::closing) {
			send_ctx.cb(stat, err);
			state = state::closed;
			socket.close(std::move(close_cb));
		} else {
			utils::move_and_empty_fn(send_ctx.cb)(stat, err);
		}
	} else if (!ssl_in_error || !ssl_in_error_reported) {
		utils::move_and_empty_fn(send_ctx.cb)(stat, err);
	} else {
		send_ctx.cb(stat, err);
		abort_recv_internal();
	}
}

void net::ssl::client_socket::finalize_recv(int num_bytes_recv, recv_stat stat, const void* err) {
	recv_in_progress = false;

	if (!send_in_progress && !shutdown_in_progress) {
		if (state == state::closing) {
			recv_ctx.cb(num_bytes_recv, stat, err);
			state = state::closed;
			socket.close(std::move(close_cb));
		} else {
			utils::move_and_empty_fn(recv_ctx.cb)(num_bytes_recv, stat, err);
		}
	} else if (!ssl_in_error || !ssl_in_error_reported) {
		utils::move_and_empty_fn(recv_ctx.cb)(num_bytes_recv, stat, err);
	} else {
		recv_ctx.cb(num_bytes_recv, stat, err);
		abort_recv_internal();
		abort_shutdown_internal();
	}
}

void net::ssl::client_socket::finalize_shutdown(shutdown_stat stat, const void* err) {
	shutdown_in_progress = false;
	shutdown_complete = stat == shutdown_stat::ok;

	if (!recv_in_progress) {
		if (state == state::closing) {
			shutdown_ctx.cb(stat, err);
			state = state::closed;
			socket.close(std::move(close_cb));
		} else {
			utils::move_and_empty_fn(shutdown_ctx.cb)(stat, err);
		}
	} else if (!ssl_in_error || !ssl_in_error_reported) {
		utils::move_and_empty_fn(shutdown_ctx.cb)(stat, err);
	} else {
		shutdown_ctx.cb(stat, err);
		abort_recv_internal();
	}
}

void net::ssl::client_socket::continue_handshake_if_possible() {
	if (!handshake_ctx.aborted) {
		do_handshake_loop();
	} else {
		finalize_handshake(handshake_stat::aborted, nullptr);
	}
}

void net::ssl::client_socket::continue_send_if_possible() {
	if (!ssl_in_error && !send_ctx.aborted) {
		do_send_loop();
	} else {
		finalize_send(send_stat::aborted, nullptr);
	}
}

void net::ssl::client_socket::continue_recv_if_possible() {
	if (!ssl_in_error && !recv_ctx.aborted) {
		do_recv_loop();
	} else {
		finalize_recv(0, recv_stat::aborted, nullptr);
	}
}

void net::ssl::client_socket::continue_shutdown_if_possible() {
	if (!ssl_in_error && !shutdown_ctx.aborted) {
		do_shutdown_loop();
	} else {
		finalize_shutdown(shutdown_stat::aborted, nullptr);
	}
}

void net::ssl::client_socket::abort_send_internal() {
	if (!send_in_progress || send_ctx.aborted) {
		return;
	}

	send_ctx.aborted = true;

	if (send_ctx.initiated_bio_operation) {
		abort_bio_operation(initiator::send);
	} else {
		assert(thread::event_loop::instance().execute_async(
			std::bind(&client_socket::finalize_send, this, send_stat::aborted, nullptr)));
	}
}

void net::ssl::client_socket::abort_recv_internal() {
	if (!recv_in_progress || recv_ctx.aborted) {
		return;
	}

	recv_ctx.aborted = true;

	if (recv_ctx.initiated_bio_operation) {
		abort_bio_operation(initiator::recv);
	} else {
		assert(thread::event_loop::instance().execute_async(
			std::bind(&client_socket::finalize_recv, this, 0, recv_stat::aborted, nullptr)));
	}
}

void net::ssl::client_socket::abort_shutdown_internal() {
	if (!shutdown_in_progress || shutdown_ctx.aborted) {
		return;
	}

	shutdown_ctx.aborted = true;

	if (shutdown_ctx.initiated_bio_operation) {
		abort_bio_operation(initiator::shutdown);
	} else {
		assert(thread::event_loop::instance().execute_async(
			std::bind(&client_socket::finalize_shutdown, this, shutdown_stat::aborted, nullptr)));
	}
}

void net::ssl::client_socket::abort_bio_operation(initiator initiator) {
	if (flush_net_bio_ctx.cbs[(int)initiator]) {
		auto num_cbs = std::count_if(flush_net_bio_ctx.cbs.begin(), flush_net_bio_ctx.cbs.end(),
			[](const auto& cb) { return cb; });

		if (num_cbs == 1) {
			flush_net_bio_ctx.aborting = true;
			socket.abort_send();
		} else {
			auto cb = utils::move_and_empty_fn(flush_net_bio_ctx.cbs[(int)initiator]);
			assert(thread::event_loop::instance().execute_async(
				std::bind(std::move(cb), 0, flush_net_bio_stat::aborted, nullptr)));
		}
	} else if (fill_net_bio_ctx.cbs[(int)initiator]) {
		auto num_cbs = std::count_if(fill_net_bio_ctx.cbs.begin(), fill_net_bio_ctx.cbs.end(),
			[](const auto& cb) { return cb; });

		if (num_cbs == 1) {
			fill_net_bio_ctx.aborting = true;
			socket.abort_recv();
		} else {
			auto cb = utils::move_and_empty_fn(fill_net_bio_ctx.cbs[(int)initiator]);
			assert(thread::event_loop::instance().execute_async(
				std::bind(std::move(cb), 0, fill_net_bio_stat::aborted, nullptr)));
		}
	}
}

void net::ssl::client_socket::flush_net_bio(
	initiator initiator, std::function<void(int, flush_net_bio_stat, const void*)>&& cb
) {
	assert(!flush_net_bio_ctx.cbs[(int)initiator]);

	if (flush_net_bio_ctx.in_progress) {
		flush_net_bio_ctx.cbs[(int)initiator] = std::move(cb);
		return;
	}

	if (BIO_pending(net_bio) == 0) {
		cb(0, flush_net_bio_stat::ok, nullptr);
		return;
	}

	int num_bytes_read = BIO_read(net_bio, flush_net_bio_ctx.buf, flush_net_bio_ctx.buf_size);
	assert(num_bytes_read > 0);

	assert(BIO_write_all(ssl_bio, flush_net_bio_ctx.buf, num_bytes_read));

	flush_net_bio_ctx.in_progress = true;
	flush_net_bio_ctx.cbs[(int)initiator] = std::move(cb);

	auto send_all_cb = [this](
		int num_bytes_sent, net::client_socket::send_stat stat, sys_err* err
	) {
		auto invoke_cbs = [&](int num_bytes_sent, flush_net_bio_stat stat, const void* err) {
			auto cbs = std::move(flush_net_bio_ctx.cbs);

			std::fill(flush_net_bio_ctx.cbs.begin(), flush_net_bio_ctx.cbs.end(),
				std::function<void(int, flush_net_bio_stat, const void*)>());

			for (const auto& cb : cbs) {
				if (cb) {
					cb(num_bytes_sent, stat, err);
				}
			}
		};

		flush_net_bio_ctx.in_progress = false;
		flush_net_bio_ctx.aborting = false;

		assert(BIO_read(net_bio, flush_net_bio_ctx.buf, num_bytes_sent) == num_bytes_sent);

		switch (stat) {
		case net::client_socket::send_stat::ok:
			invoke_cbs(num_bytes_sent, flush_net_bio_stat::ok, err);
			break;
		case net::client_socket::send_stat::sys_err_unexpected:
			invoke_cbs(num_bytes_sent, flush_net_bio_stat::sys_err_unexpected, err);
			break;
		case net::client_socket::send_stat::sys_err_conn_failed:
			invoke_cbs(num_bytes_sent, flush_net_bio_stat::sys_err_conn_failed, err);
			break;
		case net::client_socket::send_stat::aborted:
			invoke_cbs(num_bytes_sent, flush_net_bio_stat::aborted, err);
			break;
		default:
			assert(false && "Not implemented");
			break;
		}
	};

	socket.send_all(flush_net_bio_ctx.buf, num_bytes_read, std::move(send_all_cb));
}

void net::ssl::client_socket::fill_net_bio(
	initiator initiator, std::function<void(int, fill_net_bio_stat, const void*)>&& cb
) {
	assert(!fill_net_bio_ctx.cbs[(int)initiator]);

	fill_net_bio_ctx.cbs[(int)initiator] = std::move(cb);

	if (fill_net_bio_ctx.in_progress) {
		return;
	}

	fill_net_bio_ctx.in_progress = true;

	std::size_t max_num_bytes_to_recv =
		std::min(fill_net_bio_ctx.buf_size, BIO_ctrl_get_write_guarantee(net_bio));

	auto recv_cb = [this](int num_bytes_recv, net::client_socket::recv_stat stat, sys_err* err) {
		auto invoke_cbs = [&](int num_bytes_recv, fill_net_bio_stat stat, const void* err) {
			auto cbs = std::move(fill_net_bio_ctx.cbs);

			std::fill(fill_net_bio_ctx.cbs.begin(), fill_net_bio_ctx.cbs.end(),
				std::function<void(int, fill_net_bio_stat, const void*)>());

			for (const auto& cb : cbs) {
				if (cb) {
					cb(num_bytes_recv, stat, err);
				}
			}
		};

		fill_net_bio_ctx.in_progress = false;
		fill_net_bio_ctx.aborting = false;

		assert(BIO_write_all(net_bio, fill_net_bio_ctx.buf, num_bytes_recv));

		switch (stat) {
		case net::client_socket::recv_stat::ok:
			if (num_bytes_recv == 0) {
				assert(BIO_shutdown_wr(net_bio));
			}

			invoke_cbs(num_bytes_recv, fill_net_bio_stat::ok, err);
			break;
		case net::client_socket::recv_stat::sys_err_unexpected:
			invoke_cbs(num_bytes_recv, fill_net_bio_stat::sys_err_unexpected, err);
			break;
		case net::client_socket::recv_stat::sys_err_conn_failed:
			invoke_cbs(num_bytes_recv, fill_net_bio_stat::sys_err_conn_failed, err);
			break;
		case net::client_socket::recv_stat::aborted:
			invoke_cbs(num_bytes_recv, fill_net_bio_stat::aborted, err);
			break;
		default:
			assert(false && "Not implemented");
			break;
		}
	};

	socket.recv(fill_net_bio_ctx.buf, (int)max_num_bytes_to_recv, std::move(recv_cb));
}

void net::ssl::client_socket::message_cb(
	int is_write, int version, int content_type,
	const void* buf, std::size_t len, SSL* ssl, void* arg
) {
	assert(this->ssl == ssl);

	// Used only for logging
}

int net::ssl::client_socket::new_session_cb(SSL* ssl, SSL_SESSION* session) {
	assert(this->ssl == ssl);

	// Do as if !IsCachingEnabled()

	return 0;
}

int net::ssl::client_socket::client_cert_request_cb(SSL* ssl, void* arg) {
	assert(this->ssl == ssl);

	// cert_requested = true;
	SSL_certs_clear(ssl);

	// Do as if OS_IOS is defined

	return 1;
}

ssl_verify_result_t net::ssl::client_socket::verify_cert_cb(SSL* ssl, std::uint8_t* out_alert) {
	assert(this->ssl == ssl);

	// TODO:
	// Port ssl_verify_result_t SSLClientSocketImpl::VerifyCert()? Honestly it seems pretty
	// complicated.
	// I think a better approach would be to create the SSL context using the TLS_method() instead
	// of TLS_with_buffers_method() to avoid dealing with this callback altogether.
	// For now, just accept the certificate unconditionally.

	return ssl_verify_result_t::ssl_verify_ok;
}

std::optional<net::ssl::client_socket> net::ssl::client_socket::create(
	ip_addr::version ver, const std::string& hostname, create_stat* stat, void* err
) {
	ip_addr local_ip_addr = { };
	local_ip_addr.ver = ver;
	return create(local_ip_addr, 0, hostname, stat, err);
}

std::optional<net::ssl::client_socket> net::ssl::client_socket::create(
	const ip_addr& local_ip_addr, unsigned short local_port, const std::string& hostname,
	create_stat* stat, void* err
) {
	create_stat dummy_stat;

	if (!stat) {
		stat = &dummy_stat;
	}

	std::optional<net::client_socket> socket = net::client_socket::create(
		local_ip_addr, local_port, (net::client_socket::create_stat*)stat, (sys_err*)err);
	std::unique_ptr<BIO, BIO_deleter> ssl_bio, net_bio;
	std::unique_ptr<SSL, SSL_deleter> ssl;

	if (!socket) {
		return std::nullopt;
	}

	BIO *ssl_bio_tmp, *net_bio_tmp;

	if (!BIO_new_bio_pair(&ssl_bio_tmp, ssl_bio_buf_size, &net_bio_tmp, net_bio_buf_size)) {
		*stat = create_stat::ssl_err_unexpected;
		err::create(XSTR(BIO_new_bio_pair), ERR_peek_error(), (ssl::err*)err);
		return std::nullopt;
	}

	ssl_bio.reset(ssl_bio_tmp);
	net_bio.reset(net_bio_tmp);

	ssl.reset(SSL_new(&ctx_mgr::instance().get_ctx()));

	if (!ssl) {
		*stat = create_stat::ssl_err_unexpected;
		err::create(XSTR(SSL_new), ERR_peek_error(), (ssl::err*)err);
		return std::nullopt;
	}

	if (!SSL_set_tlsext_host_name(ssl.get(), hostname.c_str())) {
		*stat = create_stat::ssl_err_unexpected;
		err::create(XSTR(SSL_set_tlsext_host_name), ERR_peek_error(), (ssl::err*)err);
		return std::nullopt;
	}

	BIO_up_ref(ssl_bio.get());
	SSL_set0_rbio(ssl.get(), ssl_bio.get());

	BIO_up_ref(ssl_bio.get());
	SSL_set0_wbio(ssl.get(), ssl_bio.get());

	if (!SSL_set_min_proto_version(ssl.get(), TLS1_VERSION)) {
		*stat = create_stat::ssl_err_unexpected;
		err::create(XSTR(SSL_set_min_proto_version), ERR_peek_error(), (ssl::err*)err);
		return std::nullopt;
	}

	if (!SSL_set_max_proto_version(ssl.get(), TLS1_3_VERSION)) {
		*stat = create_stat::ssl_err_unexpected;
		err::create(XSTR(SSL_set_max_proto_version), ERR_peek_error(), (ssl::err*)err);
		return std::nullopt;
	}

	SSL_set_early_data_enabled(ssl.get(), false);

	SSL_set_options(ssl.get(), SSL_OP_NO_COMPRESSION | SSL_OP_LEGACY_SERVER_CONNECT);
	SSL_clear_options(ssl.get(), 0);

	SSL_set_mode(ssl.get(), SSL_MODE_RELEASE_BUFFERS | SSL_MODE_CBC_RECORD_SPLITTING
		| SSL_MODE_ENABLE_FALSE_START);
	SSL_clear_mode(ssl.get(), 0);

	if (!SSL_set_strict_cipher_list(ssl.get(), "ALL::!aPSK:!ECDSA+SHA1:!3DES")) {
		*stat = create_stat::ssl_err_unexpected;
		err::create(XSTR(SSL_set_strict_cipher_list), ERR_peek_error(), (ssl::err*)err);
		return std::nullopt;
	}

    static const std::vector<uint16_t> verify_prefs = {
		SSL_SIGN_ECDSA_SECP256R1_SHA256,
		SSL_SIGN_RSA_PSS_RSAE_SHA256,
        SSL_SIGN_RSA_PKCS1_SHA256,
		SSL_SIGN_ECDSA_SECP384R1_SHA384,
        SSL_SIGN_RSA_PSS_RSAE_SHA384,
		SSL_SIGN_RSA_PKCS1_SHA384,
        SSL_SIGN_RSA_PSS_RSAE_SHA512,
		SSL_SIGN_RSA_PKCS1_SHA512
    };

	if (!SSL_set_verify_algorithm_prefs(ssl.get(), verify_prefs.data(), verify_prefs.size())) {
		*stat = create_stat::ssl_err_unexpected;
		err::create(XSTR(SSL_set_verify_algorithm_prefs), ERR_peek_error(), (ssl::err*)err);
		return std::nullopt;
	}

	// TODO: Application layer stuff shouldn't be hard coded
	static const std::vector<std::uint8_t> wire_protos = {
		2, 'h', '2',
		8, 'h', 't', 't', 'p', '/', '1', '.', '1'
	};

	if (SSL_set_alpn_protos(ssl.get(), wire_protos.data(), (unsigned int)wire_protos.size()) != 0) {
		*stat = create_stat::ssl_err_unexpected;
		err::create(XSTR(SSL_set_alpn_protos), ERR_peek_error(), (ssl::err*)err);
		return std::nullopt;
	}

	SSL_enable_signed_cert_timestamps(ssl.get());
	SSL_enable_ocsp_stapling(ssl.get());
	SSL_set_renegotiate_mode(ssl.get(), ssl_renegotiate_never);
	SSL_set_shed_handshake_config(ssl.get(), 1);
	SSL_set_connect_state(ssl.get());

	client_socket ssl_socket(std::move(socket.value()),
		ssl.release(), ssl_bio.release(), net_bio.release());

	*stat = create_stat::ok;

	return ssl_socket;
}
