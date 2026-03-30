#include <net/server_socket.h>

#include <functional> // std::function
#include <optional> // std::optional, std::nullopt
#include <utility> // std::move()
#include <cassert> // assert()
#include <macros.h>
#include <sys_err.h>
#include <utils.h>
#include <win/utils.h>
#include <win/RAII_SOCKET.h>
#include <net/ip_addr.h>
#include <net/client_socket.h>
#include <thread/event_loop.h>
#include <winsock2.h>

net::server_socket::server_socket(net::ip_addr&& ip_addr, unsigned short&& port, SOCKET&& socket) :
	state(state::created),
	ip_addr(std::move(ip_addr)),
	port(std::move(port)),
	socket(std::move(socket))
{

}

net::server_socket::server_socket(server_socket&& other) noexcept :
	state(std::move(other.state)),
	ip_addr(std::move(other.ip_addr)),
	port(std::move(other.port)),
	socket(std::move(other.socket)),
	accept_ctx(std::move(other.accept_ctx)),
	close_cb(std::move(other.close_cb))
{
	assert(!has_pending_io());

	other.state = state::moved;
}

net::server_socket::~server_socket() {
	assert(!has_pending_io());

	if (state == state::moved || state == state::closed) {
		return;
	}

	close([]() { });
}

const net::ip_addr& net::server_socket::get_ip_addr() {
	return ip_addr;
}

unsigned short net::server_socket::get_port() {
	return port;
}

bool net::server_socket::has_pending_io() {
	return state == state::accepting || state == state::closing;
}

void net::server_socket::accept(
	std::function<void(client_socket&&)>&& connect_cb, std::function<void(sys_err&&)>&& error_cb
) {
	assert(state == state::created);

	state = state::accepting;

	accept_ctx.connect_cb = std::move(connect_cb);
	accept_ctx.error_cb = std::move(error_cb);
	accept_ctx.completion_pkt.cb = [this](
		bool success, DWORD num_bytes_transferred, thread::event_loop::completion_pkt*
	) {
		accept_completion_cb(success, num_bytes_transferred);
	};

	accept_issue_accept();
}

void net::server_socket::close(std::function<void()>&& cb) {
	switch (state) {
	case state::created:
	case state::error:
		closesocket(socket);
		state = state::closed;
		cb();
		break;
	case state::accepting:
		state = state::closing;
		close_cb = std::move(cb);
		CancelIoEx((HANDLE)socket, &accept_ctx.completion_pkt.overlapped);
		break;
	default:
		assert(false && "close is not allowed in this state");
		break;
	}
}

std::optional<net::server_socket> net::server_socket::create(
	const net::ip_addr& ip_addr, unsigned short port, create_stat* stat, sys_err* err
) {
	create_stat dummy_stat;

	if (!stat) {
		stat = &dummy_stat;
	}

	win::RAII_SOCKET socket =
		WSASocket(ip_addr.get_af(), SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);

	if (socket == INVALID_SOCKET) {
		sys_err::create_from_last_err(XSTR(WSASocket), err);
		*stat = create_stat::sys_err_unexpected;
		return std::nullopt;
	}

	if (!thread::event_loop::instance().register_socket(socket, err)) {
		*stat = create_stat::sys_err_unexpected;
		return std::nullopt;
	}

	union {
		sockaddr addr_base;
		sockaddr_in addr_in4;
		sockaddr_in6 addr_in6;
	};
	int addrlen;

	if (ip_addr.ver == ip_addr::version::v4) {
		addr_in4 = { 0 };
		addr_in4.sin_family = AF_INET;
		addr_in4.sin_port = htons(port);
		ip_addr::convert(ip_addr, addr_in4.sin_addr);
		addrlen = sizeof(addr_in4);
	} else {
		addr_in6 = { 0 };
		addr_in6.sin6_family = AF_INET6;
		addr_in6.sin6_port = htons(port);
		ip_addr::convert(ip_addr, addr_in6.sin6_addr);
		addrlen = sizeof(addr_in6);
	}

	if (bind(socket, &addr_base, addrlen) == SOCKET_ERROR) {
		sys_err::create_from_last_err(XSTR(bind), err);

		switch (WSAGetLastError()) {
		case WSAEADDRINUSE:
			*stat = create_stat::sys_err_addr_in_use;
			break;
		case WSAEADDRNOTAVAIL:
			*stat = create_stat::sys_err_addr_not_avail;
			break;
		default:
			*stat = create_stat::sys_err_unexpected;
			break;
		}

		return std::nullopt;
	}

	if (listen(socket, SOMAXCONN) == SOCKET_ERROR) {
		sys_err::create_from_last_err(XSTR(listen), err);

		if (WSAGetLastError() == WSAEADDRINUSE) {
			*stat = create_stat::sys_err_addr_in_use;
		} else {
			*stat = create_stat::sys_err_unexpected;
		}

		return std::nullopt;
	}

	if (getsockname(socket, &addr_base, &addrlen) == SOCKET_ERROR) {
		sys_err::create_from_last_err(XSTR(getsockname), err);
		*stat = create_stat::sys_err_unexpected;
		return std::nullopt;
	}

	if (ip_addr.ver == ip_addr::version::v4) {
		port = ntohs(addr_in4.sin_port);
	} else {
		port = ntohs(addr_in6.sin6_port);
	}

	*stat = create_stat::ok;

	return server_socket(net::ip_addr(ip_addr), std::move(port), socket.release());
}

void net::server_socket::accept_issue_accept() {
	accept_context& ctx = accept_ctx;

	ctx.accept_socket =
		WSASocket(ip_addr.get_af(), SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);

	if (ctx.accept_socket == INVALID_SOCKET) {
		state = state::error;
		utils::move_and_empty_fn(ctx.error_cb)(sys_err::create_from_last_err(XSTR(WSASocket)));
		return;
	}

	ctx.completion_pkt.overlapped = { 0 };
	ctx.is_sync_err_completion = false;

	bool success = AcceptEx(socket, ctx.accept_socket, ctx.accept_out_buf, 0, accept_addr_size,
		accept_addr_size, &ctx.accept_num_bytes_recv, (OVERLAPPED*)&ctx.completion_pkt);

	if (!success && WSAGetLastError() != ERROR_IO_PENDING) {
		ctx.is_sync_err_completion = true;
		ctx.completion_pkt.cb(false, 0, &ctx.completion_pkt);
	}
}

void net::server_socket::accept_completion_cb(bool success, DWORD num_bytes_transferred) {
	accept_context& ctx = accept_ctx;

	if (state == state::closing) {
		closesocket(ctx.accept_socket);
		closesocket(socket);
		state = state::closed;
		utils::move_and_empty_fn(close_cb)();
		return;
	}

	if (!success) {
		if (!ctx.is_sync_err_completion) {
			win::utils::set_last_err(socket, ctx.completion_pkt.overlapped);
		}

		int err_code = WSAGetLastError();

		closesocket(ctx.accept_socket);

		switch (err_code) {
		case WSAECONNRESET: // Ignore, not a server error.
			accept_issue_accept();
			break;
		default:
			state = state::error;
			utils::move_and_empty_fn(ctx.error_cb)(sys_err::create(XSTR(AcceptEx), err_code));
			break;
		}

		return;
	}

	int rv = setsockopt(ctx.accept_socket, SOL_SOCKET,
		SO_UPDATE_ACCEPT_CONTEXT, (char*)&socket, sizeof(socket));

	if (rv == SOCKET_ERROR) {
		state = state::error;
		sys_err err = sys_err::create_from_last_err(XSTR(setsockopt));
		closesocket(ctx.accept_socket);
		utils::move_and_empty_fn(ctx.error_cb)(std::move(err));
		return;
	}

	std::optional<client_socket> client_socket = client_socket::create_raw(ctx.accept_socket);

	if (!client_socket) {
		// TODO: Reconsider not erroring out here. Maybe we should.
		// create_raw should never fail.
		closesocket(ctx.accept_socket);
		accept_issue_accept();
		return;
	}

	ctx.connect_cb(std::move(client_socket.value()));

	// Check if close() was invoked in connect_cb
	if (state == state::closing) {
		closesocket(socket);
		state = state::closed;
		utils::move_and_empty_fn(close_cb)();
		return;
	}

	accept_issue_accept();
}
