#include <net/client_socket.h>

#include <functional> // std::function
#include <optional> // std::optional, std::nullopt
#include <utility> // std::move()
#include <cassert> // assert()
#include <macros.h>
#include <sys_err.h>
#include <utils.h>
#include <win/RAII_SOCKET.h>
#include <win/utils.h>
#include <net/ip_addr.h>
#include <thread/event_loop.h>
#include <winsock2.h>

net::client_socket::client_socket(
	ip_addr&& local_ip_addr, unsigned short&& local_port, SOCKET&& socket
) :
	state(state::created),
	send_in_progress(false),
	recv_in_progress(false),
	local_ip_addr(std::move(local_ip_addr)),
	local_port(std::move(local_port)),
	remote_ip_addr(),
	remote_port(),
	socket(std::move(socket))
{

}

net::client_socket::client_socket(
	ip_addr&& local_ip_addr, unsigned short&& local_port,
	ip_addr&& remote_ip_addr, unsigned short&& remote_port,
	SOCKET&& socket
) :
	state(state::connected),
	send_in_progress(false),
	recv_in_progress(false),
	local_ip_addr(std::move(local_ip_addr)),
	local_port(std::move(local_port)),
	remote_ip_addr(std::move(remote_ip_addr)),
	remote_port(std::move(remote_port)),
	socket(std::move(socket))
{

}

net::client_socket::client_socket(client_socket&& other) noexcept :
	state(std::move(other.state)),
	send_in_progress(std::move(other.send_in_progress)),
	recv_in_progress(std::move(other.recv_in_progress)),
	local_ip_addr(std::move(other.local_ip_addr)),
	local_port(std::move(other.local_port)),
	remote_ip_addr(std::move(other.remote_ip_addr)),
	remote_port(std::move(other.remote_port)),
	socket(std::move(other.socket)),
	connect_ctx(std::move(other.connect_ctx)),
	send_ctx(std::move(other.send_ctx)),
	send_all_ctx(std::move(other.send_all_ctx)),
	recv_ctx(std::move(other.recv_ctx)),
	close_cb(std::move(other.close_cb))
{
	assert(!has_pending_io());

	other.state = state::moved;
}

net::client_socket::~client_socket() {
	assert(!has_pending_io());

	if (state == state::moved || state == state::closed) {
		return;
	}

	closesocket(socket);
}

const net::ip_addr& net::client_socket::get_local_ip_addr() {
	return local_ip_addr;
}

unsigned short net::client_socket::get_local_port() {
	return local_port;
}

const net::ip_addr* net::client_socket::get_remote_ip_addr() {
	switch (state) {
	case state::connecting:
	case state::connected:
	case state::closing:
	case state::closed:
		return &remote_ip_addr;
	}

	return nullptr;
}

const unsigned short* net::client_socket::get_remote_port() {
	switch (state) {
	case state::connecting:
	case state::connected:
	case state::closing:
	case state::closed:
		return &remote_port;
	}

	return nullptr;
}

long long net::client_socket::get_total_num_bytes_sent() {
	return 0; // TODO: implement
}

bool net::client_socket::has_pending_io() {
	return state == state::connecting || state == state::closing
		|| send_in_progress || recv_in_progress;
}

void net::client_socket::connect(
	const ip_addr& remote_ip_addr, unsigned short remote_port,
	std::function<void(connect_stat, sys_err*)>&& cb
) {
	assert(state == state::created);
	assert(local_ip_addr.ver == remote_ip_addr.ver);
	assert(!connect_ctx.cb);

	connect_context& ctx = connect_ctx;

	sys_err err;
	LPFN_CONNECTEX connectEx = win::utils::get_ConnectEx(socket, &err);

	if (!connectEx) {
		cb(connect_stat::sys_err_unexpected, &err);
		return;
	}

	if (remote_ip_addr.ver == ip_addr::version::v4) {
		ctx.addr_in4 = { 0 };
		ctx.addr_in4.sin_family = AF_INET;
		ctx.addr_in4.sin_port = htons(remote_port);
		ip_addr::convert(remote_ip_addr, ctx.addr_in4.sin_addr);
		ctx.addrlen = sizeof(ctx.addr_in4);
	} else {
		ctx.addr_in6 = { 0 };
		ctx.addr_in6.sin6_family = AF_INET6;
		ctx.addr_in6.sin6_port = htons(remote_port);
		ip_addr::convert(remote_ip_addr, ctx.addr_in6.sin6_addr);
		ctx.addrlen = sizeof(ctx.addr_in6);
	}

	ctx.cb = std::move(cb);
	ctx.is_sync_err_completion = false;
	ctx.completion_pkt.overlapped = { 0 };
	ctx.completion_pkt.cb = [this](bool success, DWORD, thread::event_loop::completion_pkt*) {
		connect_context& ctx = connect_ctx;

		if (!success) {
			if (!ctx.is_sync_err_completion) {
				win::utils::set_last_err(socket, ctx.completion_pkt.overlapped);
			}

			connect_stat stat;
			sys_err err = sys_err::create_from_last_err("ConnectEx");

			switch (WSAGetLastError()) {
			case ERROR_OPERATION_ABORTED:
				stat = connect_stat::aborted;
				break;
			case WSAETIMEDOUT:
				stat = connect_stat::sys_err_timed_out;
				break;
			case WSAECONNREFUSED:
				stat = connect_stat::sys_err_conn_refused;
				break;
			case WSAENETUNREACH:
			case WSAEHOSTUNREACH:
				stat = connect_stat::sys_err_unreachable;
				break;
			case WSAEADDRNOTAVAIL:
				stat = connect_stat::sys_err_bad_addr_or_port;
				break;
			case WSAEADDRINUSE:
				stat = connect_stat::sys_err_addr_in_use;
				break;
			default:
				stat = connect_stat::sys_err_unexpected;
				break;
			}

			if (state == state::closing) {
				ctx.cb(stat, &err);
				closesocket(socket);
				state = state::closed;
				utils::move_and_empty_fn(close_cb)();
			} else {
				state = state::created;
				utils::move_and_empty_fn(ctx.cb)(stat, &err);
			}

			return;
		}

		if (state == state::closing) {
			ctx.cb(connect_stat::aborted, nullptr);
			closesocket(socket);
			state = state::closed;
			utils::move_and_empty_fn(close_cb)();
			return;
		}

		// TODO: Problem... if this fails, we set the state back to created, however connectEx
		// must not be retried because it already succeeded.
		int rv = setsockopt(socket, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, nullptr, 0);

		if (rv == SOCKET_ERROR) {
			state = state::created;
			sys_err err = sys_err::create_from_last_err(XSTR(setsockopt));
			utils::move_and_empty_fn(ctx.cb)(connect_stat::sys_err_unexpected, &err);
			return;
		}

		// TODO: Problem... Same as above. But this time both connectEx and setsockopt succeeded
		// and shouldn't be retried.
		if (getsockname(socket, &ctx.addr_base, &ctx.addrlen) == SOCKET_ERROR) {
			state = state::created;
			sys_err err = sys_err::create_from_last_err(XSTR(getsockname));
			utils::move_and_empty_fn(ctx.cb)(connect_stat::sys_err_unexpected, &err);
			return;
		}

		if (local_ip_addr.ver == ip_addr::version::v4) {
			ip_addr::convert(ctx.addr_in4.sin_addr, local_ip_addr);
			local_port = ntohs(ctx.addr_in4.sin_port);
		} else {
			ip_addr::convert(ctx.addr_in6.sin6_addr, local_ip_addr);
			local_port = ntohs(ctx.addr_in6.sin6_port);
		}

		state = state::connected;

		utils::move_and_empty_fn(ctx.cb)(connect_stat::ok, nullptr);
	};

	this->remote_ip_addr = remote_ip_addr;
	this->remote_port = remote_port;

	state = state::connecting;

	bool success = connectEx(socket, &ctx.addr_base, ctx.addrlen,
		nullptr, 0, nullptr, (OVERLAPPED*)&ctx.completion_pkt);

	if (!success && WSAGetLastError() != ERROR_IO_PENDING) {
		ctx.is_sync_err_completion = true;
		ctx.completion_pkt.cb(false, 0, &ctx.completion_pkt);
	}
}

void net::client_socket::abort_connect() {
	assert(state == state::connecting);

	abort_connect_internal();
}

void net::client_socket::send(
	unsigned char* buf, int buf_size, std::function<void(int, send_stat, sys_err*)>&& cb
) {
	assert(state == state::connected);
	assert(!send_in_progress);
	assert(buf);
	assert(buf_size >= 0);
	assert(!send_ctx.cb);

	send_context& ctx = send_ctx;

	ctx.cb = std::move(cb);
	ctx.buf = { (ULONG)buf_size, (char*)buf };
	ctx.is_sync_err_completion = false;
	ctx.completion_pkt.overlapped = { 0 };
	ctx.completion_pkt.cb = [this](
		bool success, DWORD num_bytes_transferred, thread::event_loop::completion_pkt*
	) {
		send_context& ctx = send_ctx;

		send_in_progress = false;

		send_stat stat = send_stat::ok;
		sys_err* err = nullptr;
		sys_err err_storage;

		if (!success) {
			if (!ctx.is_sync_err_completion) {
				win::utils::set_last_err(socket, ctx.completion_pkt.overlapped);
			}

			err = &err_storage;
			err_storage = sys_err::create_from_last_err(XSTR(WSASend));

			switch (WSAGetLastError()) {
			case ERROR_OPERATION_ABORTED:
				stat = send_stat::aborted;
				break;
			case WSAECONNABORTED:
			case WSAECONNRESET:
			case WSAENETRESET:
				stat = send_stat::sys_err_conn_failed;
				break;
			default:
				stat = send_stat::sys_err_unexpected;
				break;
			}
		}

		if (state == state::closing && !recv_in_progress) {
			ctx.cb(num_bytes_transferred, stat, err);
			closesocket(socket);
			state = state::closed;
			utils::move_and_empty_fn(close_cb)();
		} else {
			utils::move_and_empty_fn(ctx.cb)(num_bytes_transferred, stat, err);
		}
	};

	send_in_progress = true;

	int rv = WSASend(socket, &ctx.buf, 1, nullptr, 0, (OVERLAPPED*)&ctx.completion_pkt, nullptr);

	if (rv == SOCKET_ERROR && WSAGetLastError() != ERROR_IO_PENDING) {
		ctx.is_sync_err_completion = true;
		ctx.completion_pkt.cb(false, 0, &ctx.completion_pkt);
	}
}

void net::client_socket::send_all(
	unsigned char* buf, int buf_size, std::function<void(int, send_stat, sys_err*)>&& cb
) {
	assert(state == state::connected);
	assert(!send_in_progress);
	assert(buf);
	assert(buf_size >= 0);
	assert(!send_all_ctx.cb);

	send_all_ctx = {
		buf,
		buf_size,
		std::move(cb),
		0,
		false
	};

	do_send_all_loop();
}

void net::client_socket::abort_send() {
	assert(state == state::connected);

	abort_send_internal();
}

void net::client_socket::recv(
	unsigned char* buf, int buf_size, std::function<void(int, recv_stat, sys_err*)>&& cb
) {
	assert(state == state::connected);
	assert(!recv_in_progress);
	assert(buf);
	assert(buf_size >= 0);
	assert(!recv_ctx.cb);

	recv_context& ctx = recv_ctx;

	ctx.cb = std::move(cb);
	ctx.buf = { (ULONG)buf_size, (char*)buf };
	ctx.flags = 0;
	ctx.is_sync_err_completion = false;
	ctx.completion_pkt.overlapped = { 0 };
	ctx.completion_pkt.cb = [this](
		bool success, DWORD num_bytes_transferred, thread::event_loop::completion_pkt*
	) {
		recv_context& ctx = recv_ctx;

		recv_in_progress = false;

		recv_stat stat = recv_stat::ok;
		sys_err* err = nullptr;
		sys_err err_storage;

		if (!success) {
			if (!ctx.is_sync_err_completion) {
				win::utils::set_last_err(socket, ctx.completion_pkt.overlapped);
			}

			err = &err_storage;
			err_storage = sys_err::create_from_last_err(XSTR(WSARecv));

			switch (WSAGetLastError()) {
			case ERROR_OPERATION_ABORTED:
				stat = recv_stat::aborted;
				break;
			case WSAECONNABORTED:
			case WSAECONNRESET:
			case WSAENETRESET:
			case WSAETIMEDOUT:
				stat = recv_stat::sys_err_conn_failed;
				break;
			default:
				stat = recv_stat::sys_err_unexpected;
				break;
			}
		}

		if (state == state::closing && !send_in_progress) {
			ctx.cb(num_bytes_transferred, stat, err);
			closesocket(socket);
			state = state::closed;
			utils::move_and_empty_fn(close_cb)();
		} else {
			utils::move_and_empty_fn(ctx.cb)(num_bytes_transferred, stat, err);
		}
	};

	recv_in_progress = true;

	int rv = WSARecv(socket, &ctx.buf, 1, nullptr, &ctx.flags,
		(OVERLAPPED*)&ctx.completion_pkt, nullptr);

	if (rv == SOCKET_ERROR && WSAGetLastError() != ERROR_IO_PENDING) {
		ctx.is_sync_err_completion = true;
		ctx.completion_pkt.cb(false, 0, &ctx.completion_pkt);
	}
}

void net::client_socket::abort_recv() {
	assert(state == state::connected);

	abort_recv_internal();
}

net::client_socket::shutdown_stat net::client_socket::shutdown(sys_err* err) {
	assert(state == state::connected);

	if (::shutdown(socket, SD_SEND) == SOCKET_ERROR) {
		sys_err::create_from_last_err(XSTR(shutdown), err);

		switch (WSAGetLastError()) {
		case WSAECONNABORTED:
		case WSAECONNRESET:
			return shutdown_stat::sys_err_conn_failed;
		default:
			return shutdown_stat::sys_err_unexpected;
		}
	}

	return shutdown_stat::ok;
}

void net::client_socket::close(std::function<void()>&& cb) {
	switch (state) {
	case state::created:
		closesocket(socket);
		state = state::closed;
		cb();
		break;
	case state::connecting:
		state = state::closing;
		close_cb = std::move(cb);
		abort_connect_internal();
		break;
	case state::connected:
		if (!send_in_progress && !recv_in_progress) {
			closesocket(socket);
			state = state::closed;
			cb();
			return;
		}

		state = state::closing;
		close_cb = std::move(cb);

		abort_send_internal();
		abort_recv_internal();
		break;
	default:
		assert(false && "close is not allowed in this state");
		break;
	}
}

void net::client_socket::do_send_all_loop() {
	auto cb = [this](int num_bytes_sent, send_stat stat, sys_err* err) {
		send_all_ctx.num_bytes_sent += num_bytes_sent;

		if (stat == send_stat::ok && send_all_ctx.num_bytes_sent < send_all_ctx.buf_size) {
			if (send_all_ctx.aborted) {
				utils::move_and_empty_fn(send_all_ctx.cb)(
					send_all_ctx.num_bytes_sent, send_stat::aborted, nullptr);
			} else {
				do_send_all_loop();
			}
		} else {
			utils::move_and_empty_fn(send_all_ctx.cb)(send_all_ctx.num_bytes_sent, stat, err);
		}
	};

	send(send_all_ctx.buf + send_all_ctx.num_bytes_sent,
		send_all_ctx.buf_size - send_all_ctx.num_bytes_sent, std::move(cb));
}

void net::client_socket::abort_connect_internal() {
	CancelIoEx((HANDLE)socket, &connect_ctx.completion_pkt.overlapped);
}

void net::client_socket::abort_send_internal() {
	if (send_in_progress) {
		send_all_ctx.aborted = true;
		CancelIoEx((HANDLE)socket, &send_ctx.completion_pkt.overlapped);
	}
}

void net::client_socket::abort_recv_internal() {
	if (recv_in_progress) {
		CancelIoEx((HANDLE)socket, &recv_ctx.completion_pkt.overlapped);
	}
}

std::optional<net::client_socket> net::client_socket::create(
	ip_addr::version ver, create_stat* stat, sys_err* err
) {
	ip_addr local_ip_addr = { };
	local_ip_addr.ver = ver;
	return create(local_ip_addr, 0);
}

std::optional<net::client_socket> net::client_socket::create(
	const ip_addr& local_ip_addr, unsigned short local_port, create_stat* stat, sys_err* err
) {
	create_stat dummy_stat;

	if (!stat) {
		stat = &dummy_stat;
	}

	win::RAII_SOCKET socket = WSASocket(local_ip_addr.get_af(), SOCK_STREAM,
		IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);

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

	if (local_ip_addr.ver == ip_addr::version::v4) {
		addr_in4 = { 0 };
		addr_in4.sin_family = AF_INET;
		addr_in4.sin_port = htons(local_port);
		ip_addr::convert(local_ip_addr, addr_in4.sin_addr);
		addrlen = sizeof(addr_in4);
	} else {
		addr_in6 = { 0 };
		addr_in6.sin6_family = AF_INET6;
		addr_in6.sin6_port = htons(local_port);
		ip_addr::convert(local_ip_addr, addr_in6.sin6_addr);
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

	linger linger = { 0 };
	linger.l_onoff = true;
	linger.l_linger = 0;

	int rv = setsockopt(socket, SOL_SOCKET, SO_LINGER, (char*)&linger, sizeof(linger));

	if (rv == SOCKET_ERROR) {
		sys_err::create_from_last_err(XSTR(setsockopt), err);
		*stat = create_stat::sys_err_unexpected;
		return std::nullopt;
	}

	*stat = create_stat::ok;

	return client_socket(ip_addr(local_ip_addr), std::move(local_port), socket.release());
}

std::optional<net::client_socket> net::client_socket::create_raw(SOCKET socket, sys_err* err) {
	union {
		SOCKADDR_STORAGE storage;
		sockaddr base;
		sockaddr_in in4;
		sockaddr_in6 in6;
	} local_addr, remote_addr;
	int addrlen = sizeof(SOCKADDR_STORAGE);

	if (getsockname(socket, &local_addr.base, &addrlen) == SOCKET_ERROR) {
		sys_err::create_from_last_err(XSTR(getsockname), err);
		return std::nullopt;
	}

	if (getpeername(socket, &remote_addr.base, &addrlen) == SOCKET_ERROR) {
		sys_err::create_from_last_err(XSTR(getpeername), err);
		return std::nullopt;
	}

	ip_addr local_ip_addr, remote_ip_addr;
	unsigned short local_port, remote_port;

	if (local_addr.base.sa_family == AF_INET) {
		ip_addr::convert(local_addr.in4.sin_addr, local_ip_addr);
		local_port = ntohs(local_addr.in4.sin_port);
		ip_addr::convert(remote_addr.in4.sin_addr, remote_ip_addr);
		remote_port = ntohs(remote_addr.in4.sin_port);
	} else {
		ip_addr::convert(local_addr.in6.sin6_addr, local_ip_addr);
		local_port = ntohs(local_addr.in6.sin6_port);
		ip_addr::convert(remote_addr.in6.sin6_addr, remote_ip_addr);
		remote_port = ntohs(remote_addr.in6.sin6_port);
	}

	return client_socket(std::move(local_ip_addr), std::move(local_port),
		std::move(remote_ip_addr), std::move(remote_port), std::move(socket));
}
