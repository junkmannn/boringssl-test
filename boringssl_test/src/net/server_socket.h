#pragma once

#include <functional> // std::function
#include <optional> // std::optional
#include <sys_err.h>
#include <net/ip_addr.h>
#include <net/client_socket.h>
#include <thread/event_loop.h>
#include <winsock2.h>

namespace net {

class server_socket {
public:
	enum class create_stat {
		ok,
		sys_err_unexpected,
		sys_err_addr_in_use,
		sys_err_addr_not_avail
	};

	server_socket(const server_socket&) = delete;
	server_socket(server_socket&& other) noexcept;
	~server_socket();
	server_socket& operator=(const server_socket&) = delete;
	server_socket& operator=(server_socket&&) = delete;
	const ip_addr& get_ip_addr();
	unsigned short get_port();
	void accept(
		std::function<void(client_socket&&)>&& connect_cb,
		std::function<void(sys_err&&)>&& error_cb
	);
	void close(std::function<void()>&& cb);

	static std::optional<server_socket> create(
		const ip_addr& ip_addr, unsigned short port,
		create_stat* stat = nullptr, sys_err* err = nullptr
	);

private:
	static constexpr DWORD accept_addr_size = sizeof(SOCKADDR_STORAGE) + 16;

	enum class state {
		moved,
		created,
		accepting,
		error,
		closing,
		closed
	};

	struct accept_context {
		std::function<void(client_socket&&)> connect_cb;
		std::function<void(sys_err&&)> error_cb;
		SOCKET accept_socket{};
		char accept_out_buf[accept_addr_size * 2]{};
		DWORD accept_num_bytes_recv{};
		thread::event_loop::completion_pkt completion_pkt;
		bool is_sync_err_completion{};
	};

	server_socket(ip_addr&& ip_addr, unsigned short&& port, SOCKET&& socket);
	bool has_pending_io();
	void accept_issue_accept();
	void accept_completion_cb(bool success, DWORD num_bytes_transferred);

	state state;
	ip_addr ip_addr;
	unsigned short port;
	SOCKET socket;
	accept_context accept_ctx;
	std::function<void()> close_cb;
};

}
