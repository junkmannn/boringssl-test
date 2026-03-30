#pragma once

#include <functional> // std::function
#include <optional> // std::optional
#include <sys_err.h>
#include <net/ip_addr.h>
#include <thread/event_loop.h>
#include <winsock2.h>

namespace net {

class client_socket {
public:
	enum class create_stat {
		ok,
		sys_err_unexpected,
		sys_err_addr_in_use,
		sys_err_addr_not_avail
	};

	enum class connect_stat {
		ok,
		aborted,
		sys_err_unexpected,
		sys_err_timed_out,
		sys_err_conn_refused,
		sys_err_unreachable,
		sys_err_bad_addr_or_port,
		sys_err_addr_in_use
	};

	enum class send_stat {
		ok,
		aborted,
		sys_err_unexpected,
		sys_err_conn_failed
	};

	enum class recv_stat {
		ok,
		aborted,
		sys_err_unexpected,
		sys_err_conn_failed
	};

	enum class shutdown_stat {
		ok,
		sys_err_unexpected,
		sys_err_conn_failed
	};

	client_socket(const client_socket&) = delete;
	client_socket(client_socket&& other) noexcept;
	~client_socket();
	client_socket& operator=(const client_socket&) = delete;
	client_socket& operator=(client_socket&&) = delete;
	const ip_addr& get_local_ip_addr();
	unsigned short get_local_port();
	const ip_addr* get_remote_ip_addr();
	const unsigned short* get_remote_port();
	long long get_total_num_bytes_sent(); // TODO: implement
	void connect(
		const ip_addr& remote_ip_addr, unsigned short remote_port,
		std::function<void(connect_stat, sys_err*)>&& cb
	);
	void abort_connect();
	void send(
		unsigned char* buf, int buf_size, std::function<void(int, send_stat, sys_err*)>&& cb
	);
	void send_all(
		unsigned char* buf, int buf_size, std::function<void(int, send_stat, sys_err*)>&& cb
	);
	void abort_send();
	void recv(
		unsigned char* buf, int buf_size, std::function<void(int, recv_stat, sys_err*)>&& cb
	);
	void abort_recv();
	shutdown_stat shutdown(sys_err* err = nullptr);
	void close(std::function<void()>&& cb);

	static std::optional<client_socket> create(
		ip_addr::version ver, create_stat* stat = nullptr, sys_err* err = nullptr
	);
	static std::optional<client_socket> create(
		const ip_addr& local_ip_addr, unsigned short local_port,
		create_stat* stat = nullptr, sys_err* err = nullptr
	);
	static std::optional<client_socket> create_raw(SOCKET socket, sys_err* err = nullptr);

private:
	enum class state {
		moved,
		created,
		connecting,
		connected,
		closing,
		closed
	};

	struct connect_context {
		std::function<void(connect_stat, sys_err*)> cb;
		union {
			sockaddr addr_base{};
			sockaddr_in addr_in4;
			sockaddr_in6 addr_in6;
		};
		int addrlen{};
		thread::event_loop::completion_pkt completion_pkt;
		bool is_sync_err_completion{};
	};

	struct send_context {
		std::function<void(int, send_stat, sys_err*)> cb;
		WSABUF buf{};
		thread::event_loop::completion_pkt completion_pkt;
		bool is_sync_err_completion{};
	};

	struct send_all_context {
		unsigned char* buf{};
		int buf_size{};
		std::function<void(int, send_stat, sys_err*)> cb;
		int num_bytes_sent{};
		bool aborted{};
	};

	struct recv_context {
		std::function<void(int, recv_stat, sys_err*)> cb;
		WSABUF buf{};
		DWORD flags{};
		thread::event_loop::completion_pkt completion_pkt;
		bool is_sync_err_completion{};
	};

	client_socket(ip_addr&& local_ip_addr, unsigned short&& local_port, SOCKET&& socket);
	client_socket(
		ip_addr&& local_ip_addr, unsigned short&& local_port,
		ip_addr&& remote_ip_addr, unsigned short&& remote_port,
		SOCKET&& socket
	);
	bool has_pending_io();
	void do_send_all_loop();
	void abort_connect_internal();
	void abort_send_internal();
	void abort_recv_internal();

	state state;
	bool send_in_progress;
	bool recv_in_progress;
	ip_addr local_ip_addr;
	unsigned short local_port;
	ip_addr remote_ip_addr;
	unsigned short remote_port;
	SOCKET socket;
	connect_context connect_ctx;
	send_context send_ctx;
	send_all_context send_all_ctx;
	recv_context recv_ctx;
	std::function<void()> close_cb;
};

}