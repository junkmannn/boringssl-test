#pragma once

#include <string> // std::string
#include <array> // std::array
#include <functional> // std::function
#include <optional> // std::optional
#include <cstddef> // std::size_t
#include <cstdint> // std::uint8_t
#include <sys_err.h>
#include <net/ip_addr.h>
#include <net/client_socket.h>
#include <openssl/ssl.h>

namespace net::ssl {

class client_socket {
public:
	enum class create_stat {
		ok,
		sys_err_unexpected,
		sys_err_addr_in_use,
		sys_err_addr_not_avail,
		ssl_err_unexpected
	};

	enum class connect_stat {
		ok,
		aborted,
		sys_err_unexpected,
		sys_err_timed_out,
		sys_err_conn_refused,
		sys_err_unreachable,
		sys_err_bad_addr_or_port,
		sys_err_addr_in_use,
		sys_err_conn_failed
	};

	enum class handshake_stat {
		ok,
		aborted,
		sys_err_unexpected,
		sys_err_conn_failed,
		ssl_err_unexpected
	};

	enum class send_stat {
		ok,
		aborted,
		sys_err_unexpected,
		sys_err_conn_failed,
		ssl_err_unexpected
	};

	enum class recv_stat {
		ok,
		aborted,
		sys_err_unexpected,
		sys_err_conn_failed,
		ssl_err_unexpected
	};

	enum class shutdown_stat {
		ok,
		aborted,
		sys_err_unexpected,
		sys_err_conn_failed,
		ssl_err_unexpected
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
	void connect(
		const ip_addr& remote_ip_addr, unsigned short remote_port,
		std::function<void(connect_stat, sys_err*)>&& cb
	);
	void abort_connect();
	void handshake(std::function<void(handshake_stat, const void*)>&& cb);
	void abort_handshake();
	void send(
		unsigned char* buf, int buf_size, std::function<void(send_stat, const void*)>&& cb
	);
	void abort_send();
	void recv(
		unsigned char* buf, int buf_size, std::function<void(int, recv_stat, const void*)>&& cb
	);
	void abort_recv();
	void shutdown(std::function<void(shutdown_stat, const void*)>&& cb);
	void abort_shutdown();
	void close(std::function<void()>&& cb);

	static std::optional<client_socket> create(
		ip_addr::version ver, const std::string& hostname, create_stat* stat = nullptr,
		void* err = nullptr
	);
	static std::optional<client_socket> create(
		const ip_addr& local_ip_addr, unsigned short local_port, const std::string& hostname,
		create_stat* stat = nullptr, void* err = nullptr
	);

private:
	friend class ctx_mgr;

	static constexpr std::size_t ssl_bio_buf_size = 17 * 1024;
	static constexpr std::size_t net_bio_buf_size = 17 * 1024;
	static constexpr std::size_t num_initiators = 4;

	enum class state {
		moved,
		created,
		connecting,
		connected,
		handshaking,
		securely_connected,
		closing,
		closed
	};

	enum class flush_net_bio_stat {
		ok,
		aborted,
		sys_err_unexpected,
		sys_err_conn_failed
	};

	enum class fill_net_bio_stat {
		ok,
		aborted,
		sys_err_unexpected,
		sys_err_conn_failed
	};

	enum class initiator {
		handshake,
		send,
		recv,
		shutdown
	};

	enum class shutdown_step {
		ssl_shutdown,
		tcp_shutdown
	};

	struct handshake_context {
		std::function<void(handshake_stat, const void*)> cb;
		bool aborted{};
	};

	struct send_context {
		std::function<void(send_stat, const void*)> cb;
		bool aborted{};
		unsigned char* buf{};
		int buf_size{};
		bool initiated_bio_operation{};
		bool ssl_write_complete{};
		long long ssl_write_completely_flushed_at{};
	};

	struct recv_context {
		std::function<void(int, recv_stat, const void*)> cb;
		bool aborted{};
		unsigned char* buf{};
		int buf_size{};
		bool initiated_bio_operation{};
	};

	struct shutdown_context {
		std::function<void(shutdown_stat, const void*)> cb;
		bool aborted{};
		shutdown_step step{};
		bool initiated_bio_operation{};
		bool ssl_shutdown_complete{};
	};

	struct flush_net_bio_context {
		static constexpr std::size_t buf_size = ssl_bio_buf_size;
		unsigned char buf[buf_size]{};
		bool in_progress{};
		bool aborting{};
		std::array<std::function<void(int, flush_net_bio_stat, const void*)>, num_initiators> cbs;
	};

	struct fill_net_bio_context {
		static constexpr std::size_t buf_size = net_bio_buf_size;
		unsigned char buf[buf_size]{};
		bool in_progress{};
		bool aborting{};
		std::array<std::function<void(int, fill_net_bio_stat, const void*)>, num_initiators> cbs;
	};

	client_socket(net::client_socket&& socket, SSL*&& ssl, BIO*&& ssl_bio, BIO*&& net_bio);
	bool has_pending_io();
	void do_handshake_loop();
	void do_send_loop();
	void do_recv_loop();
	void do_shutdown_loop();
	void finalize_handshake(handshake_stat stat, const void* err);
	void finalize_send(send_stat stat, const void* err);
	void finalize_recv(int num_bytes_recv, recv_stat stat, const void* err);
	void finalize_shutdown(shutdown_stat stat, const void* err);
	void continue_handshake_if_possible();
	void continue_send_if_possible();
	void continue_recv_if_possible();
	void continue_shutdown_if_possible();
	void abort_send_internal();
	void abort_recv_internal();
	void abort_shutdown_internal();
	void abort_bio_operation(initiator initiator);
	void flush_net_bio(
		initiator initiator, std::function<void(int, flush_net_bio_stat, const void*)>&& cb
	);
	void fill_net_bio(
		initiator initiator, std::function<void(int, fill_net_bio_stat, const void*)>&& cb
	);
	void message_cb(
		int is_write, int version, int content_type,
		const void* buf, std::size_t len, SSL* ssl, void* arg
	);
	int new_session_cb(SSL* ssl, SSL_SESSION* session);
	int client_cert_request_cb(SSL* ssl, void* arg);
	ssl_verify_result_t verify_cert_cb(SSL* ssl, std::uint8_t* out_alert);

	state state;
	bool ssl_in_error;
	bool ssl_in_error_reported;
	bool send_in_progress;
	bool send_incomplete;
	bool recv_in_progress;
	bool shutdown_in_progress;
	bool shutdown_complete;
	net::client_socket socket;
	SSL* ssl;
	BIO* ssl_bio;
	BIO* net_bio;
	handshake_context handshake_ctx;
	send_context send_ctx;
	recv_context recv_ctx;
	shutdown_context shutdown_ctx;
	flush_net_bio_context flush_net_bio_ctx;
	fill_net_bio_context fill_net_bio_ctx;
	std::function<void()> close_cb;
};

}
