#include <cstdlib> // EXIT_SUCCESS, EXIT_FAILURE
#include <thread/event_loop.h>
#include <win/utils.h>

#include <string>
#include <utility>
#include <optional>
#include <sys_err.h>
#include <net/ip_addr.h>
#include <net/ssl/ssl_ctx_mgr.h>
#include <net/ssl/ssl_err.h>
#include <net/ssl/ssl_client_socket.h>

static void event_loop_main();

int main() {
	if (!thread::event_loop::instance().start(event_loop_main)) {
		return EXIT_FAILURE;
	}

	return EXIT_SUCCESS;
}

void event_loop_main() {
	if (!win::utils::init_winsock()) {
		thread::event_loop::instance().stop();
		return;
	}

	if (!net::ssl::ctx_mgr::instance().init()) {
		thread::event_loop::instance().stop();
		return;
	}

	/*
	net::ip_addr local_ip_addr;
	local_ip_addr.ver = net::ip_addr::version::v4;
	local_ip_addr.v4[0] = 127;
	local_ip_addr.v4[1] = 0;
	local_ip_addr.v4[2] = 0;
	local_ip_addr.v4[3] = 1;
	unsigned short local_port = 0;

	net::ip_addr remote_ip_addr;
	remote_ip_addr.ver = net::ip_addr::version::v4;
	remote_ip_addr.v4[0] = 127;
	remote_ip_addr.v4[1] = 0;
	remote_ip_addr.v4[2] = 0;
	remote_ip_addr.v4[3] = 1;
	unsigned short remote_port = 8000;

	std::string hostname = "localhost";
	*/


	net::ip_addr local_ip_addr;
	local_ip_addr.ver = net::ip_addr::version::v4;
	local_ip_addr.v4[0] = 192;
	local_ip_addr.v4[1] = 168;
	local_ip_addr.v4[2] = 2;
	local_ip_addr.v4[3] = 22;
	unsigned short local_port = 0;

	net::ip_addr remote_ip_addr;
	remote_ip_addr.ver = net::ip_addr::version::v4;
	remote_ip_addr.v4[0] = 172;
	remote_ip_addr.v4[1] = 217;
	remote_ip_addr.v4[2] = 13;
	remote_ip_addr.v4[3] = 142;
	unsigned short remote_port = 443;

	std::string hostname = "google.com";


	net::ssl::client_socket::create_stat create_stat;
	union {
		net::ssl::err ssl;
		sys_err sys;
	} err;

	std::optional<net::ssl::client_socket> opt_socket =
		net::ssl::client_socket::create(local_ip_addr, local_port, hostname, &create_stat, &err);

	if (!opt_socket) {
		thread::event_loop::instance().stop();
		return;
	}

	net::ssl::client_socket* socket = new net::ssl::client_socket(std::move(opt_socket.value()));

	auto cb = [socket](net::ssl::client_socket::connect_stat stat, void* err) {
		if (stat != net::ssl::client_socket::connect_stat::ok) {
			return;
		}

		unsigned char* buf = new unsigned char[10000000];
		auto cb = [](net::ssl::client_socket::send_stat, const void*) {

		};

		socket->send(buf, 10000000, cb);
	};

	socket->connect(remote_ip_addr, remote_port, cb);

	// socket->close([socket]() {
	// 	delete socket;
	// });
}
