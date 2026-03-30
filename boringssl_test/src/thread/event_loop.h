#pragma once

#include <functional> // std::function
#include <cassert> // assert()
#include <macros.h>
#include <sys_err.h>
#include <windows.h>
#include <winsock2.h>

namespace thread {

class event_loop {
public:
	struct completion_pkt {
		OVERLAPPED overlapped{};
		std::function<void(bool, DWORD, completion_pkt*)> cb;
	};

	event_loop(const event_loop&) = delete;
	event_loop(event_loop&&) = delete;
	~event_loop();
	event_loop& operator=(const event_loop&) = delete;
	event_loop& operator=(event_loop&&) = delete;
	bool start(const std::function<void()>& action, sys_err* err = nullptr);
	bool stop(sys_err* err = nullptr);
	bool execute_async(std::function<void()>&& action, sys_err* err = nullptr);
	bool register_handle(HANDLE handle, sys_err* err = nullptr);
	bool register_socket(SOCKET socket, sys_err* err = nullptr);
	static event_loop& instance();

private:
	enum class state {
		awaiting_start,
		started,
		stopping,
		stopped
	};

	event_loop();

	state state;
	HANDLE iocp;
};

}
