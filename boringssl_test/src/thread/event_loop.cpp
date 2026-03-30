#include <thread/event_loop.h>

#include <functional> // std::function
#include <utility> // std::move()
#include <cassert> // assert()
#include <macros.h>
#include <sys_err.h>
#include <windows.h>
#include <winsock2.h>

enum class completion_key {
	io,
	stop_signal,
	async_exec
};

thread::event_loop::event_loop() :
	state(state::awaiting_start),
	iocp(nullptr)
{

}

thread::event_loop::~event_loop() {
	assert(state == state::awaiting_start || state == state::stopped);
}

bool thread::event_loop::start(const std::function<void()>& action, sys_err* err) {
	assert(state == state::awaiting_start);

	iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 0);

	if (!iocp) {
		sys_err::create_from_last_err(XSTR(CreateIoCompletionPort), err);
		return false;
	}

	state = state::started;

	action();

	BOOL success = false;

	while (true) {
		DWORD num_bytes_transferred = 0;
		ULONG_PTR completion_key = 0;
		void* completion_data = nullptr;

		success = GetQueuedCompletionStatus(iocp, &num_bytes_transferred,
			&completion_key, (OVERLAPPED**)&completion_data, INFINITE);

		if (!success && !completion_data) {
			sys_err::create_from_last_err(XSTR(GetQueuedCompletionStatus), err);
			break;
		}

		switch ((::completion_key)completion_key) {
		case completion_key::io:
		{
			completion_pkt* completion_pkt = (event_loop::completion_pkt*)completion_data;
			completion_pkt->cb(success, num_bytes_transferred, completion_pkt);
			continue;
		}
		case completion_key::async_exec:
		{
			std::function<void()>* action = (std::function<void()>*)completion_data;
			(*action)();
			delete action;
			continue;
		}
		case completion_key::stop_signal:
			break;
		default:
			assert(false && "Not implemented");
			break;
		}

		break;
	}

	CloseHandle(iocp);

	state = state::stopped;

	return success;
}

bool thread::event_loop::stop(sys_err* err) {
	assert(state == state::started);

	if (PostQueuedCompletionStatus(iocp, 0, (ULONG_PTR)completion_key::stop_signal, nullptr)) {
		state = state::stopping;
		return true;
	}

	sys_err::create_from_last_err(XSTR(PostQueuedCompletionStatus), err);

	return false;
}

bool thread::event_loop::execute_async(std::function<void()>&& action, sys_err* err) {
	assert(state == state::started);

	std::function<void()>* action_on_heap = new auto(std::move(action));

	BOOL success = PostQueuedCompletionStatus(
		iocp, 0, (ULONG_PTR)completion_key::async_exec, (OVERLAPPED*)action_on_heap);

	if (!success) {
		sys_err::create_from_last_err(XSTR(PostQueuedCompletionStatus), err);
		action = std::move(*action_on_heap);
		delete action_on_heap;
	}

	return success;
}

bool thread::event_loop::register_handle(HANDLE handle, sys_err* err) {
	assert(state == state::started);

	if (CreateIoCompletionPort(handle, iocp, (ULONG_PTR)completion_key::io, 0) != nullptr) {
		return true;
	}

	sys_err::create_from_last_err(XSTR(CreateIoCompletionPort), err);

	return false;
}

bool thread::event_loop::register_socket(SOCKET socket, sys_err* err) {
	return register_handle((HANDLE)socket, err);
}

thread::event_loop& thread::event_loop::instance() {
	thread_local event_loop instance;
	return instance;
}
