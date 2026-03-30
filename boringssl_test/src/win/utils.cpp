#include <win/utils.h>

#include <sys_err.h>
#include <macros.h>
#include <winsock2.h>
#include <mswsock.h>

bool win::utils::init_winsock(sys_err* err) {
	WSADATA wsa_data;

	int rv = WSAStartup(MAKEWORD(2, 2), &wsa_data);

	if (rv != 0) {
		sys_err::create(XSTR(WSAStartup), rv, err);
		return false;
	}

	return true;
}

void win::utils::set_last_err(SOCKET socket, OVERLAPPED& overlapped) {
	DWORD num_bytes_transferred, flags;
	WSAGetOverlappedResult(socket, &overlapped, &num_bytes_transferred, false, &flags);
}

LPFN_CONNECTEX win::utils::get_ConnectEx(SOCKET socket, sys_err* err) {
	LPFN_CONNECTEX connectEx = nullptr;
	GUID guid = WSAID_CONNECTEX;
	DWORD num_bytes = 0;

	int rv = WSAIoctl(socket, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid, sizeof(guid),
		&connectEx, sizeof(connectEx), &num_bytes, nullptr, nullptr);

	if (rv == SOCKET_ERROR) {
		sys_err::create_from_last_err(XSTR(WSAIoctl), err);
		return nullptr;
	}

	return connectEx;
}
