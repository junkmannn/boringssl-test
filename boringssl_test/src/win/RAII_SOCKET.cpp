#include <win/RAII_SOCKET.h>

#include <winsock2.h>

win::RAII_SOCKET::RAII_SOCKET(SOCKET socket) : socket(socket) {

}

win::RAII_SOCKET::~RAII_SOCKET() {
	if (socket != INVALID_SOCKET) {
		closesocket(socket);
	}
}

win::RAII_SOCKET::operator SOCKET() const {
	return socket;
}

SOCKET win::RAII_SOCKET::release() {
	SOCKET socket = this->socket;
	this->socket = INVALID_SOCKET;
	return socket;
}
