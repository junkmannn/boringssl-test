#pragma once

#include <winsock2.h>

namespace win {

class RAII_SOCKET {
public:
	RAII_SOCKET(SOCKET socket);
	~RAII_SOCKET();
	operator SOCKET() const;
	SOCKET release();

private:
	SOCKET socket;
};

}
