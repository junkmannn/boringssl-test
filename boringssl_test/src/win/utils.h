#pragma once

#include <sys_err.h>
#include <winsock2.h>
#include <mswsock.h>

namespace win::utils {

bool init_winsock(sys_err* err = nullptr);
void set_last_err(SOCKET socket, OVERLAPPED& overlapped);
LPFN_CONNECTEX get_ConnectEx(SOCKET socket, sys_err* err = nullptr);

}
