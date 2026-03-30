#pragma once

#include <winsock2.h>
#include <ws2ipdef.h>

namespace net {

struct ip_addr {
	enum class version {
		v4,
		v6
	};

	version ver;
	union {
		unsigned char v4[4];
		unsigned short v6[8];
	};

	int get_af() const;
	static void convert(const ip_addr& from, in_addr& to);
	static void convert(const ip_addr& from, in6_addr& to);
	static void convert(const in_addr& from, ip_addr& to);
	static void convert(const in6_addr& from, ip_addr& to);
};

}
