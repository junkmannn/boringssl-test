#include <net/ip_addr.h>

#include <cassert> // assert()
#include <winsock2.h>
#include <ws2ipdef.h>

int net::ip_addr::get_af() const {
	switch (ver) {
	case version::v4:
		return AF_INET;
	case version::v6:
		return AF_INET6;
	default:
		assert(false && "Unsupported enum value");
		break;
	}

	return 0;
}

void net::ip_addr::convert(const ip_addr& from, in_addr& to) {
	assert(from.ver == version::v4);
	to.s_net = from.v4[0];
	to.s_host = from.v4[1];
	to.s_lh = from.v4[2];
	to.s_impno = from.v4[3];
}

void net::ip_addr::convert(const ip_addr& from, in6_addr& to) {
	assert(from.ver == version::v6);
	to.u.Word[0] = htons(from.v6[0]);
	to.u.Word[1] = htons(from.v6[1]);
	to.u.Word[2] = htons(from.v6[2]);
	to.u.Word[3] = htons(from.v6[3]);
	to.u.Word[4] = htons(from.v6[4]);
	to.u.Word[5] = htons(from.v6[5]);
	to.u.Word[6] = htons(from.v6[6]);
	to.u.Word[7] = htons(from.v6[7]);
}

void net::ip_addr::convert(const in_addr& from, ip_addr& to) {
	to.ver = ip_addr::version::v4;
	to.v4[0] = from.s_net;
	to.v4[1] = from.s_host;
	to.v4[2] = from.s_lh;
	to.v4[3] = from.s_impno;
}

void net::ip_addr::convert(const in6_addr& from, ip_addr& to) {
	to.ver = ip_addr::version::v6;
	to.v6[0] = ntohs(from.u.Word[0]);
	to.v6[1] = ntohs(from.u.Word[1]);
	to.v6[2] = ntohs(from.u.Word[2]);
	to.v6[3] = ntohs(from.u.Word[3]);
	to.v6[4] = ntohs(from.u.Word[4]);
	to.v6[5] = ntohs(from.u.Word[5]);
	to.v6[6] = ntohs(from.u.Word[6]);
	to.v6[7] = ntohs(from.u.Word[7]);
}
