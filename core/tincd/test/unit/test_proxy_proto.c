#include "unittest.h"

#include <arpa/inet.h>
#include <string.h>

#include "../../src/netutl.h"
#include "../../src/proxy_proto.h"

static void test_v1_ipv4_valid(void **state) {
	(void)state;
	const char *wire = "PROXY TCP4 82.22.6.155 80.87.200.39 51234 443\r\n\x16\x03\x01";
	size_t hdr_len = strlen("PROXY TCP4 82.22.6.155 80.87.200.39 51234 443\r\n");

	sockaddr_t src, dst;
	bool has_addrs = false;
	size_t consumed = 0;

	proxy_proto_rc_t rc = proxy_proto_parse((const uint8_t *)wire, hdr_len + 3,
	                                        &src, &dst, &has_addrs, &consumed);
	assert_int_equal(rc, PROXY_PROTO_OK);
	assert_true(has_addrs);
	assert_int_equal(consumed, hdr_len);

	assert_int_equal(src.sa.sa_family, AF_INET);
	assert_int_equal(ntohs(src.in.sin_port), 51234);
	char ip[64] = "";
	assert_non_null(inet_ntop(AF_INET, &src.in.sin_addr, ip, sizeof(ip)));
	assert_string_equal(ip, "82.22.6.155");

	assert_int_equal(dst.sa.sa_family, AF_INET);
	assert_int_equal(ntohs(dst.in.sin_port), 443);
	assert_non_null(inet_ntop(AF_INET, &dst.in.sin_addr, ip, sizeof(ip)));
	assert_string_equal(ip, "80.87.200.39");
}

static void test_v1_ipv6_valid(void **state) {
	(void)state;
	const char *wire = "PROXY TCP6 2001:db8::1 2001:db8::2 44321 443\r\n";
	sockaddr_t src, dst;
	bool has_addrs = false;
	size_t consumed = 0;

	proxy_proto_rc_t rc = proxy_proto_parse((const uint8_t *)wire, strlen(wire),
	                                        &src, &dst, &has_addrs, &consumed);
	assert_int_equal(rc, PROXY_PROTO_OK);
	assert_true(has_addrs);
	assert_int_equal(consumed, strlen(wire));
	assert_int_equal(src.sa.sa_family, AF_INET6);
	assert_int_equal(ntohs(src.in6.sin6_port), 44321);
	assert_int_equal(dst.sa.sa_family, AF_INET6);
	assert_int_equal(ntohs(dst.in6.sin6_port), 443);

	char ip[64] = "";
	assert_non_null(inet_ntop(AF_INET6, &src.in6.sin6_addr, ip, sizeof(ip)));
	assert_string_equal(ip, "2001:db8::1");
	assert_non_null(inet_ntop(AF_INET6, &dst.in6.sin6_addr, ip, sizeof(ip)));
	assert_string_equal(ip, "2001:db8::2");
}

static void test_v1_unknown_valid(void **state) {
	(void)state;
	const char *cases[] = {
		"PROXY UNKNOWN\r\n",
		"PROXY UNKNOWN ffff::1 ffff::2 12345 443\r\n",
	};

	for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		bool has_addrs = true;
		size_t consumed = 0;
		proxy_proto_rc_t rc = proxy_proto_parse((const uint8_t *)cases[i], strlen(cases[i]),
		                                        NULL, NULL, &has_addrs, &consumed);
		assert_int_equal(rc, PROXY_PROTO_OK);
		assert_false(has_addrs);
		assert_int_equal(consumed, strlen(cases[i]));
	}
}

static void test_v1_partial_reads(void **state) {
	(void)state;
	const char *wire = "PROXY TCP4 198.51.100.5 203.0.113.9 1234 443\r\n";
	size_t full = strlen(wire);
	bool has_addrs = false;
	size_t consumed = 0;

	for(size_t n = 0; n < full; n++) {
		proxy_proto_rc_t rc = proxy_proto_parse((const uint8_t *)wire, n,
		                                        NULL, NULL, &has_addrs, &consumed);
		assert_int_equal(rc, PROXY_PROTO_NEED_MORE);
	}

	sockaddr_t src, dst;
	assert_int_equal(proxy_proto_parse((const uint8_t *)wire, full,
	                                   &src, &dst, &has_addrs, &consumed), PROXY_PROTO_OK);
	assert_true(has_addrs);
	assert_int_equal(consumed, full);
}

static void test_v1_malformed(void **state) {
	(void)state;
	const char *bad[] = {
		"\x16\x03\x01\x00\x20",                                 /* raw TLS ClientHello */
		"GET / HTTP/1.1\r\n",                                   /* raw HTTP */
		"PROXY TCP4 1.2.3.4 5.6.7.8 1000 443\n",                /* bare LF */
		"PROXY TCP4 1.2.3.4 5.6.7.8 1000 443\rX",               /* CR without LF */
		"PROXY  TCP4 1.2.3.4 5.6.7.8 1000 443\r\n",             /* double space */
		"PROXY TCP4 1.2.3.4 5.6.7.8 1000 443 \r\n",             /* trailing space */
		"PROXY TCP4 1.2.3.4 5.6.7.8 0 443\r\n",                 /* zero port */
		"PROXY TCP4 1.2.3.4 5.6.7.8 0443 443\r\n",              /* leading zero port */
		"PROXY TCP4 1.2.3.4 5.6.7.8 70000 443\r\n",             /* port > 65535 */
		"PROXY TCP4 999.1.1.1 5.6.7.8 1000 443\r\n",            /* invalid IPv4 */
		"PROXY TCP6 ::1%eth0 ::2 1000 443\r\n",                 /* zone id forbidden */
		"PROXY UDP4 1.2.3.4 5.6.7.8 1000 443\r\n",              /* unknown proto */
		"PROXY TCP4 1.2.3.4 5.6.7.8 1000\r\n",                  /* missing dport */
	};

	for(size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		bool has_addrs = false;
		size_t consumed = 0;
		assert_int_equal(proxy_proto_parse((const uint8_t *)bad[i], strlen(bad[i]),
		                                   NULL, NULL, &has_addrs, &consumed), PROXY_PROTO_INVALID);
	}

	/* Embedded NUL before CRLF */
	const uint8_t nul_hdr[] = "PROXY TCP4 1.2.3.4\0 5.6.7.8 1000 443\r\n";
	assert_int_equal(proxy_proto_parse(nul_hdr, sizeof(nul_hdr) - 1, NULL, NULL, NULL, NULL),
	                 PROXY_PROTO_INVALID);

	/* Exceeding 107 bytes without CRLF */
	uint8_t overlong[120];
	memcpy(overlong, "PROXY ", 6);
	memset(overlong + 6, 'A', sizeof(overlong) - 6);
	assert_int_equal(proxy_proto_parse(overlong, sizeof(overlong), NULL, NULL, NULL, NULL),
	                 PROXY_PROTO_INVALID);
}

static void test_v2_ipv4_with_tlv(void **state) {
	(void)state;
	uint8_t pkt[16 + 12 + 8 + 3] = {
		0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
		0x21,       /* v2 | PROXY */
		0x11,       /* AF_INET | STREAM */
		0x00, 0x14, /* payload length = 12 + 8 = 20 */
		82, 22, 6, 155,
		80, 87, 200, 39,
		0xC8, 0x22, /* sport = 51234 */
		0x01, 0xBB, /* dport = 443 */
		/* 8 bytes dummy TLV */
		0x02, 0x00, 0x05, 'h', 'e', 'l', 'l', 'o',
		/* trailing TLS ClientHello bytes */
		0x16, 0x03, 0x01,
	};

	/* Partial reads return NEED_MORE up to full header (36 bytes) */
	for(size_t n = 1; n < 36; n++) {
		assert_int_equal(proxy_proto_parse(pkt, n, NULL, NULL, NULL, NULL), PROXY_PROTO_NEED_MORE);
	}

	sockaddr_t src, dst;
	bool has_addrs = false;
	size_t consumed = 0;
	assert_int_equal(proxy_proto_parse(pkt, sizeof(pkt), &src, &dst, &has_addrs, &consumed),
	                 PROXY_PROTO_OK);
	assert_true(has_addrs);
	assert_int_equal(consumed, 36);
	assert_int_equal(src.sa.sa_family, AF_INET);
	assert_int_equal(ntohs(src.in.sin_port), 51234);
	assert_int_equal(dst.sa.sa_family, AF_INET);
	assert_int_equal(ntohs(dst.in.sin_port), 443);

	char ip[64] = "";
	assert_non_null(inet_ntop(AF_INET, &src.in.sin_addr, ip, sizeof(ip)));
	assert_string_equal(ip, "82.22.6.155");
	assert_non_null(inet_ntop(AF_INET, &dst.in.sin_addr, ip, sizeof(ip)));
	assert_string_equal(ip, "80.87.200.39");
}

static void test_v2_ipv6_and_local(void **state) {
	(void)state;
	uint8_t v6[16 + 36] = {
		0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
		0x21,       /* v2 | PROXY */
		0x21,       /* AF_INET6 | STREAM */
		0x00, 0x24, /* 36 bytes */
	};
	assert_int_equal(inet_pton(AF_INET6, "2001:db8::10", v6 + 16), 1);
	assert_int_equal(inet_pton(AF_INET6, "2001:db8::20", v6 + 32), 1);
	v6[48] = 0xAB;
	v6[49] = 0xCD; /* 43981 */
	v6[50] = 0x01;
	v6[51] = 0xBB; /* 443 */

	sockaddr_t src, dst;
	bool has_addrs = false;
	size_t consumed = 0;
	assert_int_equal(proxy_proto_parse(v6, sizeof(v6), &src, &dst, &has_addrs, &consumed),
	                 PROXY_PROTO_OK);
	assert_true(has_addrs);
	assert_int_equal(consumed, sizeof(v6));
	assert_int_equal(src.sa.sa_family, AF_INET6);
	assert_int_equal(ntohs(src.in6.sin6_port), 43981);
	assert_int_equal(ntohs(dst.in6.sin6_port), 443);

	/* LOCAL healthcheck */
	uint8_t local_hdr[16] = {
		0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
		0x20, /* v2 | LOCAL */
		0x00, /* UNSPEC */
		0x00, 0x00,
	};
	assert_int_equal(proxy_proto_parse(local_hdr, sizeof(local_hdr), &src, &dst, &has_addrs, &consumed),
	                 PROXY_PROTO_OK);
	assert_false(has_addrs);
	assert_int_equal(consumed, 16);
}

static void test_v2_malformed(void **state) {
	(void)state;
	/* Wrong version (1 instead of 2) */
	uint8_t bad_ver[16] = {
		0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
		0x11, 0x11, 0x00, 0x0C,
	};
	assert_int_equal(proxy_proto_parse(bad_ver, sizeof(bad_ver), NULL, NULL, NULL, NULL),
	                 PROXY_PROTO_INVALID);

	/* Unknown command 0x2 */
	uint8_t bad_cmd[16] = {
		0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
		0x22, 0x11, 0x00, 0x0C,
	};
	assert_int_equal(proxy_proto_parse(bad_cmd, sizeof(bad_cmd), NULL, NULL, NULL, NULL),
	                 PROXY_PROTO_INVALID);

	/* Truncated AF_INET payload (plen = 8 < 12) */
	uint8_t short_v4[24] = {
		0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
		0x21, 0x11, 0x00, 0x08,
	};
	assert_int_equal(proxy_proto_parse(short_v4, sizeof(short_v4), NULL, NULL, NULL, NULL),
	                 PROXY_PROTO_INVALID);

	/* Oversized header (> PROXY_PROTO_MAX_LEN) */
	uint8_t huge[16] = {
		0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
		0x21, 0x11, 0x04, 0x00,
	};
	assert_int_equal(proxy_proto_parse(huge, sizeof(huge), NULL, NULL, NULL, NULL),
	                 PROXY_PROTO_INVALID);
}

static void test_trusted_source(void **state) {
	(void)state;
	const char *trusted_v4[] = { "127.0.0.1", "127.1.2.3", "10.0.0.2", "172.16.0.1", "172.31.255.1", "192.168.1.1", "169.254.1.1" };
	const char *untrusted_v4[] = { "80.87.200.39", "82.22.6.155", "172.15.0.1", "172.32.0.1", "8.8.8.8" };
	const char *trusted_v6[] = { "::1", "::ffff:127.0.0.1", "::ffff:10.0.0.5", "fd00::1", "fe80::1" };
	const char *untrusted_v6[] = { "2001:4860:4860::8888", "::ffff:80.87.200.39" };

	for(size_t i = 0; i < sizeof(trusted_v4) / sizeof(trusted_v4[0]); i++) {
		sockaddr_t sa = {0};
		sa.in.sin_family = AF_INET;
		assert_int_equal(inet_pton(AF_INET, trusted_v4[i], &sa.in.sin_addr), 1);
		assert_true(proxy_proto_trusted_source(&sa));
	}

	for(size_t i = 0; i < sizeof(untrusted_v4) / sizeof(untrusted_v4[0]); i++) {
		sockaddr_t sa = {0};
		sa.in.sin_family = AF_INET;
		assert_int_equal(inet_pton(AF_INET, untrusted_v4[i], &sa.in.sin_addr), 1);
		assert_false(proxy_proto_trusted_source(&sa));
	}

	for(size_t i = 0; i < sizeof(trusted_v6) / sizeof(trusted_v6[0]); i++) {
		sockaddr_t sa = {0};
		sa.in6.sin6_family = AF_INET6;
		assert_int_equal(inet_pton(AF_INET6, trusted_v6[i], &sa.in6.sin6_addr), 1);
		assert_true(proxy_proto_trusted_source(&sa));
	}

	for(size_t i = 0; i < sizeof(untrusted_v6) / sizeof(untrusted_v6[0]); i++) {
		sockaddr_t sa = {0};
		sa.in6.sin6_family = AF_INET6;
		assert_int_equal(inet_pton(AF_INET6, untrusted_v6[i], &sa.in6.sin6_addr), 1);
		assert_false(proxy_proto_trusted_source(&sa));
	}
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_v1_ipv4_valid),
		cmocka_unit_test(test_v1_ipv6_valid),
		cmocka_unit_test(test_v1_unknown_valid),
		cmocka_unit_test(test_v1_partial_reads),
		cmocka_unit_test(test_v1_malformed),
		cmocka_unit_test(test_v2_ipv4_with_tlv),
		cmocka_unit_test(test_v2_ipv6_and_local),
		cmocka_unit_test(test_v2_malformed),
		cmocka_unit_test(test_trusted_source),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
