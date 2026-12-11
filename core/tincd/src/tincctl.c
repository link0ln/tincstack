/*
    tincctl.c -- Controlling a running tincd
    Copyright (C) 2007-2022 Guus Sliepen <guus@tinc-vpn.org>

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License along
    with this program; if not, write to the Free Software Foundation, Inc.,
    51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
*/

#include "system.h"

#include <stdarg.h>

#ifndef HAVE_WINDOWS
#include <poll.h>
#endif

#ifdef HAVE_READLINE
#include "readline/readline.h"
#include "readline/history.h"
#endif

#include "xalloc.h"
#include "protocol.h"
#include "control_common.h"
#include "crypto.h"
#include "device.h"
#include "ecdsagen.h"
#include "fsck.h"
#include "info.h"
#include "invitation.h"
#include "conf.h"
#include "names.h"
#include "rsagen.h"
#include "utils.h"
#include "certcmd.h"
#include "tincctl.h"
#include "yamlconf.h"
#include "zeroconf.h"
#include "top.h"
#include "json.h"

extern const char **yamlconf_network_names(yamlconf_t *yc);
#include "version.h"
#include "subnet.h"
#include "keys.h"
#include "random.h"
#include "sandbox.h"
#include "pidfile.h"
#include "console.h"
#include "fs.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

static char **orig_argv;

/* If nonzero, display usage information and exit. */
static bool show_help = false;

/* If nonzero, print the version on standard output and exit.  */
static bool show_version = false;

static char *name = NULL;
static char controlcookie[1025];
char *tinc_conf = NULL;
char *hosts_dir = NULL;
struct timeval now;

// Horrible global variables...
static int pid = 0;
int fd = -1;
char line[4096];
static int code;
static int req;
static int result;
bool force = false;
bool tty = true;
bool confbasegiven = false;
char *scriptinterpreter = NULL;
static char defaultextension[] = "";
char *scriptextension = defaultextension;
static char *prompt;
char *device = NULL;
char *iface = NULL;
debug_t debug_level = -1;

typedef enum option_t {
	OPT_BAD_OPTION  = '?',
	OPT_LONG_OPTION =  0,

	// Short options
	OPT_BATCH       = 'b',
	OPT_CONFIG_FILE = 'c',
	OPT_NETNAME     = 'n',

	// Long options
	OPT_HELP        = 255,
	OPT_VERSION,
	OPT_PIDFILE,
	OPT_FORCE,
} option_t;

static struct option const long_options[] = {
	{"batch",   no_argument,       NULL, OPT_BATCH},
	{"config",  required_argument, NULL, OPT_CONFIG_FILE},
	{"net",     required_argument, NULL, OPT_NETNAME},
	{"help",    no_argument,       NULL, OPT_HELP},
	{"version", no_argument,       NULL, OPT_VERSION},
	{"pidfile", required_argument, NULL, OPT_PIDFILE},
	{"force",   no_argument,       NULL, OPT_FORCE},
	{NULL,      0,                 NULL, 0},
};

static void version(void) {
	fprintf(stdout,
	        "%s version %s (built %s %s, protocol %d.%d)\n"
	        "Features:"
#ifdef HAVE_READLINE
	        " readline"
#endif
#ifdef HAVE_CURSES
	        " curses"
#endif
#ifndef DISABLE_LEGACY
	        " legacy_protocol"
#endif
#ifdef HAVE_SANDBOX
	        " sandbox"
#endif
	        "\n\n"
	        "Copyright (C) 1998-2018 Ivo Timmermans, Guus Sliepen and others.\n"
	        "See the AUTHORS file for a complete list.\n"
	        "\n"
	        "tinc comes with ABSOLUTELY NO WARRANTY.  This is free software,\n"
	        "and you are welcome to redistribute it under certain conditions;\n"
	        "see the file COPYING for details.\n",
	        PACKAGE, BUILD_VERSION, BUILD_DATE, BUILD_TIME, PROT_MAJOR, PROT_MINOR);
}

static void usage(bool status) {
	if(status) {
		fprintf(stderr, "Try `%s --help\' for more information.\n", program_name);
	} else {
		fprintf(stdout,
		        "Usage: %s [options] command\n"
		        "\n"
		        "Valid options are:\n"
		        "  -b, --batch             Don't ask for anything (non-interactive mode).\n"
		        "  -c, --config=DIR        Read configuration options from DIR.\n"
		        "  -n, --net=NETNAME       Connect to net NETNAME.\n"
		        "      --pidfile=FILENAME  Read control cookie from FILENAME.\n"
		        "      --force             Force some commands to work despite warnings.\n"
		        "      --help              Display this help and exit.\n"
		        "      --version           Output version information and exit.\n"
		        "\n"
		        "Valid commands are:\n"
		        "  init [name]                Create initial configuration files.\n"
		        "  get VARIABLE               Print current value of VARIABLE\n"
		        "  set VARIABLE VALUE         Set VARIABLE to VALUE\n"
		        "  add VARIABLE VALUE         Add VARIABLE with the given VALUE\n"
		        "  del VARIABLE [VALUE]       Remove VARIABLE [only ones with watching VALUE]\n"
		        "    VARIABLE is Option, node.Option, or (YAML mode) scripts.NAME --\n"
		        "    a script body, set from a file: set scripts.tinc-up @<file>\n"
		        "  start [tincd options]      Start tincd.\n"
		        "  stop                       Stop tincd.\n"
		        "  restart [tincd options]    Restart tincd.\n"
		        "  reload                     Partially reload configuration of running tincd.\n"
		        "  pid                        Show PID of currently running tincd.\n"
#ifdef DISABLE_LEGACY
		        "  generate-keys              Generate a new Ed25519 public/private key pair.\n"
#else
		        "  generate-keys [bits]       Generate new RSA and Ed25519 public/private key pairs.\n"
		        "  generate-rsa-keys [bits]   Generate a new RSA public/private key pair.\n"
#endif
		        "  generate-ed25519-keys      Generate a new Ed25519 public/private key pair.\n"
		        "  dump                       Dump a list of one of the following things:\n"
		        "    [reachable] nodes        - all known nodes in the VPN\n"
		        "    edges                    - all known connections in the VPN\n"
		        "    subnets                  - all known subnets in the VPN\n"
		        "    connections              - all meta connections with ourself\n"
		        "    [di]graph                - graph of the VPN in dotty format\n"
		        "    invitations              - outstanding invitations\n"
		        "  info NODE|SUBNET|ADDRESS   Give information about a particular NODE, SUBNET or ADDRESS.\n"
		        "  purge                      Purge unreachable nodes\n"
		        "  debug N                    Set debug level\n"
		        "  retry                      Retry all outgoing connections\n"
		        "  connect NODE               Attempt to establish a meta connection with NODE\n"
		        "  disconnect NODE            Close meta connection with NODE\n"
#ifdef HAVE_CURSES
		        "  top                        Show real-time statistics\n"
#endif
		        "  pcap [snaplen]             Dump traffic in pcap format [up to snaplen bytes per packet]\n"
		        "  log [level]                Dump log output [up to the specified level]\n"
		        "  export                     Export host configuration of local node to standard output\n"
		        "  export-all                 Export all host configuration files to standard output\n"
		        "  import                     Import host configuration file(s) from standard input\n"
		        "  exchange                   Same as export followed by import\n"
		        "  exchange-all               Same as export-all followed by import\n"
		        "  invite NODE [...]          Generate an invitation for NODE\n"
		        "  join INVITATION            Join a VPN using an INVITATION\n"
		        "  network [NETNAME]          List all known networks, or switch to the one named NETNAME.\n"
		        "  cert [status|check|issue|renew]\n"
		        "                             Show or obtain the TLS certificate used by the\n"
		        "                             https and quic transports. issue/renew need\n"
		        "                             CertDomain and CloudflareToken to be set.\n"
		        "  doctor [--probe] [--fix] [--json]\n"
		        "                             Diagnose VPN links, carriers, ECMP skew, and buffers.\n"
		        "  multipath [status|detail|recycle ...]\n"
		        "                             Show or manage multipath uplinks and parallel links.\n"
		        "  fsck                       Check the configuration files for problems.\n"
		        "  sign [FILE]                Generate a signed version of a file.\n"
		        "  verify NODE [FILE]         Verify that a file was signed by the given NODE.\n"
		        "\n"
		        "Report bugs to tinc@tinc-vpn.org.\n",
		        program_name);
	}
}

static bool parse_options(int argc, char **argv) {
	int r;
	int option_index = 0;

	while((r = getopt_long(argc, argv, "+bc:n:", long_options, &option_index)) != EOF) {
		switch((option_t) r) {
		case OPT_LONG_OPTION:
			break;

		case OPT_BAD_OPTION:
			usage(true);
			free_names();
			return false;

		case OPT_BATCH:
			tty = false;
			break;

		case OPT_CONFIG_FILE:
			free(confbase);
			confbase = xstrdup(optarg);
			confbasegiven = true;
			break;

		case OPT_NETNAME:
			free(netname);
			netname = xstrdup(optarg);
			break;

		case OPT_HELP:
			show_help = true;
			break;

		case OPT_VERSION:
			show_version = true;
			break;

		case OPT_PIDFILE:
			free(pidfilename);
			pidfilename = xstrdup(optarg);
			break;

		case OPT_FORCE:
			force = true;
			break;

		default:
			break;
		}
	}

	if(!netname) {
		char *env_value = getenv("NETNAME");

		if(env_value) {
			netname = xstrdup(env_value);
		}
	}

	/* netname "." is special: a "top-level name" */

	if(netname && (!*netname || !strcmp(netname, "."))) {
		free(netname);
		netname = NULL;
	}

	if(netname && (strpbrk(netname, "\\/") || *netname == '.')) {
		fprintf(stderr, "Invalid character in netname!\n");
		free_names();
		return false;
	}

	return true;
}

static FILE *ask_and_open(const char *filename, const char *what, const char *mode, bool ask, mode_t perms) {
	FILE *r;
	char directory[PATH_MAX] = ".";
	char buf[PATH_MAX];
	char buf2[PATH_MAX];

ask_filename:

	/* Check stdin and stdout */
	if(ask && tty) {
		/* Ask for a file and/or directory name. */
		fprintf(stderr, "Please enter a file to save %s to [%s]: ", what, filename);

		if(fgets(buf, sizeof(buf), stdin) == NULL) {
			fprintf(stderr, "Error while reading stdin: %s\n", strerror(errno));
			return NULL;
		}

		size_t len = strlen(buf);

		while(len && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
			buf[--len] = 0;
		}

		if(len) {
			filename = buf;
		}
	}

#ifdef HAVE_WINDOWS

	if(filename[0] != '\\' && filename[0] != '/' && !strchr(filename, ':')) {
#else

	if(filename[0] != '/') {
#endif

		/* The directory is a relative path or a filename. */
		if(!getcwd(directory, sizeof(directory))) {
			fprintf(stderr, "Could not get current directory: %s\n", strerror(errno));
			return NULL;
		}

		if((size_t)snprintf(buf2, sizeof(buf2), "%s" SLASH "%s", directory, filename) >= sizeof(buf2)) {
			fprintf(stderr, "Filename too long: %s" SLASH "%s\n", directory, filename);

			if(ask && tty) {
				goto ask_filename;
			} else {
				return NULL;
			}
		}

		filename = buf2;
	}

	disable_old_keys(filename, what);

	/* Open it first to keep the inode busy */

	r = fopenmask(filename, mode, perms);

	if(!r) {
		fprintf(stderr, "Error opening file `%s': %s\n", filename, strerror(errno));
		return NULL;
	}

	return r;
}

/*
  Generate a public/private Ed25519 key pair, and ask for a file to store
  them in.
*/
static bool ed25519_keygen(bool ask) {
	ecdsa_t *key;
	FILE *f;
	char fname[PATH_MAX];

	fprintf(stderr, "Generating Ed25519 key pair:\n");

	key = ecdsa_generate();

	if(!key) {
		fprintf(stderr, "Error during key generation!\n");
		return false;
	} else {
		fprintf(stderr, "Done.\n");
	}

	if(yamlconf_path && (!ask || !tty)) {
		FILE *mem = yamlconf_content_fp("");

		if(!mem) {
			ecdsa_free(key);
			return false;
		}

		if(!ecdsa_write_pem_private_key(key, mem)) {
			fclose(mem);
			ecdsa_free(key);
			fprintf(stderr, "Error writing private key!\n");
			return false;
		}

		fflush(mem);
		long sz = ftell(mem);

		if(sz <= 0 || fseek(mem, 0, SEEK_SET) != 0) {
			fclose(mem);
			ecdsa_free(key);
			return false;
		}

		char *pem = xmalloc((size_t)sz + 1);
		size_t rd = fread(pem, 1, (size_t)sz, mem);
		pem[rd] = 0;
		fclose(mem);

		char *pubkey = ecdsa_get_base64_public_key(key);
		ecdsa_free(key);

		if(!pubkey) {
			memzero(pem, strlen(pem));
			free(pem);
			return false;
		}

		if(!yamlconf_lock(yamlconf_path)) {
			fprintf(stderr, "Could not lock %s: %s\n", yamlconf_path, strerror(errno));
			memzero(pem, strlen(pem));
			free(pem);
			free(pubkey);
			return false;
		}

		if(!access(yamlconf_path, F_OK)) {
			yamlconf_reload_global();
		}

		if(!yamlconf_global) {
			yamlconf_global = yamlconf_new();
		}

		yamlconf_set_key_pem(yamlconf_global, netname, "ed25519_priv", pem);
		memzero(pem, strlen(pem));
		free(pem);

		if(name) {
			yamlconf_host_add_line(yamlconf_global, netname, name, "Ed25519PublicKey", pubkey);
		}

		free(pubkey);
		bool saved = yamlconf_save(yamlconf_global, yamlconf_path);
		yamlconf_unlock();

		if(!saved) {
			fprintf(stderr, "Error writing %s: %s\n", yamlconf_path, strerror(errno));
		}

		return saved;
	}

	snprintf(fname, sizeof(fname), "%s" SLASH "ed25519_key.priv", confbase);
	f = ask_and_open(fname, "private Ed25519 key", "a", ask, 0600);

	if(!f) {
		goto error;
	}

	if(!ecdsa_write_pem_private_key(key, f)) {
		fprintf(stderr, "Error writing private key!\n");
		goto error;
	}

	fclose(f);

	if(name) {
		snprintf(fname, sizeof(fname), "%s" SLASH "hosts" SLASH "%s", confbase, name);
	} else {
		snprintf(fname, sizeof(fname), "%s" SLASH "ed25519_key.pub", confbase);
	}

	f = ask_and_open(fname, "public Ed25519 key", "a", ask, 0666);

	if(!f) {
		return false;
	}

	char *pubkey = ecdsa_get_base64_public_key(key);
	fprintf(f, "Ed25519PublicKey = %s\n", pubkey);
	free(pubkey);

	fclose(f);
	ecdsa_free(key);

	return true;

error:

	if(f) {
		fclose(f);
	}

	ecdsa_free(key);
	return false;
}

#ifndef DISABLE_LEGACY
/*
  Generate a public/private RSA key pair, and ask for a file to store
  them in.
*/
static bool rsa_keygen(int bits, bool ask) {
	rsa_t *key;
	FILE *f;
	char fname[PATH_MAX];

	// Make sure the key size is a multiple of 8 bits.
	bits &= ~0x7;

	// Make sure that a valid key size is used.
	if(bits < 1024 || bits > 8192) {
		fprintf(stderr, "Invalid key size %d specified! It should be between 1024 and 8192 bits.\n", bits);
		return false;
	} else if(bits < 2048) {
		fprintf(stderr, "WARNING: generating a weak %d bits RSA key! 2048 or more bits are recommended.\n", bits);
	}

	fprintf(stderr, "Generating %d bits keys:\n", bits);

	key = rsa_generate(bits, 0x10001);

	if(!key) {
		fprintf(stderr, "Error during key generation!\n");
		return false;
	} else {
		fprintf(stderr, "Done.\n");
	}

	if(yamlconf_path && (!ask || !tty)) {
		FILE *priv_mem = yamlconf_content_fp("");
		FILE *pub_mem = yamlconf_content_fp("");

		if(!priv_mem || !pub_mem) {
			if(priv_mem) {
				fclose(priv_mem);
			}

			if(pub_mem) {
				fclose(pub_mem);
			}

			rsa_free(key);
			return false;
		}

		if(!rsa_write_pem_private_key(key, priv_mem) || !rsa_write_pem_public_key(key, pub_mem)) {
			fclose(priv_mem);
			fclose(pub_mem);
			rsa_free(key);
			fprintf(stderr, "Error writing RSA key!\n");
			return false;
		}

		rsa_free(key);
		fflush(priv_mem);
		fflush(pub_mem);
		long priv_sz = ftell(priv_mem);
		long pub_sz = ftell(pub_mem);

		if(priv_sz <= 0 || pub_sz <= 0 || fseek(priv_mem, 0, SEEK_SET) != 0 || fseek(pub_mem, 0, SEEK_SET) != 0) {
			fclose(priv_mem);
			fclose(pub_mem);
			return false;
		}

		char *priv_pem = xmalloc((size_t)priv_sz + 1);
		size_t priv_rd = fread(priv_pem, 1, (size_t)priv_sz, priv_mem);
		priv_pem[priv_rd] = 0;
		fclose(priv_mem);

		char *pub_pem = xmalloc((size_t)pub_sz + 1);
		size_t pub_rd = fread(pub_pem, 1, (size_t)pub_sz, pub_mem);
		pub_pem[pub_rd] = 0;
		fclose(pub_mem);

		if(!yamlconf_lock(yamlconf_path)) {
			fprintf(stderr, "Could not lock %s: %s\n", yamlconf_path, strerror(errno));
			memzero(priv_pem, strlen(priv_pem));
			free(priv_pem);
			free(pub_pem);
			return false;
		}

		if(!access(yamlconf_path, F_OK)) {
			yamlconf_reload_global();
		}

		if(!yamlconf_global) {
			yamlconf_global = yamlconf_new();
		}

		yamlconf_set_key_pem(yamlconf_global, netname, "rsa_priv", priv_pem);
		memzero(priv_pem, strlen(priv_pem));
		free(priv_pem);

		if(name) {
			yamlconf_host_add_line(yamlconf_global, netname, name, pub_pem, NULL);
		}

		free(pub_pem);
		bool saved = yamlconf_save(yamlconf_global, yamlconf_path);
		yamlconf_unlock();

		if(!saved) {
			fprintf(stderr, "Error writing %s: %s\n", yamlconf_path, strerror(errno));
		}

		return saved;
	}

	snprintf(fname, sizeof(fname), "%s" SLASH "rsa_key.priv", confbase);
	f = ask_and_open(fname, "private RSA key", "a", ask, 0600);

	if(!f) {
		goto error;
	}

	if(!rsa_write_pem_private_key(key, f)) {
		fprintf(stderr, "Error writing private key!\n");
		goto error;
	}

	fclose(f);

	if(name) {
		snprintf(fname, sizeof(fname), "%s" SLASH "hosts" SLASH "%s", confbase, name);
	} else {
		snprintf(fname, sizeof(fname), "%s" SLASH "rsa_key.pub", confbase);
	}

	f = ask_and_open(fname, "public RSA key", "a", ask, 0666);

	if(!f) {
		goto error;
	}

	if(!rsa_write_pem_public_key(key, f)) {
		fprintf(stderr, "Error writing public key!\n");
		goto error;
	}

	fclose(f);
	rsa_free(key);

	return true;

error:

	if(f) {
		fclose(f);
	}

	rsa_free(key);
	return false;
}
#endif

char buffer[4096];
size_t blen = 0;
static char rxbuf[32768];
static size_t rxlen = 0;

static void sync_legacy_buffer(void) {
	blen = rxlen < sizeof(buffer) ? rxlen : sizeof(buffer);

	if(blen) {
		memcpy(buffer, rxbuf, blen);
	}
}

static void reset_rx_buffer(void) {
	rxlen = 0;
	blen = 0;
}

bool recvline(int fd, char *line, size_t len) {
	char *newline = NULL;

	if(fd < 0 || !line || !len) {
		return false;
	}

	while(!(newline = memchr(rxbuf, '\n', rxlen))) {
		if(rxlen >= sizeof(rxbuf)) {
			return false;
		}

		if(!wait_socket_recv(fd)) {
			return false;
		}

		ssize_t nrecv = recv(fd, rxbuf + rxlen, sizeof(rxbuf) - rxlen, 0);

		if(nrecv == -1 && sockerrno == EINTR) {
			continue;
		} else if(nrecv <= 0) {
			return false;
		}

		rxlen += (size_t)nrecv;
		sync_legacy_buffer();
	}

	size_t linelen = (size_t)(newline - rxbuf);

	if(linelen >= len) {
		return false;
	}

	memcpy(line, rxbuf, linelen);
	line[linelen] = 0;
	memmove(rxbuf, newline + 1, rxlen - linelen - 1);
	rxlen -= linelen + 1;
	sync_legacy_buffer();

	return true;
}

static bool recvdata(int fd, char *data, size_t len) {
	if(fd < 0) {
		return false;
	}

	size_t copied = 0;

	if(rxlen > 0 && len > 0) {
		size_t take = rxlen < len ? rxlen : len;
		memcpy(data, rxbuf, take);
		memmove(rxbuf, rxbuf + take, rxlen - take);
		rxlen -= take;
		copied = take;
	}

	while(copied < len) {
		ssize_t nrecv = recv(fd, data + copied, len - copied, 0);

		if(nrecv == -1 && sockerrno == EINTR) {
			continue;
		} else if(nrecv <= 0) {
			sync_legacy_buffer();
			return false;
		}

		copied += (size_t)nrecv;
	}

	sync_legacy_buffer();
	return true;
}

bool sendline(int fd, const char *format, ...) {
	static char buffer[4096];
	char *p = buffer;
	ssize_t blen;
	va_list ap;

	va_start(ap, format);
	blen = vsnprintf(buffer, sizeof(buffer), format, ap);
	buffer[sizeof(buffer) - 1] = 0;
	va_end(ap);

	if(blen < 1 || (size_t)blen >= sizeof(buffer)) {
		return false;
	}

	buffer[blen] = '\n';
	blen++;

	while(blen) {
		ssize_t nsend = send(fd, p, blen, MSG_NOSIGNAL);

		if(nsend == -1 && sockerrno == EINTR) {
			continue;
		} else if(nsend <= 0) {
			return false;
		}

		p += nsend;
		blen -= nsend;
	}

	return true;
}

static void pcap(int fd, FILE *out, uint32_t snaplen) {
	sendline(fd, "%d %d %d", CONTROL, REQ_PCAP, snaplen);
	char data[9018];

	struct {
		uint32_t magic;
		uint16_t major;
		uint16_t minor;
		uint32_t tz_offset;
		uint32_t tz_accuracy;
		uint32_t snaplen;
		uint32_t ll_type;
	} header = {
		0xa1b2c3d4,
		2, 4,
		0, 0,
		snaplen ? snaplen : sizeof(data),
		1,
	};

	struct {
		uint32_t tv_sec;
		uint32_t tv_usec;
		uint32_t len;
		uint32_t origlen;
	} packet;

	struct timeval tv;

	fwrite(&header, sizeof(header), 1, out);
	fflush(out);

	char hdr[128];

	while(recvline(fd, hdr, sizeof(hdr))) {
		int code, req;
		unsigned long len;
		int n = sscanf(hdr, "%d %d %lu", &code, &req, &len);
		gettimeofday(&tv, NULL);

		if(n != 3 || code != CONTROL || req != REQ_PCAP || len > sizeof(data)) {
			break;
		}

		if(!recvdata(fd, data, len)) {
			break;
		}

		packet.tv_sec = tv.tv_sec;
		packet.tv_usec = tv.tv_usec;
		packet.len = len;
		packet.origlen = len;
		fwrite(&packet, sizeof(packet), 1, out);
		fwrite(data, len, 1, out);
		fflush(out);
	}
}

static void log_control(int fd, FILE *out, int level, bool use_color) {
	sendline(fd, "%d %d %d %d", CONTROL, REQ_LOG, level, use_color);

	char data[16384];
	char hdr[128];

	while(recvline(fd, hdr, sizeof(hdr))) {
		int code, req, len;
		int n = sscanf(hdr, "%d %d %d", &code, &req, &len);

		if(n != 3 || code != CONTROL || req != REQ_LOG || len < 0 || (size_t)len > sizeof(data)) {
			break;
		}

		if(!recvdata(fd, data, len)) {
			break;
		}

		fwrite(data, len, 1, out);
		fputc('\n', out);
		fflush(out);
	}
}

static bool stop_tincd(void) {
	if(!connect_tincd(true)) {
		return false;
	}

	sendline(fd, "%d %d", CONTROL, REQ_STOP);

	while(recvline(fd, line, sizeof(line))) {
		// wait for tincd to close the connection...
	}

	closesocket(fd);
	reset_rx_buffer();
	pid = 0;
	fd = -1;

	return true;
}

#ifdef HAVE_WINDOWS
static bool remove_service(void) {
	SC_HANDLE manager = NULL;
	SC_HANDLE service = NULL;
	SERVICE_STATUS status = {0};
	bool success = false;

	manager = OpenSCManager(NULL, NULL, SC_MANAGER_ALL_ACCESS);

	if(!manager) {
		fprintf(stderr, "Could not open service manager: %s\n", winerror(GetLastError()));
		goto exit;
	}

	service = OpenService(manager, identname, SERVICE_ALL_ACCESS);

	if(!service) {
		if(GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) {
			success = stop_tincd();
		} else {
			fprintf(stderr, "Could not open %s service: %s\n", identname, winerror(GetLastError()));
		}

		goto exit;
	}

	if(!ControlService(service, SERVICE_CONTROL_STOP, &status)) {
		fprintf(stderr, "Could not stop %s service: %s\n", identname, winerror(GetLastError()));
	} else {
		fprintf(stderr, "%s service stopped\n", identname);
	}

	if(!DeleteService(service)) {
		fprintf(stderr, "Could not remove %s service: %s\n", identname, winerror(GetLastError()));
		goto exit;
	}

	success = true;

exit:

	if(service) {
		CloseServiceHandle(service);
	}

	if(manager) {
		CloseServiceHandle(manager);
	}

	if(success) {
		fprintf(stderr, "%s service removed\n", identname);
	}

	return success;
}
#endif

static void reload_configuration_control(void) {
	if(!connect_tincd(false)) {
		return;
	}

	if(sendline(fd, "%d %d", CONTROL, REQ_RELOAD)) {
		char reply[256];
		recvline(fd, reply, sizeof(reply));
	}
}

bool connect_tincd(bool verbose) {
	if(fd >= 0) {
#ifdef HAVE_WINDOWS
		WSAPOLLFD pfd = {.fd = (SOCKET)fd, .events = POLLRDNORM};
		int pr = WSAPoll(&pfd, 1, 0);
		bool disconnected = (pr > 0 && (pfd.revents & (POLLRDNORM | POLLERR | POLLHUP)));
#else
		struct pollfd pfd = {.fd = fd, .events = POLLIN};
		int pr = poll(&pfd, 1, 0);
		bool disconnected = (pr > 0 && (pfd.revents & (POLLIN | POLLERR | POLLHUP)));
#endif

		if(disconnected) {
			fprintf(stderr, "Previous connection to tincd lost, reconnecting.\n");
			closesocket(fd);
			reset_rx_buffer();
			fd = -1;
		} else if(pr >= 0) {
			return true;
		} else {
			closesocket(fd);
			reset_rx_buffer();
			fd = -1;
		}
	}

	reset_rx_buffer();

	pidfile_t *pidfile = read_pidfile();

	if(!pidfile) {
		if(verbose) {
			fprintf(stderr, "Could not open pid file %s: %s\n", pidfilename, strerror(errno));
		}

		return false;
	}

	pid = pidfile->pid;
	strcpy(controlcookie, pidfile->cookie);

#ifndef HAVE_WINDOWS
	free(pidfile);

	if((pid == 0) || (kill(pid, 0) && (errno == ESRCH))) {
		fprintf(stderr, "Could not find tincd running at pid %d\n", pid);
		/* clean up the stale socket and pid file */
		unlink(pidfilename);
		unlink(unixsocketname);
		return false;
	}

	struct sockaddr_un sa = {
		.sun_family = AF_UNIX,
	};

	if(strlen(unixsocketname) >= sizeof(sa.sun_path)) {
		fprintf(stderr, "UNIX socket filename %s is too long!", unixsocketname);
		return false;
	}

	strncpy(sa.sun_path, unixsocketname, sizeof(sa.sun_path));

	fd = socket(AF_UNIX, SOCK_STREAM, 0);

	if(fd < 0) {
		if(verbose) {
			fprintf(stderr, "Cannot create UNIX socket: %s\n", sockstrerror(sockerrno));
		}

		return false;
	}

	if(connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		if(verbose) {
			fprintf(stderr, "Cannot connect to UNIX socket %s: %s\n", unixsocketname, sockstrerror(sockerrno));
		}

		closesocket(fd);
		fd = -1;
		return false;
	}

#else
	struct addrinfo hints = {
		.ai_family = AF_UNSPEC,
		.ai_socktype = SOCK_STREAM,
		.ai_protocol = IPPROTO_TCP,
		.ai_flags = 0,
	};

	struct addrinfo *res = NULL;

	if(getaddrinfo(pidfile->host, pidfile->port, &hints, &res) || !res) {
		if(verbose) {
			fprintf(stderr, "Cannot resolve %s port %s: %s\n", pidfile->host, pidfile->port, sockstrerror(sockerrno));
		}

		free(pidfile);
		return false;
	}

	fd = socket(res->ai_family, SOCK_STREAM, IPPROTO_TCP);

	if(fd < 0) {
		if(verbose) {
			fprintf(stderr, "Cannot create TCP socket: %s\n", sockstrerror(sockerrno));
		}

		free(pidfile);
		return false;
	}

	unsigned long arg = 0;

	if(ioctlsocket(fd, FIONBIO, &arg) != 0) {
		if(verbose) {
			fprintf(stderr, "System call `%s' failed: %s\n", "ioctlsocket", sockstrerror(sockerrno));
		}
	}

	if(connect(fd, res->ai_addr, res->ai_addrlen) < 0) {
		if(verbose) {
			fprintf(stderr, "Cannot connect to %s port %s: %s\n", pidfile->host, pidfile->port, sockstrerror(sockerrno));
		}

		free(pidfile);
		closesocket(fd);
		fd = -1;
		return false;
	}

	free(pidfile);
	freeaddrinfo(res);
#endif

#ifdef SO_NOSIGPIPE
	static const int one = 1;
	setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, (void *)&one, sizeof(one));
#endif

	sendline(fd, "%d ^%s %d", ID, controlcookie, TINC_CTL_VERSION_CURRENT);

	char data[4096];
	int version;

	if(!recvline(fd, line, sizeof(line)) || sscanf(line, "%d %4095s %d", &code, data, &version) != 3 || code != 0) {
		if(verbose) {
			fprintf(stderr, "Cannot read greeting from control socket: %s\n", sockstrerror(sockerrno));
		}

		closesocket(fd);
		fd = -1;
		return false;
	}

	if(!recvline(fd, line, sizeof(line)) || sscanf(line, "%d %d %d", &code, &version, &pid) != 3 || code != 4 || version != TINC_CTL_VERSION_CURRENT) {
		if(verbose) {
			fprintf(stderr, "Could not fully establish control socket connection\n");
		}

		closesocket(fd);
		fd = -1;
		return false;
	}

	return true;
}


static int cmd_start(int argc, char *argv[]) {
	if(connect_tincd(false)) {
		if(netname) {
			fprintf(stderr, "A tincd is already running for net `%s' with pid %d.\n", netname, pid);
		} else {
			fprintf(stderr, "A tincd is already running with pid %d.\n", pid);
		}

		return 0;
	}

	char *c;
	char *slash = strrchr(program_name, '/');

#ifdef HAVE_WINDOWS
	c = strrchr(program_name, '\\');

	if(c > slash) {
		slash = c;
	}

#endif

	if(slash++) {
		xasprintf(&c, "%.*stincd", (int)(slash - program_name), program_name);
	} else {
		c = xstrdup("tincd");
	}

	int nargc = 0;
	char **nargv = xzalloc((optind + argc) * sizeof(*nargv));

	char *arg0 = c;
#ifdef HAVE_WINDOWS
	/*
	   Windows has no real concept of an "argv array". A command line is just one string.
	   The CRT of the new process will decode the command line string to generate argv before calling main(), and (by convention)
	   it uses quotes to handle spaces in arguments.
	   Therefore we need to quote all arguments that might contain spaces. No, execvp() won't do that for us (see MSDN).
	   If we don't do that, then execvp() will run fine but any spaces in the filename contained in arg0 will bleed
	   into the next arguments when the spawned process' CRT parses its command line, resulting in chaos.
	*/
	xasprintf(&arg0, "\"%s\"", arg0);
#endif
	nargv[nargc++] = arg0;

	for(int i = 1; i < optind; i++) {
		nargv[nargc++] = orig_argv[i];
	}

	for(int i = 1; i < argc; i++) {
		nargv[nargc++] = argv[i];
	}

#ifdef HAVE_WINDOWS
	int status = spawnvp(_P_WAIT, c, nargv);

	free(nargv);
	free(c);

	if(status == -1) {
		fprintf(stderr, "Error starting %s: %s\n", c, strerror(errno));
		return 1;
	}

	return status;
#else
	int pfd[2] = {-1, -1};

	if(socketpair(AF_UNIX, SOCK_STREAM, 0, pfd)) {
		fprintf(stderr, "Could not create umbilical socket: %s\n", strerror(errno));
		free(nargv);
		free(c);
		return 1;
	}

	pid_t pid = fork();

	if(pid == -1) {
		fprintf(stderr, "Could not fork: %s\n", strerror(errno));
		free(nargv);
		free(c);
		return 1;
	}

	if(!pid) {
		close(pfd[0]);
		char buf[100];
		snprintf(buf, sizeof(buf), "%d %d", pfd[1], use_ansi_escapes(stderr));
		setenv("TINC_UMBILICAL", buf, true);
		exit(execvp(c, nargv));
	} else {
		close(pfd[1]);
	}

	free(nargv);

#ifdef SIGINT
	signal(SIGINT, SIG_IGN);
#endif

	// Pass all log messages from the umbilical to stderr.
	// A nul-byte right before closure means tincd started successfully.
	bool failure = true;
	uint8_t buf[1024];
	ssize_t len;

	while((len = read(pfd[0], buf, sizeof(buf))) > 0) {
		failure = buf[len - 1];

		if(!failure) {
			len--;
		}

		if(write(2, buf, len) != len) {
			// Nothing we can do about it.
		}
	}

	if(len) {
		failure = true;
	}

	close(pfd[0]);

	// Make sure the child process is really gone.
	int status = -1;
	pid_t result = waitpid(pid, &status, 0);

#ifdef SIGINT
	signal(SIGINT, SIG_DFL);
#endif

	bool failed = failure || result != pid || !WIFEXITED(status) || WEXITSTATUS(status);

	if(failed) {
		fprintf(stderr, "Error starting %s\n", c);
	}

	free(c);

	return failed ? EXIT_FAILURE : EXIT_SUCCESS;
#endif
}

static int cmd_stop(int argc, char *argv[]) {
	(void)argv;

	if(argc > 1) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

#ifdef HAVE_WINDOWS
	return remove_service() ? EXIT_SUCCESS : EXIT_FAILURE;
#else

	if(!stop_tincd()) {
		if(pid) {
			if(kill(pid, SIGTERM)) {
				fprintf(stderr, "Could not send TERM signal to process with PID %d: %s\n", pid, strerror(errno));
				return 1;
			}

			fprintf(stderr, "Sent TERM signal to process with PID %d.\n", pid);
			waitpid(pid, NULL, 0);
			return 0;
		}

		return 1;
	}

	return 0;
#endif
}

static int cmd_restart(int argc, char *argv[]) {
	cmd_stop(1, argv);
	return cmd_start(argc, argv);
}

static int cmd_reload(int argc, char *argv[]) {
	(void)argv;

	if(argc > 1) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

	if(!connect_tincd(true)) {
		return 1;
	}

	sendline(fd, "%d %d", CONTROL, REQ_RELOAD);

	if(!recvline(fd, line, sizeof(line)) || sscanf(line, "%d %d %d", &code, &req, &result) != 3 || code != CONTROL || req != REQ_RELOAD || result) {
		fprintf(stderr, "Could not reload configuration.\n");
		return 1;
	}

	return 0;

}

static int dump_invitations(void) {
	char dname[PATH_MAX];
	snprintf(dname, sizeof(dname), "%s" SLASH "invitations", confbase);
	DIR *dir = opendir(dname);

	if(!dir) {
		if(errno == ENOENT) {
			fprintf(stderr, "No outstanding invitations.\n");
			return 0;
		}

		fprintf(stderr, "Cannot not read directory %s: %s\n", dname, strerror(errno));
		return 1;
	}

	struct dirent *ent;

	bool found = false;

	while((ent = readdir(dir))) {
		char buf[MAX_STRING_SIZE];

		if(b64decode_tinc(ent->d_name, buf, 24) != 18) {
			continue;
		}

		char fname[PATH_MAX];

		if((size_t)snprintf(fname, sizeof(fname), "%s" SLASH "%s", dname, ent->d_name) >= sizeof(fname)) {
			fprintf(stderr, "Filename too long: %s" SLASH "%s\n", dname, ent->d_name);
			continue;
		}

		FILE *f = fopen(fname, "r");

		if(!f) {
			fprintf(stderr, "Cannot open %s: %s\n", fname, strerror(errno));
			continue;
		}

		buf[0] = 0;

		if(!fgets(buf, sizeof(buf), f)) {
			fprintf(stderr, "Invalid invitation file %s\n", fname);
			fclose(f);
			continue;
		}

		fclose(f);

		char *eol = buf + strlen(buf);

		while(eol > buf && (eol[-1] == '\t' || eol[-1] == ' ' || eol[-1] == '\r' || eol[-1] == '\n')) {
			*--eol = 0;
		}

		if(strncmp(buf, "Name = ", 7) || !check_id(buf + 7)) {
			fprintf(stderr, "Invalid invitation file %s\n", fname);
			continue;
		}

		found = true;
		printf("%s %s\n", ent->d_name, buf + 7);
	}

	closedir(dir);

	if(!found) {
		fprintf(stderr, "No outstanding invitations.\n");
	}

	return 0;
}

static int cmd_dump(int argc, char *argv[]) {
	bool only_reachable = false;

	if(argc > 2 && !strcasecmp(argv[1], "reachable")) {
		if(strcasecmp(argv[2], "nodes")) {
			fprintf(stderr, "`reachable' only supported for nodes.\n");
			usage(true);
			return 1;
		}

		only_reachable = true;
		argv++;
		argc--;
	}

	if(argc != 2) {
		fprintf(stderr, "Invalid number of arguments.\n");
		usage(true);
		return 1;
	}

	if(!strcasecmp(argv[1], "invitations")) {
		return dump_invitations();
	}

	if(!connect_tincd(true)) {
		return 1;
	}

	int do_graph = 0;

	if(!strcasecmp(argv[1], "nodes")) {
		sendline(fd, "%d %d", CONTROL, REQ_DUMP_NODES);
	} else if(!strcasecmp(argv[1], "edges")) {
		sendline(fd, "%d %d", CONTROL, REQ_DUMP_EDGES);
	} else if(!strcasecmp(argv[1], "subnets")) {
		sendline(fd, "%d %d", CONTROL, REQ_DUMP_SUBNETS);
	} else if(!strcasecmp(argv[1], "connections")) {
		sendline(fd, "%d %d", CONTROL, REQ_DUMP_CONNECTIONS);
	} else if(!strcasecmp(argv[1], "graph")) {
		sendline(fd, "%d %d", CONTROL, REQ_DUMP_NODES);
		sendline(fd, "%d %d", CONTROL, REQ_DUMP_EDGES);
		do_graph = 1;
	} else if(!strcasecmp(argv[1], "digraph")) {
		sendline(fd, "%d %d", CONTROL, REQ_DUMP_NODES);
		sendline(fd, "%d %d", CONTROL, REQ_DUMP_EDGES);
		do_graph = 2;
	} else {
		fprintf(stderr, "Unknown dump type '%s'.\n", argv[1]);
		usage(true);
		return 1;
	}

	if(do_graph == 1) {
		printf("graph {\n");
	} else if(do_graph == 2) {
		printf("digraph {\n");
	}

	char dumpline[16384];

	while(recvline(fd, dumpline, sizeof(dumpline))) {
		char node1[4096], node2[4096];
		int n = sscanf(dumpline, "%d %d %4095s %4095s", &code, &req, node1, node2);

		if(n == 2) {
			if(do_graph && req == REQ_DUMP_NODES) {
				continue;
			} else {
				if(do_graph) {
					printf("}\n");
				}

				return 0;
			}
		}

		if(n < 2) {
			break;
		}

		char node[4096];
		char id[4096];
		char from[4096];
		char to[4096];
		char subnet[4096];
		char host[4096];
		char port[4096];
		char local_host[4096];
		char local_port[4096];
		char via[4096];
		char nexthop[4096];
		int cipher, digest, maclength, compression, distance, socket, weight;
		short int pmtu, minmtu, maxmtu;
		unsigned int options;
		node_status_t status;
		long int last_state_change;
		int udp_ping_rtt;
		uint64_t in_packets, in_bytes, out_packets, out_bytes;
		char transports[4096] = "plain";

		switch(req) {
		case REQ_DUMP_NODES: {
			int n = sscanf(dumpline, "%*d %*d %4095s %4095s %4095s port %4095s %d %d %d %d %x %"PRIx32" %4095s %4095s %d %hd %hd %hd %ld %d %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64" %4095s", node, id, host, port, &cipher, &digest, &maclength, &compression, &options, &status.value, nexthop, via, &distance, &pmtu, &minmtu, &maxmtu, &last_state_change, &udp_ping_rtt, &in_packets, &in_bytes, &out_packets, &out_bytes, transports);

			if(n < 22) {
				fprintf(stderr, "Unable to parse node dump from tincd: %s\n", dumpline);
				return 1;
			}

			if(do_graph) {
				const char *color = "black";

				if(!strcmp(host, "MYSELF")) {
					color = "green";
				} else if(!status.reachable) {
					color = "red";
				} else if(strcmp(via, node)) {
					color = "orange";
				} else if(!status.validkey) {
					color = "black";
				} else if(minmtu > 0) {
					color = "green";
				}

				printf(" \"%s\" [label = \"%s\", color = \"%s\"%s];\n", node, node, color, strcmp(host, "MYSELF") ? "" : ", style = \"filled\"");
			} else {
				if(only_reachable && !status.reachable) {
					continue;
				}

				printf("%s id %s at %s port %s cipher %d digest %d maclength %d compression %d options %x status %04x nexthop %s via %s distance %d pmtu %d (min %d max %d) rx %"PRIu64" %"PRIu64" tx %"PRIu64" %"PRIu64" transports %s",
				       node, id, host, port, cipher, digest, maclength, compression, options, status.value, nexthop, via, distance, pmtu, minmtu, maxmtu, in_packets, in_bytes, out_packets, out_bytes, transports);

				if(udp_ping_rtt != -1) {
					printf(" rtt %d.%03d", udp_ping_rtt / 1000, udp_ping_rtt % 1000);
				}

				printf("\n");
			}
		}
		break;

		case REQ_DUMP_EDGES: {
			int n = sscanf(dumpline, "%*d %*d %4095s %4095s %4095s port %4095s %4095s port %4095s %x %d", from, to, host, port, local_host, local_port, &options, &weight);

			if(n != 8) {
				fprintf(stderr, "Unable to parse edge dump from tincd.\n");
				return 1;
			}

			if(do_graph) {
				float w = 1.0f + 65536.0f / (float)weight;

				if(do_graph == 1 && strcmp(node1, node2) > 0) {
					printf(" \"%s\" -- \"%s\" [w = %f, weight = %f];\n", node1, node2, w, w);
				} else if(do_graph == 2) {
					printf(" \"%s\" -> \"%s\" [w = %f, weight = %f];\n", node1, node2, w, w);
				}
			} else {
				printf("%s to %s at %s port %s local %s port %s options %x weight %d\n", from, to, host, port, local_host, local_port, options, weight);
			}
		}
		break;

		case REQ_DUMP_SUBNETS: {
			int n = sscanf(dumpline, "%*d %*d %4095s %4095s", subnet, node);

			if(n != 2) {
				fprintf(stderr, "Unable to parse subnet dump from tincd.\n");
				return 1;
			}

			printf("%s owner %s\n", strip_weight(subnet), node);
		}
		break;

		case REQ_DUMP_CONNECTIONS: {
			char carrier[4096] = "plain";
			int n = sscanf(dumpline, "%*d %*d %4095s %4095s port %4095s %x %d %x %4095s", node, host, port, &options, &socket, &status.value, carrier);

			if(n < 6) {
				fprintf(stderr, "Unable to parse connection dump from tincd.\n");
				return 1;
			}

			printf("%s at %s port %s options %x socket %d status %x transport %s\n", node, host, port, options, socket, status.value, carrier);
		}
		break;

		default:
			fprintf(stderr, "Unable to parse dump from tincd.\n");
			return 1;
		}
	}

	fprintf(stderr, "Error receiving dump.\n");
	return 1;
}

static int cmd_purge(int argc, char *argv[]) {
	(void)argv;

	if(argc > 1) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

	if(!connect_tincd(true)) {
		return 1;
	}

	sendline(fd, "%d %d", CONTROL, REQ_PURGE);

	if(!recvline(fd, line, sizeof(line)) || sscanf(line, "%d %d %d", &code, &req, &result) != 3 || code != CONTROL || req != REQ_PURGE || result) {
		fprintf(stderr, "Could not purge old information.\n");
		return 1;
	}

	return 0;
}

static int cmd_debug(int argc, char *argv[]) {
	if(argc != 2) {
		fprintf(stderr, "Invalid number of arguments.\n");
		return 1;
	}

	if(!connect_tincd(true)) {
		return 1;
	}

	int debuglevel = atoi(argv[1]);
	int origlevel;

	sendline(fd, "%d %d %d", CONTROL, REQ_SET_DEBUG, debuglevel);

	if(!recvline(fd, line, sizeof(line)) || sscanf(line, "%d %d %d", &code, &req, &origlevel) != 3 || code != CONTROL || req != REQ_SET_DEBUG) {
		fprintf(stderr, "Could not set debug level.\n");
		return 1;
	}

	fprintf(stderr, "Old level %d, new level %d.\n", origlevel, debuglevel);
	return 0;
}

static int cmd_retry(int argc, char *argv[]) {
	(void)argv;

	if(argc > 1) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

	if(!connect_tincd(true)) {
		return 1;
	}

	sendline(fd, "%d %d", CONTROL, REQ_RETRY);

	if(!recvline(fd, line, sizeof(line)) || sscanf(line, "%d %d %d", &code, &req, &result) != 3 || code != CONTROL || req != REQ_RETRY || result) {
		fprintf(stderr, "Could not retry outgoing connections.\n");
		return 1;
	}

	return 0;
}

static int cmd_connect(int argc, char *argv[]) {
	if(argc != 2) {
		fprintf(stderr, "Invalid number of arguments.\n");
		return 1;
	}

	if(!check_id(argv[1])) {
		fprintf(stderr, "Invalid name for node.\n");
		return 1;
	}

	if(!connect_tincd(true)) {
		return 1;
	}

	sendline(fd, "%d %d %s", CONTROL, REQ_CONNECT, argv[1]);

	if(!recvline(fd, line, sizeof(line)) || sscanf(line, "%d %d %d", &code, &req, &result) != 3 || code != CONTROL || req != REQ_CONNECT || result) {
		fprintf(stderr, "Could not connect to %s.\n", argv[1]);
		return 1;
	}

	return 0;
}

static int cmd_disconnect(int argc, char *argv[]) {
	if(argc != 2) {
		fprintf(stderr, "Invalid number of arguments.\n");
		return 1;
	}

	if(!check_id(argv[1])) {
		fprintf(stderr, "Invalid name for node.\n");
		return 1;
	}

	if(!connect_tincd(true)) {
		return 1;
	}

	sendline(fd, "%d %d %s", CONTROL, REQ_DISCONNECT, argv[1]);

	if(!recvline(fd, line, sizeof(line)) || sscanf(line, "%d %d %d", &code, &req, &result) != 3 || code != CONTROL || req != REQ_DISCONNECT || result) {
		fprintf(stderr, "Could not disconnect %s.\n", argv[1]);
		return 1;
	}

	return 0;
}

static int cmd_top(int argc, char *argv[]) {
	(void)argv;

	if(argc > 1) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

#ifdef HAVE_CURSES

	if(!connect_tincd(true)) {
		return 1;
	}

	top(fd);
	return 0;
#else
	fprintf(stderr, "This version of tinc was compiled without support for the curses library.\n");
	return 1;
#endif
}

static int cmd_pcap(int argc, char *argv[]) {
	if(argc > 2) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

	if(!connect_tincd(true)) {
		return 1;
	}

	pcap(fd, stdout, argc > 1 ? atoi(argv[1]) : 0);
	return 0;
}

#ifdef SIGINT
static void sigint_handler(int sig) {
	(void)sig;

	if(write(2, "\n", 1) < 0) {
		// nothing we can do
	}

	shutdown(fd, SHUT_RDWR);
}
#endif

static int cmd_log(int argc, char *argv[]) {
	if(argc > 2) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

	if(!connect_tincd(true)) {
		return 1;
	}

#ifdef SIGINT
	signal(SIGINT, sigint_handler);
#endif

	bool use_color = use_ansi_escapes(stdout);
	log_control(fd, stdout, argc > 1 ? atoi(argv[1]) : DEBUG_UNSET, use_color);

#ifdef SIGINT
	signal(SIGINT, SIG_DFL);
#endif

	closesocket(fd);
	reset_rx_buffer();
	fd = -1;
	return 0;
}

static int cmd_pid(int argc, char *argv[]) {
	(void)argv;

	if(argc > 1) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

	if(!connect_tincd(true) || !pid) {
		return 1;
	}

	printf("%d\n", pid);
	return 0;
}

static int cmd_diag_port(int argc, char *argv[]) {
	if(argc > 2) {
		fprintf(stderr, "Usage: diag-port [port]\n");
		return 1;
	}

	if(!connect_tincd(true)) {
		return 1;
	}

	int port = argc > 1 ? atoi(argv[1]) : -1;
	int active_port = 0;

	sendline(fd, "%d %d %d", CONTROL, REQ_DIAG_PORT, port);

	if(!recvline(fd, line, sizeof(line)) ||
	                sscanf(line, "%d %d %d %d", &code, &req, &result, &active_port) != 4 ||
	                code != CONTROL || req != REQ_DIAG_PORT || result != 0) {
		fprintf(stderr, "Could not query/set diagnostic port.\n");
		return 1;
	}

	printf("%d\n", active_port);
	return 0;
}

static int run_diag_ping_query(const char *dst_ip, int size, int ttl, int df, int timeout_ms,
                               char *from_ip, size_t from_len,
                               char *node_name, size_t node_len,
                               int *icmp_type, int *icmp_code,
                               long *rtt_us, int *reply_ttl, int *next_mtu) {
	if(from_ip && from_len) {
		snprintf(from_ip, from_len, "-");
	}

	if(node_name && node_len) {
		snprintf(node_name, node_len, "-");
	}

	if(icmp_type) {
		*icmp_type = -1;
	}

	if(icmp_code) {
		*icmp_code = -1;
	}

	if(rtt_us) {
		*rtt_us = -1;
	}

	if(reply_ttl) {
		*reply_ttl = 0;
	}

	if(next_mtu) {
		*next_mtu = 0;
	}

	sendline(fd, "%d %d %s %d %d %d %d", CONTROL, REQ_DIAG_PING, dst_ip, size, ttl, df, timeout_ms);

	char r_from[64] = "-";
	char r_node[128] = "-";
	int r_type = -1, r_code = -1, r_ttl = 0, r_mtu = 0;
	long r_rtt = -1;

	if(!recvline(fd, line, sizeof(line)) ||
	                sscanf(line, "%d %d %d %63s %127s %d %d %ld %d %d",
	                       &code, &req, &result, r_from, r_node,
	                       &r_type, &r_code, &r_rtt, &r_ttl, &r_mtu) < 3 ||
	                code != CONTROL || req != REQ_DIAG_PING) {
		return -1;
	}

	if(from_ip && from_len) {
		snprintf(from_ip, from_len, "%s", r_from);
	}

	if(node_name && node_len) {
		snprintf(node_name, node_len, "%s", r_node);
	}

	if(icmp_type) {
		*icmp_type = r_type;
	}

	if(icmp_code) {
		*icmp_code = r_code;
	}

	if(rtt_us) {
		*rtt_us = r_rtt;
	}

	if(reply_ttl) {
		*reply_ttl = r_ttl;
	}

	if(next_mtu) {
		*next_mtu = r_mtu;
	}

	return result;
}

static int cmd_diag_ping(int argc, char *argv[]) {
	if(argc < 2 || argc > 6) {
		fprintf(stderr, "Usage: diag-ping <dst_ip> [size] [ttl] [df] [timeout_ms]\n");
		return 1;
	}

	if(!connect_tincd(true)) {
		return 1;
	}

	const char *dst_ip = argv[1];
	int size = argc > 2 ? atoi(argv[2]) : 56;
	int ttl = argc > 3 ? atoi(argv[3]) : 64;
	int df = argc > 4 ? atoi(argv[4]) : 0;
	int timeout_ms = argc > 5 ? atoi(argv[5]) : 2000;

	char from_ip[64];
	char node_name[128];
	int icmp_type = -1, icmp_code = -1, reply_ttl = 0, next_mtu = 0;
	long rtt_us = -1;

	int rc = run_diag_ping_query(dst_ip, size, ttl, df, timeout_ms,
	                             from_ip, sizeof(from_ip),
	                             node_name, sizeof(node_name),
	                             &icmp_type, &icmp_code, &rtt_us, &reply_ttl, &next_mtu);

	if(rc < 0) {
		fprintf(stderr, "Could not run diagnostic ping.\n");
		return 1;
	}

	if(rc == 0) {
		printf("OK from=%s node=%s type=%d code=%d rtt_ms=%.3f ttl=%d mtu=%d\n",
		       from_ip, node_name, icmp_type, icmp_code, (double)rtt_us / 1000.0, reply_ttl, next_mtu);
		return 0;
	} else if(rc == 1) {
		printf("TIMEOUT dst=%s ttl=%d size=%d\n", dst_ip, ttl, size);
		return 1;
	} else {
		fprintf(stderr, "Diagnostic ping failed (error %d).\n", rc);
		return 1;
	}
}

typedef void (*mp_line_cb_t)(int rres, const char *rest, void *ctx);

static int query_multipath_stream(const char *argline, mp_line_cb_t cb, void *ctx, const char *err_label) {
	sendline(fd, "%d %d %s", CONTROL, REQ_MULTIPATH, argline);

	while(recvline(fd, line, sizeof(line))) {
		int rcode = 0, rreq = 0, rres = -1;
		int offset = 0;

		if(sscanf(line, "%d %d %d%n", &rcode, &rreq, &rres, &offset) < 3 ||
		                rcode != CONTROL || rreq != REQ_MULTIPATH) {
			fprintf(stderr, "Unexpected response from tincd.\n");
			return 1;
		}

		if(rres == 2) {
			return 0;
		}

		if(rres < 0) {
			if(rres == -2) {
				fprintf(stderr, "Peer not found for %s.\n", err_label);
			} else {
				fprintf(stderr, "Multipath %s query failed (err=%d).\n", err_label, rres);
			}

			return 1;
		}

		const char *rest = line + offset;

		while(*rest == ' ') {
			rest++;
		}

		if(cb) {
			cb(rres, rest, ctx);
		} else {
			printf("%s\n", rest);
		}
	}

	return 1;
}

static int cmd_multipath(int argc, char *argv[]) {
	if(!connect_tincd(true)) {
		return 1;
	}

	const char *subcmd = argc > 1 ? argv[1] : "status";

	if(!strcasecmp(subcmd, "status")) {
		return query_multipath_stream("status", NULL, NULL, "status");
	}

	if(!strcasecmp(subcmd, "detail")) {
		return query_multipath_stream("detail", NULL, NULL, "detail");
	}

	if(!strcasecmp(subcmd, "recycle")) {
		char argbuf[256];

		if(argc >= 4) {
			snprintf(argbuf, sizeof(argbuf), "recycle %s %s", argv[2], argv[3]);
		} else if(argc == 3) {
			snprintf(argbuf, sizeof(argbuf), "recycle %s", argv[2]);
		} else {
			snprintf(argbuf, sizeof(argbuf), "recycle all slow");
		}

		return query_multipath_stream(argbuf, NULL, NULL, "recycle");
	}

	if(!strcasecmp(subcmd, "mode")) {
		if(argc < 3 || argc > 4) {
			fprintf(stderr, "Usage: multipath mode <off|failover|flowhash|redundant|split> [connections]\n");
			return 1;
		}

		if(argc == 4) {
			sendline(fd, "%d %d mode %s %s", CONTROL, REQ_MULTIPATH, argv[2], argv[3]);
		} else {
			sendline(fd, "%d %d mode %s", CONTROL, REQ_MULTIPATH, argv[2]);
		}

		if(!recvline(fd, line, sizeof(line)) ||
		                sscanf(line, "%d %d %d", &code, &req, &result) != 3 ||
		                code != CONTROL || req != REQ_MULTIPATH || result != 0) {
			fprintf(stderr, "Could not set multipath mode.\n");
			return 1;
		}

		return 0;
	}

	if(!strcasecmp(subcmd, "uplink")) {
		if(argc < 4) {
			fprintf(stderr, "Usage: multipath uplink add <name> [ip|-] [weight] [backup:0|1] [mark] [net_handle] [up:0|1]\n"
			                "       multipath uplink del <name>\n");
			return 1;
		}

		const char *action = argv[2];
		const char *uname = argv[3];

		if(!strcasecmp(action, "del") || !strcasecmp(action, "remove")) {
			sendline(fd, "%d %d uplink del %s", CONTROL, REQ_MULTIPATH, uname);
		} else {
			const char *ip = argc > 4 ? argv[4] : "-";
			const char *weight = argc > 5 ? argv[5] : "100";
			const char *backup = argc > 6 ? argv[6] : "0";
			const char *mark = argc > 7 ? argv[7] : "0";
			const char *handle = argc > 8 ? argv[8] : "0";
			const char *up = argc > 9 ? argv[9] : "1";
			sendline(fd, "%d %d uplink %s %s %s %s %s %s %s %s",
			         CONTROL, REQ_MULTIPATH, action, uname, ip, weight, backup, mark, handle, up);
		}

		if(!recvline(fd, line, sizeof(line)) ||
		                sscanf(line, "%d %d %d", &code, &req, &result) != 3 ||
		                code != CONTROL || req != REQ_MULTIPATH || result != 0) {
			fprintf(stderr, "Could not update multipath uplink.\n");
			return 1;
		}

		return 0;
	}

	if(!strcasecmp(subcmd, "pacing")) {
		char argbuf[256];

		if(argc >= 4) {
			snprintf(argbuf, sizeof(argbuf), "pacing %s %s", argv[2], argv[3]);
		} else if(argc == 3) {
			snprintf(argbuf, sizeof(argbuf), "pacing %s", argv[2]);
		} else {
			snprintf(argbuf, sizeof(argbuf), "pacing all");
		}

		return query_multipath_stream(argbuf, NULL, NULL, "pacing");
	}

	fprintf(stderr, "Usage: multipath [status | detail | recycle [peer|all] [slow|all] | pacing [peer|all] [auto|off|reset|<Bps>] | mode <mode> [conns] | uplink add|del ...]\n");
	return 1;
}

#define DOCTOR_MAX_UPLINKS 16
#define DOCTOR_MAX_NODES 64
#define DOCTOR_MAX_CONNS 256
#define DOCTOR_MAX_ISSUES 128
#define DOCTOR_MAX_CONNECTTO 32

typedef struct doctor_uplink_t {
	int idx;
	char name[64];
	char state[16];
	int weight;
	int backup;
	unsigned long long tx;
	unsigned long long rx;
} doctor_uplink_t;

typedef struct doctor_node_t {
	char name[128];
	int reachable;
	int direct;
	char via[128];
	char nexthop[128];
	char vpn_ip[64];
	int conns;
	int udp_ok;
	double udp_rtt_ms;
	int udp_paths;
	int udp_unans;
	char udp_ep[160];
	int mtu;
	int minmtu;
	int maxmtu;
	int tcponly;
	int no_direct;
	char pref[128];
	unsigned long rx_seq;
	unsigned long rx_ok;
	unsigned long long in_pkts;
	unsigned long long out_pkts;
	int primary_uplink;
	unsigned int tcp_pacing_Bps;
	int auto_pacing;
	unsigned int auto_budget_Bps;
	unsigned int policer_Bps;
	bool probed;
	bool probe_ok;
	double probe_rtt_ms;
	bool probe_mtu_checked;
	bool probe_mtu_ok;
	int probe_mtu_next;
	int probe_mtu_type;
	int peer_tier;
	int tier_quarantined;
	int tier_penalty;
	int tier_flaps;
	int tier_stable_s;
	int tier_hold_s;
	int fallback_conn;
} doctor_node_t;

typedef struct doctor_conn_t {
	char peer[128];
	char role[16];
	char dir[8];
	int fd;
	int active;
	int verified;
	int uplink;
	char carrier[32];
	char ep[160];
	long age_s;
	long last_ping_s;
	unsigned long outbuf;
	unsigned long txbuf;
	double rtt_ms;
	double min_rtt_ms;
	unsigned int cwnd;
	unsigned int retrans;
	unsigned int segs_out;
	double pacing_mbps;
	double pacing_cap_mbps;
	int slot;
	int degraded;
	unsigned int score;
	int canary;
} doctor_conn_t;

typedef struct doctor_issue_t {
	char sev[8];
	char comp[64];
	char peer[128];
	char msg[512];
	char hint[512];
} doctor_issue_t;

typedef struct doctor_report_t {
	char self_name[128];
	char vpn_ip[64];
	char mode[32];
	int target_conns;
	int uplink_count;
	long maxoutbuf;
	char conf_transports[128];
	char conf_pref_transports[128];
	char conf_mp_mode[32];
	int conf_mp_conns;
	long conf_maxoutbuf;
	char connect_to[DOCTOR_MAX_CONNECTTO][128];
	int connect_to_count;
	doctor_uplink_t uplinks[DOCTOR_MAX_UPLINKS];
	int uplinks_n;
	doctor_node_t nodes[DOCTOR_MAX_NODES];
	int nodes_n;
	doctor_conn_t conns[DOCTOR_MAX_CONNS];
	int conns_n;
	doctor_issue_t issues[DOCTOR_MAX_ISSUES];
	int issues_n;
	int crit_count;
	int warn_count;
	int fix_promoted;
	int fix_recycled;
	int tier_gate;
	int active_tier;
	int max_tier;
	char tier_state[32];
	unsigned int tier_transitions;
	unsigned int tier_rejects;
	unsigned int tier_redirects;
} doctor_report_t;

static bool kv_get(const char *src, const char *key, char *dst, size_t dlen) {
	if(!src || !key || !dst || dlen == 0) {
		return false;
	}

	dst[0] = '\0';
	size_t klen = strlen(key);
	const char *p = src;

	while(*p) {
		while(*p == ' ' || *p == '\t') {
			p++;
		}

		if(!*p) {
			break;
		}

		const char *end = p;

		while(*end && *end != ' ' && *end != '\t') {
			end++;
		}

		size_t tlen = (size_t)(end - p);

		if(tlen > klen && !strncmp(p, key, klen) && p[klen] == '=') {
			size_t vlen = tlen - klen - 1;

			if(vlen >= dlen) {
				vlen = dlen - 1;
			}

			memcpy(dst, p + klen + 1, vlen);
			dst[vlen] = '\0';
			return true;
		}

		p = end;
	}

	return false;
}

static int kv_get_int(const char *src, const char *key, int defval) {
	char tmp[64];
	return kv_get(src, key, tmp, sizeof(tmp)) ? atoi(tmp) : defval;
}

static long kv_get_long(const char *src, const char *key, long defval) {
	char tmp[64];
	return kv_get(src, key, tmp, sizeof(tmp)) ? atol(tmp) : defval;
}

static unsigned long kv_get_ulong(const char *src, const char *key, unsigned long defval) {
	char tmp[64];
	return kv_get(src, key, tmp, sizeof(tmp)) ? strtoul(tmp, NULL, 10) : defval;
}

static unsigned long long kv_get_ullong(const char *src, const char *key, unsigned long long defval) {
	char tmp[64];
	return kv_get(src, key, tmp, sizeof(tmp)) ? strtoull(tmp, NULL, 10) : defval;
}

static double kv_get_double(const char *src, const char *key, double defval) {
	char tmp[64];
	return kv_get(src, key, tmp, sizeof(tmp)) ? atof(tmp) : defval;
}

static void doctor_collect_cb(int rres, const char *rest, void *ctx) {
	(void)rres;
	doctor_report_t *rep = ctx;

	if(!rep || !rest || !*rest) {
		return;
	}

	char kind[32] = "";

	if(sscanf(rest, "%31s", kind) != 1) {
		return;
	}

	if(!strcmp(kind, "summary")) {
		kv_get(rest, "name", rep->self_name, sizeof(rep->self_name));
		kv_get(rest, "vpn_ip", rep->vpn_ip, sizeof(rep->vpn_ip));
		kv_get(rest, "mode", rep->mode, sizeof(rep->mode));
		rep->target_conns = kv_get_int(rest, "target_conns", 1);
		rep->uplink_count = kv_get_int(rest, "uplinks", 0);
		rep->maxoutbuf = kv_get_long(rest, "maxoutbuf", 0);
		rep->tier_gate = kv_get_int(rest, "tier_gate", 0);
		rep->active_tier = kv_get_int(rest, "active_tier", 1);
		rep->max_tier = kv_get_int(rest, "max_tier", 1);
		kv_get(rest, "tier_state", rep->tier_state, sizeof(rep->tier_state));
		rep->tier_transitions = (unsigned int)kv_get_ulong(rest, "tier_transitions", 0);
		rep->tier_rejects = (unsigned int)kv_get_ulong(rest, "tier_rejects", 0);
		rep->tier_redirects = (unsigned int)kv_get_ulong(rest, "tier_redirects", 0);
	} else if(!strcmp(kind, "uplink") && rep->uplinks_n < DOCTOR_MAX_UPLINKS) {
		doctor_uplink_t *u = &rep->uplinks[rep->uplinks_n++];
		memset(u, 0, sizeof(*u));
		u->idx = kv_get_int(rest, "idx", -1);
		kv_get(rest, "name", u->name, sizeof(u->name));
		kv_get(rest, "state", u->state, sizeof(u->state));
		u->weight = kv_get_int(rest, "weight", 100);
		u->backup = kv_get_int(rest, "backup", 0);
		u->tx = kv_get_ullong(rest, "tx", 0);
		u->rx = kv_get_ullong(rest, "rx", 0);
	} else if(!strcmp(kind, "node") && rep->nodes_n < DOCTOR_MAX_NODES) {
		doctor_node_t *nd = &rep->nodes[rep->nodes_n++];
		memset(nd, 0, sizeof(*nd));
		kv_get(rest, "name", nd->name, sizeof(nd->name));
		nd->reachable = kv_get_int(rest, "reachable", 0);
		nd->direct = kv_get_int(rest, "direct", 0);
		kv_get(rest, "via", nd->via, sizeof(nd->via));
		kv_get(rest, "nexthop", nd->nexthop, sizeof(nd->nexthop));
		kv_get(rest, "vpn_ip", nd->vpn_ip, sizeof(nd->vpn_ip));
		nd->conns = kv_get_int(rest, "conns", 0);
		nd->udp_ok = kv_get_int(rest, "udp_ok", 0);
		nd->udp_rtt_ms = kv_get_double(rest, "udp_rtt_ms", -1.0);
		nd->udp_paths = kv_get_int(rest, "udp_paths", 0);
		nd->udp_unans = kv_get_int(rest, "udp_unans", 0);
		kv_get(rest, "udp_ep", nd->udp_ep, sizeof(nd->udp_ep));
		nd->mtu = kv_get_int(rest, "mtu", 0);
		nd->minmtu = kv_get_int(rest, "minmtu", 0);
		nd->maxmtu = kv_get_int(rest, "maxmtu", 0);
		nd->tcponly = kv_get_int(rest, "tcponly", 0);
		nd->no_direct = kv_get_int(rest, "no_direct", 0);
		kv_get(rest, "pref", nd->pref, sizeof(nd->pref));
		nd->rx_seq = kv_get_ulong(rest, "rx_seq", 0);
		nd->rx_ok = kv_get_ulong(rest, "rx_ok", 0);
		nd->in_pkts = kv_get_ullong(rest, "in_pkts", 0);
		nd->out_pkts = kv_get_ullong(rest, "out_pkts", 0);
		nd->primary_uplink = kv_get_int(rest, "primary_uplink", -1);
		nd->tcp_pacing_Bps = (unsigned int)kv_get_ulong(rest, "tcp_pacing_Bps", 0);
		nd->auto_pacing = kv_get_int(rest, "auto_pacing", 1);
		nd->auto_budget_Bps = (unsigned int)kv_get_ulong(rest, "auto_budget_Bps", 0);
		nd->policer_Bps = (unsigned int)kv_get_ulong(rest, "policer_Bps", 0);
		nd->peer_tier = kv_get_int(rest, "peer_tier", 1);
		nd->tier_quarantined = kv_get_int(rest, "tier_quarantined", 0);
		nd->tier_penalty = kv_get_int(rest, "tier_penalty", 0);
		nd->tier_flaps = kv_get_int(rest, "tier_flaps", 0);
		nd->tier_stable_s = kv_get_int(rest, "tier_stable_s", 0);
		nd->tier_hold_s = kv_get_int(rest, "tier_hold_s", 0);
		nd->fallback_conn = kv_get_int(rest, "fallback_conn", 0);
	} else if(!strcmp(kind, "conn") && rep->conns_n < DOCTOR_MAX_CONNS) {
		doctor_conn_t *cn = &rep->conns[rep->conns_n++];
		memset(cn, 0, sizeof(*cn));
		kv_get(rest, "peer", cn->peer, sizeof(cn->peer));
		kv_get(rest, "role", cn->role, sizeof(cn->role));
		kv_get(rest, "dir", cn->dir, sizeof(cn->dir));
		cn->fd = kv_get_int(rest, "fd", -1);
		cn->active = kv_get_int(rest, "active", 0);
		cn->verified = kv_get_int(rest, "verified", 0);
		cn->uplink = kv_get_int(rest, "uplink", -1);
		kv_get(rest, "carrier", cn->carrier, sizeof(cn->carrier));
		kv_get(rest, "ep", cn->ep, sizeof(cn->ep));
		cn->age_s = kv_get_long(rest, "age_s", -1);
		cn->last_ping_s = kv_get_long(rest, "last_ping_s", -1);
		cn->outbuf = kv_get_ulong(rest, "outbuf", 0);
		cn->txbuf = kv_get_ulong(rest, "txbuf", 0);
		cn->rtt_ms = kv_get_double(rest, "rtt_ms", -1.0);
		cn->min_rtt_ms = kv_get_double(rest, "min_rtt_ms", -1.0);
		cn->cwnd = (unsigned int)kv_get_ulong(rest, "cwnd", 0);
		cn->retrans = (unsigned int)kv_get_ulong(rest, "retrans", 0);
		cn->segs_out = (unsigned int)kv_get_ulong(rest, "segs_out", 0);
		cn->pacing_mbps = kv_get_double(rest, "pacing_mbps", -1.0);
		cn->pacing_cap_mbps = kv_get_double(rest, "pacing_cap_mbps", 0.0);
		cn->slot = kv_get_int(rest, "slot", -1);
		cn->degraded = kv_get_int(rest, "degraded", 0);
		cn->score = (unsigned int)kv_get_ulong(rest, "score", 100);
		cn->canary = kv_get_int(rest, "canary", 0);
	}
}

static void doctor_recycle_cb(int rres, const char *rest, void *ctx) {
	(void)rres;
	doctor_report_t *rep = ctx;

	if(!rep || !rest) {
		return;
	}

	if(!strncmp(rest, "promoted=", 9)) {
		rep->fix_promoted = kv_get_int(rest, "promoted", rep->fix_promoted);
		rep->fix_recycled = kv_get_int(rest, "recycled", rep->fix_recycled);
	}
}

static void doctor_add_issue(doctor_report_t *rep, const char *sev, const char *comp,
                             const char *peer, const char *hint, const char *fmt, ...) {
	if(!rep || rep->issues_n >= DOCTOR_MAX_ISSUES) {
		return;
	}

	doctor_issue_t *iss = &rep->issues[rep->issues_n++];
	memset(iss, 0, sizeof(*iss));
	snprintf(iss->sev, sizeof(iss->sev), "%s", sev ? sev : "INFO");
	snprintf(iss->comp, sizeof(iss->comp), "%s", comp ? comp : "vpn");
	snprintf(iss->peer, sizeof(iss->peer), "%s", peer ? peer : "-");
	snprintf(iss->hint, sizeof(iss->hint), "%s", hint ? hint : "");

	va_list ap;
	va_start(ap, fmt);
	vsnprintf(iss->msg, sizeof(iss->msg), fmt, ap);
	va_end(ap);

	if(!strcmp(iss->sev, "CRIT")) {
		rep->crit_count++;
	} else if(!strcmp(iss->sev, "WARN")) {
		rep->warn_count++;
	}
}

static FILE *open_server_conf_fp(void) {
	if(yamlconf_path && yamlconf_global) {
		char *text = yamlconf_options_text(yamlconf_global, netname);
		FILE *f = yamlconf_content_fp(text ? text : "");
		free(text);
		return f;
	}

	if(!tinc_conf) {
		return NULL;
	}

	return fopen(tinc_conf, "r");
}

static void append_csv_opt(char *dst, size_t dlen, const char *val) {
	if(!dst || dlen == 0 || !val || !*val) {
		return;
	}

	size_t cur = strlen(dst);

	if(cur == 0) {
		snprintf(dst, dlen, "%s", val);
		return;
	}

	if(cur + 1 < dlen) {
		snprintf(dst + cur, dlen - cur, ",%s", val);
	}
}

static void doctor_read_local_conf(doctor_report_t *rep) {
	FILE *f = open_server_conf_fp();

	if(!f) {
		return;
	}

	char cfgline[1024];

	while(fgets(cfgline, sizeof(cfgline), f)) {
		char *p = cfgline;

		while(*p == ' ' || *p == '\t') {
			p++;
		}

		if(!*p || *p == '#' || *p == '\r' || *p == '\n') {
			continue;
		}

		size_t klen = strcspn(p, "\t =");
		char *val = p + klen;
		val += strspn(val, "\t ");

		if(*val == '=') {
			val++;
			val += strspn(val, "\t ");
		}

		if(!rstrip(val)) {
			continue;
		}

		p[klen] = '\0';

		if(!strcasecmp(p, "ConnectTo") && rep->connect_to_count < DOCTOR_MAX_CONNECTTO) {
			snprintf(rep->connect_to[rep->connect_to_count++], 128, "%s", val);
		} else if(!strcasecmp(p, "Transports")) {
			append_csv_opt(rep->conf_transports, sizeof(rep->conf_transports), val);
		} else if(!strcasecmp(p, "PreferredTransports")) {
			append_csv_opt(rep->conf_pref_transports, sizeof(rep->conf_pref_transports), val);
		} else if(!strcasecmp(p, "MultipathMode")) {
			snprintf(rep->conf_mp_mode, sizeof(rep->conf_mp_mode), "%s", val);
		} else if(!strcasecmp(p, "MultipathConnections")) {
			rep->conf_mp_conns = atoi(val);
		} else if(!strcasecmp(p, "MaxOutputBufferSize")) {
			rep->conf_maxoutbuf = atol(val);
		}
	}

	fclose(f);
}

static bool token_in_list(const char *list, const char *needle) {
	if(!list || !*list || !strcmp(list, "-") || !needle || !*needle) {
		return false;
	}

	const char *p = list;
	size_t nlen = strlen(needle);

	while(*p) {
		while(*p && strchr(", \t\r\n", *p)) {
			p++;
		}

		if(!*p) {
			break;
		}

		const char *end = p;

		while(*end && !strchr(", \t\r\n", *end)) {
			end++;
		}

		if((size_t)(end - p) == nlen && !strncasecmp(p, needle, nlen)) {
			return true;
		}

		p = end;
	}

	return false;
}

static bool first_token_of(const char *list, char *out, size_t olen) {
	if(!out || olen == 0) {
		return false;
	}

	out[0] = '\0';

	if(!list || !*list || !strcmp(list, "-")) {
		return false;
	}

	const char *p = list;

	while(*p && strchr(", \t\r\n", *p)) {
		p++;
	}

	if(!*p) {
		return false;
	}

	const char *end = p;

	while(*end && !strchr(", \t\r\n", *end)) {
		end++;
	}

	size_t len = (size_t)(end - p);

	if(len >= olen) {
		len = olen - 1;
	}

	memcpy(out, p, len);
	out[len] = '\0';
	return len > 0;
}

static bool ends_with(const char *s, const char *suffix) {
	if(!s || !suffix) {
		return false;
	}

	size_t slen = strlen(s);
	size_t xlen = strlen(suffix);
	return slen >= xlen && !strcmp(s + slen - xlen, suffix);
}

static bool ep_is_loopback(const char *ep) {
	if(!ep || !*ep) {
		return false;
	}

	return !strncmp(ep, "127.", 4) || !strncmp(ep, "[::1]:", 6) || !strncmp(ep, "::1:", 4);
}

static bool doctor_is_connect_to(const doctor_report_t *rep, const char *peer) {
	for(int i = 0; i < rep->connect_to_count; i++) {
		if(!strcmp(rep->connect_to[i], peer)) {
			return true;
		}
	}

	return false;
}

static void doctor_analyze(doctor_report_t *rep) {
	if(rep->connect_to_count > 0 && !strcasecmp(rep->mode, "off")) {
		doctor_add_issue(rep, "WARN", "multipath", "-",
		                 "Set MultipathMode=flowhash and MultipathConnections=4 to mitigate ECMP skew and single-flow stalls",
		                 "MultipathMode is 'off' while ConnectTo peers are configured (%d)",
		                 rep->connect_to_count);
	}

	if(rep->maxoutbuf > 0 && rep->maxoutbuf < 16777216L) {
		doctor_add_issue(rep, "WARN", "buffer", "-",
		                 "Increase MaxOutputBufferSize to 33554432 (32 MiB) to prevent BDP burst packet drops",
		                 "MaxOutputBufferSize is %ld bytes (< 16 MiB)",
		                 rep->maxoutbuf);
	}

	for(int i = 0; i < rep->uplinks_n; i++) {
		if(strcasecmp(rep->uplinks[i].state, "UP") != 0) {
			doctor_add_issue(rep, "WARN", "uplink", rep->uplinks[i].name,
			                 "Check interface/gateway for this uplink",
			                 "Uplink %s (idx=%d) is %s",
			                 rep->uplinks[i].name, rep->uplinks[i].idx, rep->uplinks[i].state);
		}
	}

	for(int i = 0; i < rep->connect_to_count; i++) {
		const char *target = rep->connect_to[i];
		const doctor_node_t *found = NULL;

		for(int j = 0; j < rep->nodes_n; j++) {
			if(!strcmp(rep->nodes[j].name, target)) {
				found = &rep->nodes[j];
				break;
			}
		}

		if(!found) {
			doctor_add_issue(rep, "CRIT", "connect", target,
			                 "Check host config/DNS/firewall and run 'tinc retry'",
			                 "Configured ConnectTo peer '%s' is missing from node table",
			                 target);
		} else if(!found->reachable || !found->direct) {
			doctor_add_issue(rep, "CRIT", "connect", target,
			                 "Check carrier port/SNI/fingerprint and tincd logs; run 'tinc retry'",
			                 "Configured ConnectTo peer '%s' is NOT directly connected (reachable=%d direct=%d via=%s)",
			                 target, found->reachable, found->direct, found->via);
		}
	}

	for(int i = 0; i < rep->nodes_n; i++) {
		const doctor_node_t *nd = &rep->nodes[i];
		bool is_ct = doctor_is_connect_to(rep, nd->name);

		if(!nd->reachable) {
			if(is_ct) {
				continue;
			}

			doctor_add_issue(rep, "INFO", "peer", nd->name, "",
			                 "Known peer '%s' is currently offline/unreachable",
			                 nd->name);
			continue;
		}

		if(!nd->direct && strcmp(nd->via, nd->name) != 0 && strcmp(nd->via, "-") != 0) {
			doctor_add_issue(rep, "INFO", "relay", nd->name,
			                 "Direct UDP hole-punching inactive or disabled; relaying via hub",
			                 "Peer '%s' traffic routes via '%s' (nexthop=%s)",
			                 nd->name, nd->via, nd->nexthop);
		}

		if(nd->direct) {
			bool single_udp_carrier = false;
			bool has_quic_carrier = false;

			for(int c = 0; c < rep->conns_n; c++) {
				const doctor_conn_t *cn = &rep->conns[c];

				if(!strcmp(cn->peer, nd->name) && cn->active) {
					if(!strcasecmp(cn->carrier, "obfs") || !strcasecmp(cn->carrier, "sf")) {
						single_udp_carrier = true;
					} else if(!strcasecmp(cn->carrier, "quic")) {
						has_quic_carrier = true;
					}
				}
			}

			if(!nd->tcponly && !nd->no_direct) {
				if(!nd->udp_ok) {
					doctor_add_issue(rep, "WARN", "udp", nd->name,
					                 "Traffic is relayed over meta TCP/TLS; check UDP NAT/firewall or set Transports=https if ISP drops UDP",
					                 "Direct peer '%s' has udp_ok=0 (UDP path unconfirmed)",
					                 nd->name);
				} else {
					if(nd->udp_unans >= 2) {
						doctor_add_issue(rep, "WARN", "udp", nd->name,
						                 "Check UDP packet loss on WAN; consider HTTPS carrier if persistent",
						                 "Peer '%s' missed %d consecutive UDP keepalives",
						                 nd->name, nd->udp_unans);
					}

					if(nd->minmtu > 0 && nd->mtu > 0 && nd->mtu < 1280) {
						if(has_quic_carrier && nd->mtu >= 1119) {
							doctor_add_issue(rep, "INFO", "mtu", nd->name,
							                 "QUIC carrier ceiling is 1119B; TCPMSS clamping and inner UDP fragmentation handle larger packets automatically",
							                 "Peer '%s' uses QUIC datagram MTU %d",
							                 nd->name, nd->mtu);
						} else {
							char mtu_hint[128];
							snprintf(mtu_hint, sizeof(mtu_hint),
							         "Lower interface/route MTU to <= %d or verify TCPMSS clamping",
							         nd->mtu);
							doctor_add_issue(rep, "WARN", "mtu", nd->name,
							                 mtu_hint,
							                 "Peer '%s' probed PMTU is low (%d < 1280)",
							                 nd->name, nd->mtu);
						}
					}
				}
			}

			if(is_ct && !nd->no_direct && !single_udp_carrier && rep->target_conns > 1 && nd->conns < rep->target_conns) {
				doctor_add_issue(rep, "WARN", "multipath", nd->name,
				                 "Wait for multipath timer (5s) or check peer logs/handshake errors",
				                 "Multipath pool for '%s' is degraded (%d/%d connections)",
				                 nd->name, nd->conns, rep->target_conns);
			}
		}

		if(nd->probed) {
			if(!nd->probe_ok) {
				doctor_add_issue(rep, (is_ct || nd->conns > 1) ? "CRIT" : "WARN", "probe", nd->name,
				                 "Verify kernel TUN/policy routes (ip route show table all) and firewall ICMP rules",
				                 "In-tunnel diagnostic ping (56B) to '%s' (%s) timed out",
				                 nd->name, nd->vpn_ip);
			} else if(nd->probe_mtu_checked && !nd->probe_mtu_ok) {
				if(nd->probe_mtu_type == 3 && nd->probe_mtu_next > 0) {
					doctor_add_issue(rep, is_ct ? "WARN" : "INFO", "pmtu", nd->name,
					                 "ICMP Packet-Too-Big is active; ensure TCPMSS clamping covers traffic toward this peer",
					                 "Path MTU to '%s' (%s) is %d (< 1280); ICMP PTB working",
					                 nd->name, nd->vpn_ip, nd->probe_mtu_next);
				} else {
					doctor_add_issue(rep, (is_ct || nd->conns > 1) ? "CRIT" : "WARN", "pmtu", nd->name,
					                 "Clamp TUN/policy-route MTU to 1280 or 1220 on router/VPS",
					                 "PMTU blackhole to '%s' (%s): 56B OK (%.1f ms), 1280B DF=1 timed out",
					                 nd->name, nd->vpn_ip, nd->probe_rtt_ms);
				}
			}
		}

		double best_min_rtt = -1.0;
		double best_pacing_mbps = -1.0;
		int active_with_rtt = 0;

		for(int c = 0; c < rep->conns_n; c++) {
			const doctor_conn_t *cn = &rep->conns[c];

			if(strcmp(cn->peer, nd->name) != 0 || !cn->active) {
				continue;
			}

			/* Ignore loopback proxy sockets and < 1 ms artifacts when computing WAN ECMP baseline */
			if(!ep_is_loopback(cn->ep) && cn->min_rtt_ms >= 1.0) {
				if(best_min_rtt < 0.0 || cn->min_rtt_ms < best_min_rtt) {
					best_min_rtt = cn->min_rtt_ms;
				}

				if(cn->pacing_mbps > best_pacing_mbps) {
					best_pacing_mbps = cn->pacing_mbps;
				}

				active_with_rtt++;
			}
		}

		char expected_pref[64] = "";

		if(!first_token_of(nd->pref, expected_pref, sizeof(expected_pref)) &&
		                !first_token_of(rep->conf_pref_transports, expected_pref, sizeof(expected_pref))) {
			first_token_of(rep->conf_transports, expected_pref, sizeof(expected_pref));
		}

		bool carrier_flagged = false;

		for(int c = 0; c < rep->conns_n; c++) {
			const doctor_conn_t *cn = &rep->conns[c];

			if(strcmp(cn->peer, nd->name) != 0) {
				continue;
			}

			if(cn->active && expected_pref[0] &&
			                !token_in_list(nd->pref, cn->carrier) &&
			                !token_in_list(rep->conf_pref_transports, cn->carrier) &&
			                strcasecmp(cn->carrier, expected_pref) != 0) {
				if(!carrier_flagged) {
					bool tspu_445 = !strcmp(cn->carrier, "plain") && ends_with(cn->ep, ":445");
					doctor_add_issue(rep, tspu_445 ? "CRIT" : "WARN", "carrier", nd->name,
					                 "Check host TlsFingerprint/HttpsPort/HttpsSni, remote SNI mux, and run 'tinc retry'",
					                 "Peer '%s' connection %s uses '%s' instead of preferred '%s'%s",
					                 nd->name, cn->ep, cn->carrier, expected_pref,
					                 tspu_445 ? " (ISP TSPU may throttle :445)" : "");
					carrier_flagged = true;
				}
			} else if(cn->active && !carrier_flagged && !strcmp(cn->carrier, "plain") && ends_with(cn->ep, ":445")) {
				doctor_add_issue(rep, "WARN", "carrier", nd->name,
				                 "Consider switching WAN peer link to Transports=https on :443 with SNI",
				                 "Peer '%s' uses unencrypted :445 (%s); ISP TSPU commonly throttles plain :445",
				                 nd->name, cn->ep);
				carrier_flagged = true;
			}

			if(cn->active && cn->last_ping_s > 60) {
				doctor_add_issue(rep, "WARN", "stall", nd->name,
				                 "Socket has no recent keepalive; disconnect or run 'tinc multipath recycle'",
				                 "Connection %s (%s) to '%s' idle for %lds",
				                 cn->ep, cn->role, nd->name, cn->last_ping_s);
			}

			if(cn->outbuf > 1048576UL || cn->txbuf > 1048576UL) {
				doctor_add_issue(rep, "WARN", "outbuf", nd->name,
				                 "Socket write queue congested; check uplink/ECMP skew or slow carrier",
				                 "Peer '%s' %s (%s) queue pressure: outbuf=%lu txbuf=%lu",
				                 nd->name, cn->ep, cn->role, cn->outbuf, cn->txbuf);
			}

			double ret_ratio = cn->segs_out > 0 ? (double)cn->retrans / (double)cn->segs_out : 0.0;
			bool crushed_leg = (cn->cwnd > 0 && cn->cwnd <= 10) && (cn->pacing_mbps > 0.0 && cn->pacing_mbps < 1.5);

			if(cn->segs_out >= 300 && (ret_ratio > 0.10 || (ret_ratio > 0.06 && crushed_leg))) {
				double pct = 100.0 * ret_ratio;
				doctor_add_issue(rep, "WARN", "tcp_retrans", nd->name,
				                 "High TCP loss/retransmission on underlay path; run 'tinc multipath recycle' or check WAN",
				                 "Peer '%s' %s (%s) retransmits: %u/%u (%.1f%%)",
				                 nd->name, cn->ep, cn->role, cn->retrans, cn->segs_out, pct);
			}

			bool standalone_policed = (!ep_is_loopback(cn->ep) && cn->min_rtt_ms >= 1.0 &&
			                           cn->segs_out >= 150 && ret_ratio > 0.025 &&
			                           cn->cwnd > 0 && cn->cwnd <= 32 &&
			                           cn->pacing_mbps > 0.0 && cn->pacing_mbps < 4.0);
			bool rel_policed = (best_pacing_mbps >= 15.0 && !ep_is_loopback(cn->ep) &&
			                    cn->min_rtt_ms >= 1.0 && cn->segs_out >= 300 &&
			                    ret_ratio > 0.03 && cn->cwnd > 0 && cn->cwnd <= 75 &&
			                    cn->pacing_mbps > 0.0 && cn->pacing_mbps < 12.0 &&
			                    cn->pacing_mbps * 4.0 < best_pacing_mbps);
			bool lt_bw_policed = (best_pacing_mbps >= 12.0 && !ep_is_loopback(cn->ep) &&
			                      cn->min_rtt_ms >= 1.0 && cn->segs_out >= 800 &&
			                      (cn->retrans >= 8 || ret_ratio > 0.005) &&
			                      cn->cwnd > 0 && cn->cwnd <= 28 &&
			                      cn->pacing_mbps > 0.0 && cn->pacing_mbps < 3.0 &&
			                      cn->pacing_mbps * 4.0 < best_pacing_mbps);

			if(cn->active && (cn->degraded || standalone_policed || rel_policed || lt_bw_policed ||
			                  (cn->segs_out >= 300 && cn->cwnd > 0 && cn->cwnd < 4))) {
				doctor_add_issue(rep, "WARN", "tcp_cwnd", nd->name,
				                 "Underlay TCP leg throttled/policed; run 'tinc multipath recycle' or 'tinc doctor --fix'",
				                 "Peer '%s' %s (%s, slot=%d) throttled: cwnd=%u pacing=%.2f Mbps (best=%.1f Mbps, retrans=%u/%u, degraded=%d)",
				                 nd->name, cn->ep, cn->role, cn->slot, cn->cwnd, cn->pacing_mbps,
				                 best_pacing_mbps > 0.0 ? best_pacing_mbps : cn->pacing_mbps,
				                 cn->retrans, cn->segs_out, cn->degraded);
			}

			double rtt_tol_ms = best_min_rtt < 10.0 ? 15.0 : 25.0;

			if(active_with_rtt >= 2 && cn->active && !ep_is_loopback(cn->ep) && cn->min_rtt_ms >= 1.0 &&
			                best_min_rtt >= 1.0 && cn->min_rtt_ms > best_min_rtt + rtt_tol_ms &&
			                cn->min_rtt_ms > best_min_rtt * 1.5) {
				doctor_add_issue(rep, "WARN", "ecmp_skew", nd->name,
				                 "Run 'tinc multipath recycle' or 'tinc doctor --fix' to re-dial slow ECMP leg",
				                 "Slow ECMP leg to '%s' (%s %s): min_rtt=%.1f ms vs best=%.1f ms (+%.1f ms)",
				                 nd->name, cn->ep, cn->role, cn->min_rtt_ms, best_min_rtt,
				                 cn->min_rtt_ms - best_min_rtt);
			}
		}
	}
}

static void print_json_str(const char *s) {
	char *esc = json_escape(s ? s : "");
	printf("\"%s\"", esc ? esc : "");
	free(esc);
}

static void doctor_print_json(const doctor_report_t *rep) {
	const char *status = rep->crit_count > 0 ? "UNHEALTHY" : (rep->warn_count > 0 ? "DEGRADED" : "HEALTHY");
	printf("{\n");
	printf("  \"status\": \"%s\",\n", status);
	printf("  \"critical\": %d,\n", rep->crit_count);
	printf("  \"warnings\": %d,\n", rep->warn_count);
	printf("  \"fix_promoted\": %d,\n", rep->fix_promoted);
	printf("  \"fix_recycled\": %d,\n", rep->fix_recycled);
	printf("  \"node\": ");
	print_json_str(rep->self_name);
	printf(",\n  \"vpn_ip\": ");
	print_json_str(rep->vpn_ip);
	printf(",\n  \"multipath_mode\": ");
	print_json_str(rep->mode);
	printf(",\n  \"target_connections\": %d,\n", rep->target_conns);
	printf("  \"max_output_buffer_size\": %ld,\n", rep->maxoutbuf);
	printf("  \"tier_gate\": %s,\n", rep->tier_gate ? "true" : "false");
	printf("  \"active_tier\": %d,\n", rep->active_tier);
	printf("  \"max_tier\": %d,\n", rep->max_tier);
	printf("  \"tier_state\": ");
	print_json_str(rep->tier_state[0] ? rep->tier_state : "disabled");
	printf(",\n  \"tier_transitions\": %u,\n", rep->tier_transitions);
	printf("  \"tier_rejects\": %u,\n", rep->tier_rejects);
	printf("  \"tier_redirects\": %u,\n", rep->tier_redirects);
	printf("  \"config\": {\n");
	printf("    \"transports\": ");
	print_json_str(rep->conf_transports);
	printf(",\n    \"preferred_transports\": ");
	print_json_str(rep->conf_pref_transports);
	printf(",\n    \"multipath_mode\": ");
	print_json_str(rep->conf_mp_mode);
	printf(",\n    \"multipath_connections\": %d,\n", rep->conf_mp_conns);
	printf("    \"max_output_buffer_size\": %ld,\n", rep->conf_maxoutbuf);
	printf("    \"connect_to\": [");

	for(int i = 0; i < rep->connect_to_count; i++) {
		if(i > 0) {
			printf(", ");
		}

		print_json_str(rep->connect_to[i]);
	}

	printf("]\n  },\n  \"uplinks\": [\n");

	for(int i = 0; i < rep->uplinks_n; i++) {
		const doctor_uplink_t *u = &rep->uplinks[i];
		printf("    {\"idx\": %d, \"name\": ", u->idx);
		print_json_str(u->name);
		printf(", \"state\": ");
		print_json_str(u->state);
		printf(", \"weight\": %d, \"backup\": %s, \"tx\": %llu, \"rx\": %llu}%s\n",
		       u->weight, u->backup ? "true" : "false", u->tx, u->rx,
		       (i + 1 < rep->uplinks_n) ? "," : "");
	}

	printf("  ],\n  \"peers\": [\n");

	for(int i = 0; i < rep->nodes_n; i++) {
		const doctor_node_t *nd = &rep->nodes[i];
		printf("    {\"name\": ");
		print_json_str(nd->name);
		printf(", \"reachable\": %s, \"direct\": %s, \"via\": ",
		       nd->reachable ? "true" : "false", nd->direct ? "true" : "false");
		print_json_str(nd->via);
		printf(", \"vpn_ip\": ");
		print_json_str(nd->vpn_ip);
		printf(", \"conns\": %d, \"udp_ok\": %s, \"udp_rtt_ms\": %.3f, \"udp_unans\": %d, \"mtu\": %d, \"tcponly\": %s, \"pref\": ",
		       nd->conns, nd->udp_ok ? "true" : "false", nd->udp_rtt_ms, nd->udp_unans, nd->mtu,
		       nd->tcponly ? "true" : "false");
		print_json_str(nd->pref);
		printf(", \"rx_seq\": %lu, \"rx_ok\": %lu, \"in_pkts\": %llu, \"out_pkts\": %llu, \"tcp_pacing_Bps\": %u, \"auto_pacing\": %s, \"auto_budget_Bps\": %u, \"policer_Bps\": %u",
		       nd->rx_seq, nd->rx_ok, nd->in_pkts, nd->out_pkts,
		       nd->tcp_pacing_Bps, nd->auto_pacing ? "true" : "false",
		       nd->auto_budget_Bps, nd->policer_Bps);
		printf(", \"peer_tier\": %d, \"tier_quarantined\": %s, \"tier_penalty\": %d, \"tier_flaps\": %d, \"tier_stable_s\": %d, \"tier_hold_s\": %d, \"fallback_conn\": %s",
		       nd->peer_tier,
		       nd->tier_quarantined ? "true" : "false",
		       nd->tier_penalty,
		       nd->tier_flaps,
		       nd->tier_stable_s,
		       nd->tier_hold_s,
		       nd->fallback_conn ? "true" : "false");

		if(nd->probed) {
			printf(", \"probe_ok\": %s, \"probe_rtt_ms\": %.3f, \"probe_mtu1280_ok\": %s, \"probe_mtu_ptb\": %d",
			       nd->probe_ok ? "true" : "false", nd->probe_rtt_ms,
			       nd->probe_mtu_checked ? (nd->probe_mtu_ok ? "true" : "false") : "null",
			       (nd->probe_mtu_checked && !nd->probe_mtu_ok && nd->probe_mtu_type == 3) ? nd->probe_mtu_next : 0);
		}

		printf("}%s\n", (i + 1 < rep->nodes_n) ? "," : "");
	}

	printf("  ],\n  \"connections\": [\n");

	for(int i = 0; i < rep->conns_n; i++) {
		const doctor_conn_t *cn = &rep->conns[i];
		printf("    {\"peer\": ");
		print_json_str(cn->peer);
		printf(", \"role\": ");
		print_json_str(cn->role);
		printf(", \"dir\": ");
		print_json_str(cn->dir);
		printf(", \"carrier\": ");
		print_json_str(cn->carrier);
		printf(", \"ep\": ");
		print_json_str(cn->ep);
		printf(", \"active\": %s, \"verified\": %s, \"uplink\": %d, \"age_s\": %ld, \"last_ping_s\": %ld, \"outbuf\": %lu, \"txbuf\": %lu, \"rtt_ms\": %.1f, \"min_rtt_ms\": %.1f, \"cwnd\": %u, \"retrans\": %u, \"segs_out\": %u, \"pacing_mbps\": %.2f, \"pacing_cap_mbps\": %.2f, \"slot\": %d, \"degraded\": %s, \"score\": %u, \"canary\": %s}%s\n",
		       cn->active ? "true" : "false",
		       cn->verified ? "true" : "false",
		       cn->uplink, cn->age_s, cn->last_ping_s, cn->outbuf, cn->txbuf,
		       cn->rtt_ms, cn->min_rtt_ms, cn->cwnd, cn->retrans, cn->segs_out, cn->pacing_mbps,
		       cn->pacing_cap_mbps, cn->slot, cn->degraded ? "true" : "false",
		       cn->score, cn->canary ? "true" : "false",
		       (i + 1 < rep->conns_n) ? "," : "");
	}

	printf("  ],\n  \"issues\": [\n");

	for(int i = 0; i < rep->issues_n; i++) {
		const doctor_issue_t *iss = &rep->issues[i];
		printf("    {\"severity\": ");
		print_json_str(iss->sev);
		printf(", \"component\": ");
		print_json_str(iss->comp);
		printf(", \"peer\": ");
		print_json_str(iss->peer);
		printf(", \"message\": ");
		print_json_str(iss->msg);
		printf(", \"hint\": ");
		print_json_str(iss->hint);
		printf("}%s\n", (i + 1 < rep->issues_n) ? "," : "");
	}

	printf("  ]\n}\n");
}

static void doctor_print_text(const doctor_report_t *rep) {
	const char *status = rep->crit_count > 0 ? "UNHEALTHY" : (rep->warn_count > 0 ? "DEGRADED" : "HEALTHY");
	printf("tinc doctor [%s] node=%s vpn_ip=%s mode=%s target_conns=%d maxoutbuf=%ld\n",
	       status, rep->self_name[0] ? rep->self_name : "-",
	       rep->vpn_ip[0] ? rep->vpn_ip : "-",
	       rep->mode[0] ? rep->mode : "-",
	       rep->target_conns, rep->maxoutbuf);

	if(rep->fix_promoted > 0 || rep->fix_recycled > 0) {
		printf("  auto-fix: promoted=%d recycled=%d slow/unhealthy connection(s)\n",
		       rep->fix_promoted, rep->fix_recycled);
	}

	if(rep->tier_gate) {
		printf("  tier-gate: state=%s active_tier=%d/%d transitions=%u rejects=%u redirects=%u\n",
		       rep->tier_state[0] ? rep->tier_state : "disabled",
		       rep->active_tier, rep->max_tier,
		       rep->tier_transitions, rep->tier_rejects, rep->tier_redirects);
	}

	for(int i = 0; i < rep->nodes_n; i++) {
		const doctor_node_t *nd = &rep->nodes[i];

		if(!nd->reachable && !doctor_is_connect_to(rep, nd->name)) {
			continue;
		}

		printf("  peer %-16s reach=%d direct=%d via=%-12s ip=%-15s conns=%d udp=%s(%.1fms,unans=%d) mtu=%d tcponly=%d",
		       nd->name, nd->reachable, nd->direct, nd->via, nd->vpn_ip,
		       nd->conns, nd->udp_ok ? "yes" : "no", nd->udp_rtt_ms, nd->udp_unans,
		       nd->mtu, nd->tcponly);

		if(rep->tier_gate || nd->peer_tier != 1 || nd->tier_quarantined || nd->fallback_conn) {
			printf(" tier=%d%s%s", nd->peer_tier,
			       nd->tier_quarantined ? "(quarantine)" : "",
			       nd->fallback_conn ? "(fallback)" : "");

			if(nd->tier_quarantined) {
				printf("[%ds/%ds,pen=%d,flaps=%d]",
				       nd->tier_stable_s, nd->tier_hold_s, nd->tier_penalty, nd->tier_flaps);
			}
		}

		if(nd->probed) {
			printf(" ping56=%s(%.1fms)", nd->probe_ok ? "ok" : "FAIL", nd->probe_rtt_ms);

			if(nd->probe_mtu_checked) {
				if(nd->probe_mtu_ok) {
					printf(" mtu1280=ok");
				} else if(nd->probe_mtu_type == 3 && nd->probe_mtu_next > 0) {
					printf(" mtu1280=ptb(%d)", nd->probe_mtu_next);
				} else {
					printf(" mtu1280=BLACKHOLE");
				}
			}
		}

		printf("\n");

		for(int c = 0; c < rep->conns_n; c++) {
			const doctor_conn_t *cn = &rep->conns[c];

			if(strcmp(cn->peer, nd->name) != 0) {
				continue;
			}

			char pacing_buf[48];

			if(cn->pacing_cap_mbps > 0.0) {
				snprintf(pacing_buf, sizeof(pacing_buf), "%.1f/%.1fMbps", cn->pacing_mbps, cn->pacing_cap_mbps);
			} else {
				snprintf(pacing_buf, sizeof(pacing_buf), "%.1fMbps", cn->pacing_mbps);
			}

			printf("    %-7s %-3s carrier=%-6s ep=%-22s rtt=%.1f/%.1fms cwnd=%-3u retrans=%u/%-6u pacing=%s obuf=%lu/%lu ping=%lds slot=%d score=%u%s%s\n",
			       cn->role, cn->dir, cn->carrier, cn->ep,
			       cn->rtt_ms, cn->min_rtt_ms, cn->cwnd,
			       cn->retrans, cn->segs_out, pacing_buf,
			       cn->outbuf, cn->txbuf, cn->last_ping_s,
			       cn->slot, cn->score,
			       cn->canary ? " [CANARY]" : "",
			       cn->degraded ? " [DEGRADED]" : "");
		}
	}

	if(rep->issues_n == 0) {
		printf("  [OK] No transport, ECMP, buffer, or reachability problems detected.\n");
	} else {
		for(int i = 0; i < rep->issues_n; i++) {
			const doctor_issue_t *iss = &rep->issues[i];
			printf("  [%-4s] (%s:%s) %s\n", iss->sev, iss->comp, iss->peer, iss->msg);

			if(iss->hint[0]) {
				printf("         -> %s\n", iss->hint);
			}
		}
	}
}

static int cmd_doctor(int argc, char *argv[]) {
	bool do_probe = false;
	bool do_fix = false;
	bool json_out = false;
	bool fail_on_warn = false;

	for(int i = 1; i < argc; i++) {
		if(!strcmp(argv[i], "--probe") || !strcmp(argv[i], "-p")) {
			do_probe = true;
		} else if(!strcmp(argv[i], "--fix")) {
			do_fix = true;
		} else if(!strcmp(argv[i], "--json") || !strcmp(argv[i], "-j")) {
			json_out = true;
		} else if(!strcmp(argv[i], "--strict") || !strcmp(argv[i], "--fail-on-warn")) {
			fail_on_warn = true;
		} else if(!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
			printf("Usage: %s doctor [--probe] [--fix] [--json] [--strict]\n"
			       "  --probe   Send active in-tunnel 56B and 1280B DF=1 diagnostic pings to reachable peers\n"
			       "  --fix     Zero-drop recycle slow/unhealthy multipath connections\n"
			       "  --json    Output machine-readable JSON\n"
			       "  --strict  Exit non-zero on warnings as well as critical issues\n",
			       program_name);
			return 0;
		} else {
			fprintf(stderr, "Unknown option for doctor: %s\n", argv[i]);
			return 1;
		}
	}

	if(!connect_tincd(!json_out)) {
		if(json_out) {
			printf("{\"status\":\"DOWN\",\"critical\":1,\"warnings\":0,\"issues\":[{\"severity\":\"CRIT\",\"component\":\"daemon\",\"peer\":\"-\",\"message\":\"Could not connect to running tincd control socket\",\"hint\":\"Start or inspect tincd service/container\"}]}\n");
		}

		return 1;
	}

	doctor_report_t *rep = xzalloc(sizeof(*rep));
	doctor_read_local_conf(rep);

	if(query_multipath_stream("detail", doctor_collect_cb, rep, "detail") != 0) {
		free(rep);
		return 1;
	}

	if(do_fix) {
		if(query_multipath_stream("recycle all slow", doctor_recycle_cb, rep, "recycle") == 0) {
			int saved_promoted = rep->fix_promoted;
			int saved_recycled = rep->fix_recycled;
			rep->uplinks_n = 0;
			rep->nodes_n = 0;
			rep->conns_n = 0;
			rep->fix_promoted = saved_promoted;
			rep->fix_recycled = saved_recycled;
			query_multipath_stream("detail", doctor_collect_cb, rep, "detail");
		}
	}

	if(do_probe) {
		for(int i = 0; i < rep->nodes_n; i++) {
			doctor_node_t *nd = &rep->nodes[i];

			if(!nd->reachable || !strcmp(nd->vpn_ip, "-") || !nd->vpn_ip[0]) {
				continue;
			}

			char r_from[64], r_node[128];
			int itype = -1, icode = -1, rttl = 0, nmtu = 0;
			long rtt_us = -1;

			nd->probed = true;
			int rc56 = -1;

			for(int att = 0; att < 2; att++) {
				rc56 = run_diag_ping_query(nd->vpn_ip, 56, 64, 0, 1500,
				                           r_from, sizeof(r_from),
				                           r_node, sizeof(r_node),
				                           &itype, &icode, &rtt_us, &rttl, &nmtu);

				if(rc56 == 0) {
					break;
				}
			}

			nd->probe_ok = (rc56 == 0);
			nd->probe_rtt_ms = (rc56 == 0 && rtt_us >= 0) ? (double)rtt_us / 1000.0 : -1.0;

			nd->probe_mtu_type = -1;

			if(nd->probe_ok) {
				int m_type = -1, m_code = -1, m_ttl = 0, m_mtu = 0;
				long m_rtt = -1;
				int rc1280 = -1;

				for(int att = 0; att < 2; att++) {
					m_type = -1;
					m_mtu = 0;
					rc1280 = run_diag_ping_query(nd->vpn_ip, 1252, 64, 1, 1500,
					                             r_from, sizeof(r_from),
					                             r_node, sizeof(r_node),
					                             &m_type, &m_code, &m_rtt, &m_ttl, &m_mtu);

					if(rc1280 == 0 && m_type == 0) {
						break;
					}
				}

				nd->probe_mtu_checked = true;
				nd->probe_mtu_ok = (rc1280 == 0 && m_type == 0);
				nd->probe_mtu_next = m_mtu;
				nd->probe_mtu_type = (rc1280 == 0) ? m_type : -1;
			}
		}
	}

	doctor_analyze(rep);

	if(json_out) {
		doctor_print_json(rep);
	} else {
		doctor_print_text(rep);
	}

	int rc = 0;

	if(rep->crit_count > 0 || (fail_on_warn && rep->warn_count > 0)) {
		rc = 1;
	}

	free(rep);
	return rc;
}

size_t rstrip(char *value) {
	size_t len = strlen(value);

	while(len && strchr("\t\r\n ", value[len - 1])) {
		value[--len] = 0;
	}

	return len;
}

char *get_my_name(bool verbose) {
	FILE *f = config_fopen(tinc_conf, "r");

	if(!f) {
		if(verbose) {
			fprintf(stderr, "Could not open %s: %s\n", tinc_conf, strerror(errno));
		}

		return NULL;
	}

	char buf[4096];
	char *value;

	while(fgets(buf, sizeof(buf), f)) {
		size_t len = strcspn(buf, "\t =");
		value = buf + len;
		value += strspn(value, "\t ");

		// NOLINTNEXTLINE
		if(*value == '=') {
			value++;
			value += strspn(value, "\t ");
		}

		if(!rstrip(value)) {
			continue;
		}

		buf[len] = 0;

		if(strcasecmp(buf, "Name")) {
			continue;
		}

		if(*value) {
			fclose(f);
			return replace_name(value);
		}
	}

	fclose(f);

	if(verbose) {
		fprintf(stderr, "Could not find Name in %s.\n", tinc_conf);
	}

	return NULL;
}

static ecdsa_t *get_pubkey(FILE *f) ATTR_MALLOC ATTR_DEALLOCATOR(ecdsa_free);
static ecdsa_t *get_pubkey(FILE *f) {
	char buf[4096];
	char *value;

	while(fgets(buf, sizeof(buf), f)) {
		size_t len = strcspn(buf, "\t =");
		value = buf + len;
		value += strspn(value, "\t ");

		// NOLINTNEXTLINE
		if(*value == '=') {
			value++;
			value += strspn(value, "\t ");
		}

		if(!rstrip(value)) {
			continue;
		}

		buf[len] = 0;

		if(strcasecmp(buf, "Ed25519PublicKey")) {
			continue;
		}

		if(*value) {
			return ecdsa_set_base64_public_key(value);
		}
	}

	return NULL;
}

const var_t variables[] = {
	/* Server configuration */
	{"AddressDiscovery", VAR_SERVER},
	{"AddressFamily", VAR_SERVER | VAR_SAFE},
	{"AddressPool", VAR_SERVER | VAR_SAFE},
	/* Deliberately NOT VAR_SAFE and not in PROPAGATED_OPTIONS: a per-node
	   listener policy, so an inviter must not be able to switch it on the
	   invitee's machine (invitation.c, security review R). */
	{"AllowPlainMeta", VAR_SERVER},
	{"UdpMetaFallback", VAR_SERVER},
	{"DirectSeal", VAR_SERVER},
	{"AutoConnect", VAR_SERVER | VAR_SAFE},
	{"BlockedNodes", VAR_SERVER | VAR_MULTIPLE | VAR_SAFE},
	{"NoDirectNodes", VAR_SERVER | VAR_MULTIPLE | VAR_SAFE},
	{"BindToAddress", VAR_SERVER | VAR_MULTIPLE},
	{"BindToInterface", VAR_SERVER},
	{"Broadcast", VAR_SERVER | VAR_SAFE},
	{"BroadcastSubnet", VAR_SERVER | VAR_MULTIPLE | VAR_SAFE},
	{"ConnectTo", VAR_SERVER | VAR_MULTIPLE | VAR_SAFE},
	{"FallbackConnectTo", VAR_SERVER | VAR_MULTIPLE | VAR_SAFE},
	{"TierGate", VAR_SERVER},
	{"TierHoldBase", VAR_SERVER},
	{"PeerTier", VAR_HOST | VAR_SAFE},
	{"DecrementTTL", VAR_SERVER | VAR_SAFE},
	{"Device", VAR_SERVER},
	{"DeviceStandby", VAR_SERVER},
	{"DeviceType", VAR_SERVER},
	{"DiagPort", VAR_SERVER},
	{"WintunAddress", VAR_SERVER},
	{"WintunInterface", VAR_SERVER},
	{"DirectOnly", VAR_SERVER | VAR_SAFE},
	{"Ed25519PrivateKeyFile", VAR_SERVER},
	{"ExitNode", VAR_SERVER | VAR_SAFE},
	{"ExperimentalProtocol", VAR_SERVER},
	{"Forwarding", VAR_SERVER},
	{"FWMark", VAR_SERVER},
	{"GraphDumpFile", VAR_SERVER | VAR_OBSOLETE},
	{"Hostnames", VAR_SERVER},
	{"IffOneQueue", VAR_SERVER},
	{"Interface", VAR_SERVER},
	{"InterfaceAddress", VAR_SERVER | VAR_SAFE},
	{"InterfaceRoute", VAR_SERVER | VAR_MULTIPLE | VAR_SAFE},
	{"PersistTun", VAR_SERVER},
	{"InvitationExpire", VAR_SERVER},
	{"KeyExpire", VAR_SERVER | VAR_SAFE},
	{"ListenAddress", VAR_SERVER | VAR_MULTIPLE},
	{"LocalDiscovery", VAR_SERVER | VAR_SAFE},
	{"LowPowerMode", VAR_SERVER | VAR_SAFE},
	{"LogLevel", VAR_SERVER},
	{"MACExpire", VAR_SERVER | VAR_SAFE},
	{"MaxConnectionBurst", VAR_SERVER | VAR_SAFE},
	{"MaxOutputBufferSize", VAR_SERVER | VAR_SAFE},
	{"MaxTimeout", VAR_SERVER | VAR_SAFE},
	{"Mode", VAR_SERVER | VAR_SAFE},
	{"Name", VAR_SERVER},
	{"DnsRefreshInterval", VAR_SERVER | VAR_SAFE},
	{"PingInterval", VAR_SERVER | VAR_SAFE},
	{"PingTimeout", VAR_SERVER | VAR_SAFE},
	{"PriorityInheritance", VAR_SERVER},
	{"PrivateKey", VAR_SERVER | VAR_OBSOLETE},
	{"PrivateKeyFile", VAR_SERVER},
	{"ProcessPriority", VAR_SERVER},
	{"Proxy", VAR_SERVER},
	{"ReplayWindow", VAR_SERVER | VAR_SAFE},
	{"Sandbox", VAR_SERVER},
	{"ScriptsExtension", VAR_SERVER},
	{"ScriptsInterpreter", VAR_SERVER},
	{"SingleFlow", VAR_SERVER | VAR_SAFE},
	{"MultipathMode", VAR_SERVER | VAR_SAFE},
	{"MultipathConnections", VAR_SERVER | VAR_SAFE},
	{"MultipathInterface", VAR_SERVER | VAR_MULTIPLE},
	{"ObfsJunkPacketCount", VAR_SERVER | VAR_SAFE},
	{"ObfsJunkPacketMinSize", VAR_SERVER | VAR_SAFE},
	{"ObfsJunkPacketMaxSize", VAR_SERVER | VAR_SAFE},
	{"ObfsInitHeaderJunkSize", VAR_SERVER | VAR_SAFE},
	{"ObfsTransportHeaderJunkSize", VAR_SERVER | VAR_SAFE},
	{"ObfsInitMagicHeader", VAR_SERVER | VAR_SAFE},
	{"ObfsTransportMagicHeader", VAR_SERVER | VAR_SAFE},
	{"StrictSubnets", VAR_SERVER | VAR_SAFE},
	{"PreferredTransports", VAR_SERVER | VAR_HOST | VAR_MULTIPLE | VAR_SAFE},
	/* https carrier / TLS front (M5) */
	{"TlsCert", VAR_SERVER},
	{"TlsKey", VAR_SERVER},
	{"HttpsSni", VAR_SERVER | VAR_SAFE},
	{"HttpsDecoyRoot", VAR_SERVER},
	{"HttpsDecoyUpstream", VAR_SERVER},
	/* ACME / Cloudflare certificate issuance (tinc cert). Deliberately NOT
	   VAR_SAFE and not in PROPAGATED_OPTIONS: CloudflareToken is a credential
	   and CertDomain is per-node, so neither may ride along an invitation. */
	{"CertDomain", VAR_SERVER},
	{"CloudflareToken", VAR_SERVER},
	{"AcmeDirectory", VAR_SERVER},
	{"AcmeContact", VAR_SERVER},
	{"AcmeCaFile", VAR_SERVER},
	{"CloudflareApi", VAR_SERVER},
	{"AcmePropagation", VAR_SERVER},
	{"AcmePollTimeout", VAR_SERVER},
	{"AcmeRenewDays", VAR_SERVER},
	/* quic carrier (M5, G3) */
	{"HttpsPort", VAR_SERVER | VAR_HOST | VAR_SAFE},
	{"QuicPort", VAR_SERVER | VAR_HOST | VAR_SAFE},
	{"ObfsPort", VAR_SERVER | VAR_HOST | VAR_SAFE},
	/* The front ports peers reach from outside when they differ from the
	   bound ones (a port forward). Per node: not VAR_SAFE, not propagated. */
	{"HttpsPortPublic", VAR_SERVER},
	{"HttpsProxyProtocol", VAR_SERVER},
	{"QuicPortPublic", VAR_SERVER},
	{"ObfsPortPublic", VAR_SERVER},
	{"QuicSni", VAR_SERVER | VAR_SAFE},
	{"QuicAlpn", VAR_SERVER | VAR_SAFE},
	{"TunnelServer", VAR_SERVER | VAR_SAFE},
	{"UDPDiscovery", VAR_SERVER | VAR_SAFE},
	{"UDPDiscoveryKeepaliveInterval", VAR_SERVER | VAR_SAFE},
	{"UDPDiscoveryInterval", VAR_SERVER | VAR_SAFE},
	{"UDPDiscoveryTimeout", VAR_SERVER | VAR_SAFE},
	{"UDPDiscoveryBurst", VAR_SERVER | VAR_SAFE},
	{"UDPRebindOnWake", VAR_SERVER | VAR_SAFE},
	{"MTUInfoInterval", VAR_SERVER | VAR_SAFE},
	{"UDPInfoInterval", VAR_SERVER | VAR_SAFE},
	{"UDPRcvBuf", VAR_SERVER},
	{"UDPSndBuf", VAR_SERVER},
	{"UPnP", VAR_SERVER},
	{"UPnPDiscoverWait", VAR_SERVER},
	{"UPnPRefreshPeriod", VAR_SERVER},
	{"VDEGroup", VAR_SERVER},
	{"VDEPort", VAR_SERVER},
	/* Host configuration */
	{"Address", VAR_HOST | VAR_MULTIPLE},
	{"Cipher", VAR_SERVER | VAR_HOST},
	{"ClampMSS", VAR_SERVER | VAR_HOST | VAR_SAFE},
	{"Compression", VAR_SERVER | VAR_HOST | VAR_SAFE},
	{"Digest", VAR_SERVER | VAR_HOST},
	{"DirectConnect", VAR_HOST | VAR_SAFE},
	{"Ed25519PublicKey", VAR_HOST},
	{"Ed25519PublicKeyFile", VAR_SERVER | VAR_HOST},
	{"IndirectData", VAR_SERVER | VAR_HOST | VAR_SAFE},
	{"MACLength", VAR_SERVER | VAR_HOST},
	{"PMTU", VAR_SERVER | VAR_HOST},
	{"PMTUDiscovery", VAR_SERVER | VAR_HOST},
	{"Port", VAR_SERVER | VAR_HOST}, /* unprefixed -> tinc.conf/options.Port (authoritative); <node>.Port -> host record */
	{"PublicKey", VAR_HOST | VAR_OBSOLETE},
	{"PublicKeyFile", VAR_SERVER | VAR_HOST | VAR_OBSOLETE},
	{"Subnet", VAR_HOST | VAR_MULTIPLE | VAR_SAFE},
	{"TcpAutoPacing", VAR_SERVER | VAR_HOST | VAR_SAFE},
	{"TcpMaxPacingRate", VAR_SERVER | VAR_HOST | VAR_SAFE},
	{"TCPOnly", VAR_SERVER | VAR_HOST | VAR_SAFE},
	{"TlsFingerprint", VAR_HOST | VAR_SAFE},
	{"Transports", VAR_SERVER | VAR_HOST | VAR_MULTIPLE | VAR_SAFE},
	{"Weight", VAR_HOST | VAR_SAFE},
	{NULL, 0}
};

// Request actual port from tincd
static bool read_actual_port(void) {
	pidfile_t *pidfile = read_pidfile();

	if(pidfile) {
		printf("%s\n", pidfile->port);
		free(pidfile);
		return true;
	} else {
		fprintf(stderr, "Could not get port from the pidfile.\n");
		return false;
	}
}

/* ---- `tinc get|set|del scripts.<name>` -----------------------------------

   The `scripts:` stanza of a YAML config (docs/config-schema.md "Scripts")
   holds whole script bodies, not "Key = value" lines, so it cannot go through
   the line-oriented read-modify-write below; it is handled here, with the same
   lock / re-read / save / notify-the-daemon sequence, so an edit lands even
   while the daemon is writing learned keys into the same file, and the running
   daemon materialises it on the reload (zeroconf_sync_scripts()).

   A script body is multi-line, so `set` takes its text from a FILE:

       tinc -c tinc.yaml set scripts.tinc-up @/path/to/tinc-up

   and an inline value is refused. The two rejected alternatives:
     * an inline argument cannot work -- cmd_config() concatenates argv with
       single spaces into one 4096-byte buffer and then splits it on [ \t=],
       so a script would be both mangled and silently truncated, and a
       truncated script still runs as root;
     * stdin is already `tinc`'s own command stream (the shell/batch mode of
       cmd_shell(), `tinc < commands`), so a command that ate stdin for a
       value could not be used there.
   `@-` is deliberately not accepted, for the same reason. */

#define MAX_SCRIPT_SIZE (1024 * 1024)

/* A script key must name a plain file in the runtime directory, the same rule
   zeroconf_sync_scripts() applies when it materialises the stanza. */
static bool script_name_ok(const char *name) {
	return *name && name[0] != '.' && !strpbrk(name, "/\\");
}

/* Whole file as a NUL-terminated string, or NULL with a message on stderr. */
static char *read_script_file(const char *path) {
	FILE *f = fopen(path, "rb");

	if(!f) {
		fprintf(stderr, "Could not open %s: %s\n", path, strerror(errno));
		return NULL;
	}

	size_t cap = 4096, n = 0;
	char *buf = xmalloc(cap);

	while(true) {
		n += fread(buf + n, 1, cap - n, f);

		if(n < cap) {
			break;          /* short read: end of file, or an error */
		}

		cap *= 2;
		buf = xrealloc(buf, cap);
	}

	if(ferror(f)) {
		fprintf(stderr, "Error reading %s: %s\n", path, strerror(errno));
		free(buf);
		fclose(f);
		return NULL;
	}

	fclose(f);

	if(n > MAX_SCRIPT_SIZE) {
		fprintf(stderr, "%s is larger than the %d byte limit for a script.\n", path, MAX_SCRIPT_SIZE);
		free(buf);
		return NULL;
	}

	if(memchr(buf, 0, n)) {
		fprintf(stderr, "%s contains a NUL byte; a script must be text.\n", path);
		free(buf);
		return NULL;
	}

	buf = xrealloc(buf, n + 1);
	buf[n] = 0;
	return buf;
}

typedef enum { SCRIPT_GET, SCRIPT_SET, SCRIPT_DEL } script_action_t;

static int cmd_config_script(script_action_t action, const char *name, const char *value) {
	if(!yamlconf_path) {
		fprintf(stderr, "scripts.%s only exists in YAML mode (tinc -c <file>.yaml);"
		        " in a confbase tree a script is a file in %s.\n", name, confbase);
		return 1;
	}

	if(!script_name_ok(name)) {
		fprintf(stderr, "Invalid script name `%s': it must be a plain file name"
		        " (no `/', no `\\', no leading dot).\n", name);
		return 1;
	}

	if(action == SCRIPT_GET) {
		if(!yamlconf_global) {
			fprintf(stderr, "Could not read YAML config %s\n", yamlconf_path);
			return 1;
		}

		char *text = yamlconf_script_text(yamlconf_global, netname, name);

		if(!text) {
			fprintf(stderr, "No scripts.%s in %s [%s]\n", name, yamlconf_path, netname);
			return 1;
		}

		printf("%s\n", text);
		free(text);
		return 0;
	}

	char *text = NULL;

	if(action == SCRIPT_SET) {
		if(*value != '@') {
			fprintf(stderr, "A script body is multi-line, so it is read from a file:"
			        " tinc set scripts.%s @<file>\n", name);
			return 1;
		}

		if(!(text = read_script_file(value + 1))) {
			return 1;
		}
	} else if(*value) {
		fprintf(stderr, "del scripts.%s does not take a value.\n", name);
		return 1;
	}

	/* Same read-modify-write discipline as the options/hosts path below: take
	   the writers' lock and re-read under it, so nothing the daemon stored
	   since we started is lost. */
	if(!yamlconf_lock(yamlconf_path)) {
		fprintf(stderr, "Could not lock %s: %s\n", yamlconf_path, strerror(errno));
		free(text);
		return 1;
	}

	if(!access(yamlconf_path, F_OK) && !yamlconf_reload_global()) {
		fprintf(stderr, "Could not re-read YAML config %s\n", yamlconf_path);
		yamlconf_unlock();
		free(text);
		return 1;
	}

	if(!yamlconf_global) {
		fprintf(stderr, "Could not read YAML config %s\n", yamlconf_path);
		yamlconf_unlock();
		free(text);
		return 1;
	}

	if(action == SCRIPT_DEL) {
		if(!yamlconf_script_del(yamlconf_global, netname, name)) {
			yamlconf_unlock();
			fprintf(stderr, "No scripts.%s in %s [%s]\n", name, yamlconf_path, netname);
			return 1;
		}
	} else {
		yamlconf_script_set_text(yamlconf_global, netname, name, text);
	}

	free(text);
	bool saved = yamlconf_save(yamlconf_global, yamlconf_path);
	yamlconf_unlock();

	if(!saved) {
		fprintf(stderr, "Error writing %s: %s\n", yamlconf_path, strerror(errno));
		return 1;
	}

	// Silently try notifying a running tincd of changes.
	reload_configuration_control();

	return 0;
}

static int cmd_config(int argc, char *argv[]) {
	if(argc < 2) {
		fprintf(stderr, "Invalid number of arguments.\n");
		return 1;
	}

	if(strcasecmp(argv[0], "config")) {
		argv--, argc++;
	}

	typedef enum { GET, DEL, SET, ADD } action_t;
	action_t action = GET;

	if(!strcasecmp(argv[1], "get")) {
		argv++, argc--;
	} else if(!strcasecmp(argv[1], "add")) {
		argv++, argc--, action = ADD;
	} else if(!strcasecmp(argv[1], "del")) {
		argv++, argc--, action = DEL;
	} else if(!strcasecmp(argv[1], "replace") || !strcasecmp(argv[1], "set") || !strcasecmp(argv[1], "change")) {
		argv++, argc--, action = SET;
	}

	if(argc < 2) {
		fprintf(stderr, "Invalid number of arguments.\n");
		return 1;
	}

	// Concatenate the rest of the command line
	strncpy(line, argv[1], sizeof(line) - 1);

	for(int i = 2; i < argc; i++) {
		strncat(line, " ", sizeof(line) - 1 - strlen(line));
		strncat(line, argv[i], sizeof(line) - 1 - strlen(line));
	}

	// Liberal parsing into node name, variable name and value.
	char *node = NULL;
	char *variable;
	char *value;
	size_t len;

	len = strcspn(line, "\t =");
	value = line + len;
	value += strspn(value, "\t ");

	if(*value == '=') {
		value++;
		value += strspn(value, "\t ");
	}

	line[len] = '\0';
	variable = strchr(line, '.');

	if(variable) {
		node = line;
		*variable++ = 0;
	} else {
		variable = line;
	}

	if(!*variable) {
		fprintf(stderr, "No variable given.\n");
		return 1;
	}

	/* `scripts.<name>' is not a host record but the YAML `scripts:' stanza:
	   a whole script body, taken from a file. See cmd_config_script(). */
	if(node && !strcasecmp(node, "scripts")) {
		return cmd_config_script(action == DEL ? SCRIPT_DEL
		                         : (action == GET && !*value) ? SCRIPT_GET : SCRIPT_SET,
		                         variable, value);
	}

	if((action == SET || action == ADD) && !*value) {
		fprintf(stderr, "No value for variable given.\n");
		return 1;
	}

	if(action == GET && *value) {
		action = SET;
	}

	// If port is requested, try reading it from the pidfile and fall back to configs if that fails
	if(action == GET && !strcasecmp(variable, "Port") && read_actual_port()) {
		return 0;
	}

	/* Some simple checks. */
	bool found = false;
	bool warnonremove = false;

	for(int i = 0; variables[i].name; i++) {
		if(strcasecmp(variables[i].name, variable)) {
			continue;
		}

		found = true;
		variable = (char *)variables[i].name;

		if(!strcasecmp(variable, "Subnet") && *value) {
			subnet_t s = {0};

			if(!str2net(&s, value)) {
				fprintf(stderr, "Malformed subnet definition %s\n", value);
				return 1;
			}

			if(!subnetcheck(s)) {
				fprintf(stderr, "Network address and prefix length do not match: %s\n", value);
				return 1;
			}
		}

		/* Discourage use of obsolete variables. */

		if(variables[i].type & VAR_OBSOLETE && (action == SET || action == ADD)) {
			if(force) {
				fprintf(stderr, "Warning: %s is an obsolete variable!\n", variable);
			} else {
				fprintf(stderr, "%s is an obsolete variable! Use --force to use it anyway.\n", variable);
				return 1;
			}
		}

		/* Don't put server variables in host config files */

		if(node && !(variables[i].type & VAR_HOST) && (action == SET || action == ADD)) {
			if(force) {
				fprintf(stderr, "Warning: %s is not a host configuration variable!\n", variable);
			} else {
				fprintf(stderr, "%s is not a host configuration variable! Use --force to use it anyway.\n", variable);
				return 1;
			}
		}

		/* Should this go into our own host config file? */

		if(!node && !(variables[i].type & VAR_SERVER)) {
			node = get_my_name(true);

			if(!node) {
				return 1;
			}
		}

		/* Change "add" into "set" for variables that do not allow multiple occurrences.
		   Turn on warnings when it seems variables might be removed unintentionally. */

		if(action == ADD && !(variables[i].type & VAR_MULTIPLE)) {
			warnonremove = true;
			action = SET;
		} else if(action == SET && (variables[i].type & VAR_MULTIPLE)) {
			warnonremove = true;
		}

		break;
	}

	if(node && !check_id(node)) {
		fprintf(stderr, "Invalid name for node.\n");

		if(node != line) {
			free(node);
		}

		return 1;
	}

	if(!found) {
		if(force || action == GET || action == DEL) {
			fprintf(stderr, "Warning: %s is not a known configuration variable!\n", variable);
		} else {
			fprintf(stderr, "%s: is not a known configuration variable! Use --force to use it anyway.\n", variable);

			if(node && node != line) {
				free(node);
			}

			return 1;
		}
	}

	// Open the right configuration file. In YAML mode the "file" is the
	// networks.<net>.options map (server variables) or the hosts.<node> text
	// (host variables), edited through a temporary stream with exactly the
	// same line logic and written back into the YAML document.
	char filename[PATH_MAX];
	char *yaml_host = NULL;
	FILE *f = NULL;

	if(node) {
		size_t wrote = (size_t)snprintf(filename, sizeof(filename), "%s" SLASH "%s", hosts_dir, node);

		if(yamlconf_path) {
			yaml_host = xstrdup(node);
		}

		if(node != line) {
			free(node);
			node = NULL;
		}

		if(wrote >= sizeof(filename)) {
			fprintf(stderr, "Filename too long: %s" SLASH "%s\n", hosts_dir, node);
			free(yaml_host);
			return 1;
		}

	} else {
		snprintf(filename, sizeof(filename), "%s", tinc_conf);
	}

	if(yamlconf_path) {
		/* A write is a read-modify-write of a file the daemon also writes
		   (learned keys): take the writers' lock and re-read under it, so
		   nothing the daemon stored since we started is lost. */
		if(action != GET) {
			if(!yamlconf_lock(yamlconf_path)) {
				fprintf(stderr, "Could not lock %s: %s\n", yamlconf_path, strerror(errno));
				free(yaml_host);
				return 1;
			}

			if(!access(yamlconf_path, F_OK) && !yamlconf_reload_global()) {
				fprintf(stderr, "Could not re-read YAML config %s\n", yamlconf_path);
				yamlconf_unlock();
				free(yaml_host);
				return 1;
			}
		}

		if(!yamlconf_global) {
			fprintf(stderr, "Could not read YAML config %s\n", yamlconf_path);
			yamlconf_unlock();
			free(yaml_host);
			return 1;
		}

		char *text = yaml_host ? yamlconf_host_text(yamlconf_global, netname, yaml_host)
		             : yamlconf_options_text(yamlconf_global, netname);

		if(!text && action == GET) {
			fprintf(stderr, "No %s in %s [%s]\n", yaml_host ? "such host" : "options", yamlconf_path, netname);
			free(yaml_host);
			return 1;
		}

		f = yamlconf_content_fp(text ? text : "");
		free(text);
		snprintf(filename, sizeof(filename), "%s", yamlconf_path);
	} else {
		f = fopen(filename, "r");
	}

	if(!f) {
		fprintf(stderr, "Could not open configuration file %s: %s\n", filename, strerror(errno));
		yamlconf_unlock();
		free(yaml_host);
		return 1;
	}

	char tmpfile[PATH_MAX];
	FILE *tf = NULL;

	if(action != GET) {
		if(yamlconf_path) {
			snprintf(tmpfile, sizeof(tmpfile), "(memory)");
			tf = yamlconf_content_fp("");
		} else {
			if((size_t)snprintf(tmpfile, sizeof(tmpfile), "%s.config.tmp", filename) >= sizeof(tmpfile)) {
				fprintf(stderr, "Filename too long: %s.config.tmp\n", filename);
				fclose(f);
				yamlconf_unlock();
				free(yaml_host);
				return 1;
			}

			tf = fopen(tmpfile, "w");
		}

		if(!tf) {
			fprintf(stderr, "Could not open temporary file %s: %s\n", tmpfile, strerror(errno));
			fclose(f);
			yamlconf_unlock();
			free(yaml_host);
			return 1;
		}
	}

	// Copy the file, making modifications on the fly, unless we are just getting a value.
	char buf1[4096];
	char buf2[4096];
	bool set = false;
	bool removed = false;
	found = false;

	while(fgets(buf1, sizeof(buf1), f)) {
		buf1[sizeof(buf1) - 1] = 0;
		strncpy(buf2, buf1, sizeof(buf2));

		// Parse line in a simple way
		char *bvalue;

		size_t len = strcspn(buf2, "\t =");
		bvalue = buf2 + len;
		bvalue += strspn(bvalue, "\t ");

		// NOLINTNEXTLINE
		if(*bvalue == '=') {
			bvalue++;
			bvalue += strspn(bvalue, "\t ");
		}

		rstrip(bvalue);
		buf2[len] = '\0';

		// Did it match?
		if(!strcasecmp(buf2, variable)) {
			if(action == GET) {
				found = true;
				printf("%s\n", bvalue);
			} else if(action == DEL) {
				if(!*value || !strcasecmp(bvalue, value)) {
					removed = true;
					continue;
				}
			} else if(action == SET) {
				// Warn if "set" was used for variables that can occur multiple times
				if(warnonremove && strcasecmp(bvalue, value)) {
					fprintf(stderr, "Warning: removing %s = %s\n", variable, bvalue);
				}

				// Already set? Delete the rest...
				if(set) {
					continue;
				}

				// Otherwise, replace.
				if(fprintf(tf, "%s = %s\n", variable, value) < 0) {
					fprintf(stderr, "Error writing to temporary file %s: %s\n", tmpfile, strerror(errno));
					fclose(f);
					fclose(tf);
					yamlconf_unlock();
					free(yaml_host);
					return 1;
				}

				set = true;
				continue;
			} else if(action == ADD) {
				// Check if we've already seen this variable with the same value
				if(!strcasecmp(bvalue, value)) {
					found = true;
				}
			}
		}

		if(action != GET) {
			// Copy original line...
			if(fputs(buf1, tf) < 0) {
				fprintf(stderr, "Error writing to temporary file %s: %s\n", tmpfile, strerror(errno));
				fclose(f);
				fclose(tf);
				yamlconf_unlock();
				free(yaml_host);
				return 1;
			}

			// Add newline if it is missing...
			if(*buf1 && buf1[strlen(buf1) - 1] != '\n') {
				if(fputc('\n', tf) < 0) {
					fprintf(stderr, "Error writing to temporary file %s: %s\n", tmpfile, strerror(errno));
					fclose(f);
					fclose(tf);
					yamlconf_unlock();
					free(yaml_host);
					return 1;
				}
			}
		}
	}

	// Make sure we read everything...
	if(ferror(f) || !feof(f)) {
		fprintf(stderr, "Error while reading from configuration file %s: %s\n", filename, strerror(errno));
		fclose(f);
		if(tf) {
			fclose(tf);
		}
		yamlconf_unlock();
		free(yaml_host);
		return 1;
	}

	if(fclose(f)) {
		fprintf(stderr, "Error closing configuration file %s: %s\n", filename, strerror(errno));
		if(tf) {
			fclose(tf);
		}
		yamlconf_unlock();
		free(yaml_host);
		return 1;
	}

	// Add new variable if necessary.
	if((action == ADD && !found) || (action == SET && !set)) {
		if(fprintf(tf, "%s = %s\n", variable, value) < 0) {
			fprintf(stderr, "Error writing to temporary file %s: %s\n", tmpfile, strerror(errno));
			fclose(tf);
			yamlconf_unlock();
			free(yaml_host);
			return 1;
		}
	}

	if(action == GET) {
		free(yaml_host);

		if(found) {
			return 0;
		} else {
			fprintf(stderr, "No matching configuration variables found.\n");
			return 1;
		}
	}

	if(yamlconf_path) {
		// Could we find what we had to remove?
		if(action == DEL && !removed) {
			fclose(tf);
			yamlconf_unlock();
			free(yaml_host);
			fprintf(stderr, "No configuration variables deleted.\n");
			return 1;
		}

		// Read the edited text back and store it in the document.
		fflush(tf);
		long sz = ftell(tf);
		rewind(tf);
		char *text = xmalloc((size_t)(sz > 0 ? sz : 0) + 1);
		size_t rd = sz > 0 ? fread(text, 1, (size_t)sz, tf) : 0;
		text[rd] = 0;
		fclose(tf);

		if(yaml_host) {
			yamlconf_host_set_text(yamlconf_global, netname, yaml_host, text);
		} else {
			yamlconf_set_options_text(yamlconf_global, netname, text);
		}

		free(text);
		free(yaml_host);

		bool saved = yamlconf_save(yamlconf_global, yamlconf_path);
		yamlconf_unlock();

		if(!saved) {
			fprintf(stderr, "Error writing %s: %s\n", yamlconf_path, strerror(errno));
			return 1;
		}

		// Silently try notifying a running tincd of changes.
		reload_configuration_control();

		return 0;
	}

	// Make sure we wrote everything...
	if(fclose(tf)) {
		fprintf(stderr, "Error closing temporary file %s: %s\n", tmpfile, strerror(errno));
		return 1;
	}

	// Could we find what we had to remove?
	if((action == GET || action == DEL) && !removed) {
		remove(tmpfile);
		fprintf(stderr, "No configuration variables deleted.\n");
		return 1;
	}

	// Replace the configuration file with the new one
#ifdef HAVE_WINDOWS

	if(remove(filename)) {
		fprintf(stderr, "Error replacing file %s: %s\n", filename, strerror(errno));
		return 1;
	}

#endif

	if(rename(tmpfile, filename)) {
		fprintf(stderr, "Error renaming temporary file %s to configuration file %s: %s\n", tmpfile, filename, strerror(errno));
		return 1;
	}

	// Silently try notifying a running tincd of changes.
	reload_configuration_control();

	return 0;
}

static bool try_bind(int port) {
	struct addrinfo *ai = NULL, *aip;
	struct addrinfo hint = {
		.ai_flags = AI_PASSIVE,
		.ai_family = AF_UNSPEC,
		.ai_socktype = SOCK_STREAM,
		.ai_protocol = IPPROTO_TCP,
	};

	bool success = true;
	char portstr[16];
	snprintf(portstr, sizeof(portstr), "%d", port);

	if(getaddrinfo(NULL, portstr, &hint, &ai) || !ai) {
		return false;
	}

	for(aip = ai; aip; aip = aip->ai_next) {
		int fd = socket(ai->ai_family, SOCK_STREAM, IPPROTO_TCP);

		if(fd == -1) {
			success = false;
			break;
		}

		int result = bind(fd, ai->ai_addr, ai->ai_addrlen);
		closesocket(fd);

		if(result) {
			success = false;
			break;
		}
	}

	freeaddrinfo(ai);
	return success;
}

int check_port(const char *name) {
	if(try_bind(655)) {
		return 655;
	}

	fprintf(stderr, "Warning: could not bind to port 655. ");

	for(int i = 0; i < 100; i++) {
		uint16_t port = 0x1000 + prng(0x8000);

		if(try_bind(port)) {
			char filename[PATH_MAX];
			snprintf(filename, sizeof(filename), "%s" SLASH "hosts" SLASH "%s", confbase, name);
			FILE *f = fopen(filename, "a");

			if(!f) {
				fprintf(stderr, "Could not open %s: %s\n", filename, strerror(errno));
				fprintf(stderr, "Please change tinc's Port manually.\n");
				return 0;
			}

			fprintf(f, "Port = %d\n", port);
			fclose(f);
			fprintf(stderr, "Tinc will instead listen on port %d.\n", port);
			return port;
		}
	}

	fprintf(stderr, "Please change tinc's Port manually.\n");
	return 0;
}

/* ---- obfs runtime control (M5) ------------------------------------------
   Every mutation goes through the YAML-aware cmd_config path (M2), so it lands
   in tinc.yaml and survives `tinc reload' and a daemon restart -- the exact
   defect the tinc-obfs prototype had (its changes were lost on reload). */

static const struct {
	const char *alias;
	const char *var;
} obfs_aliases[] = {
	{"junkcount", "ObfsJunkPacketCount"}, {"jc", "ObfsJunkPacketCount"},
	{"junkmin", "ObfsJunkPacketMinSize"}, {"jmin", "ObfsJunkPacketMinSize"},
	{"junkmax", "ObfsJunkPacketMaxSize"}, {"jmax", "ObfsJunkPacketMaxSize"},
	{"initjunk", "ObfsInitHeaderJunkSize"}, {"s1", "ObfsInitHeaderJunkSize"},
	{"transportjunk", "ObfsTransportHeaderJunkSize"}, {"s2", "ObfsTransportHeaderJunkSize"},
	{"initmagic", "ObfsInitMagicHeader"}, {"h1", "ObfsInitMagicHeader"},
	{"transportmagic", "ObfsTransportMagicHeader"}, {"h2", "ObfsTransportMagicHeader"},
	{"port", "ObfsPort"},
	{NULL, NULL},
};

/* The full set of obfs keys, in the order `status' prints them. */
static const char *const obfs_keys[] = {
	"ObfsPort",
	"ObfsJunkPacketCount", "ObfsJunkPacketMinSize", "ObfsJunkPacketMaxSize",
	"ObfsInitHeaderJunkSize", "ObfsTransportHeaderJunkSize",
	"ObfsInitMagicHeader", "ObfsTransportMagicHeader", NULL,
};

static const char *obfs_resolve_key(const char *k) {
	for(int i = 0; obfs_aliases[i].alias; i++) {
		if(!strcasecmp(k, obfs_aliases[i].alias)) {
			return obfs_aliases[i].var;
		}
	}

	if(!strncasecmp(k, "Obfs", 4)) {
		return k;
	}

	return NULL;
}

/* Reuse cmd_config. It expects argv[0] to be the action and dereferences
   argv[-1], so we pass a base array and hand it base+1. */
static int obfs_config_call(const char *action, const char *key, const char *value) {
	char *base[4];
	base[0] = (char *)"obfs";
	base[1] = (char *)action;
	base[2] = (char *)key;
	int argc = 2;

	if(value) {
		base[3] = (char *)value;
		argc = 3;
	}

	return cmd_config(argc, base + 1);
}

static void obfs_usage(void) {
	fprintf(stderr,
	        "Usage: tinc obfs status\n"
	        "       tinc obfs enable | disable\n"
	        "       tinc obfs set <key> <value>\n"
	        "       tinc obfs get <key>\n"
	        "       tinc obfs tag <count>/<min>/<max>[/<initjunk>[/<initmagic>]]\n"
	        "Keys: junkcount jmin jmax initjunk transportjunk initmagic transportmagic\n"
	        "      (or the full ObfsJunkPacketCount, ObfsInitHeaderJunkSize, ... names)\n");
}

static int cmd_obfs(int argc, char *argv[]) {
	if(argc < 2) {
		obfs_usage();
		return 1;
	}

	const char *sub = argv[1];

	if(!strcasecmp(sub, "status")) {
		bool running = connect_tincd(false);
		printf("obfs status:\n");
		printf("  daemon: %s\n", running ? "running (control socket connected)" : "not running");
		printf("  dial preference (PreferredTransports):\n    ");
		fflush(stdout);
		obfs_config_call("get", "PreferredTransports", NULL);
		printf("  parameters:\n");

		for(int i = 0; obfs_keys[i]; i++) {
			printf("    %s = ", obfs_keys[i]);
			fflush(stdout);
			obfs_config_call("get", obfs_keys[i], NULL);
		}

		return 0;
	}

	if(!strcasecmp(sub, "enable")) {
		int r = obfs_config_call("set", "PreferredTransports", "obfs");

		if(!r) {
			r = obfs_config_call("add", "PreferredTransports", "plain");
		}

		if(!r) {
			fprintf(stderr, "obfs enabled: PreferredTransports = obfs, plain\n");
		}

		return r;
	}

	if(!strcasecmp(sub, "disable")) {
		int r = obfs_config_call("set", "PreferredTransports", "plain");

		if(!r) {
			fprintf(stderr, "obfs disabled: PreferredTransports = plain\n");
		}

		return r;
	}

	if(!strcasecmp(sub, "set")) {
		if(argc < 4) {
			obfs_usage();
			return 1;
		}

		const char *var = obfs_resolve_key(argv[2]);

		if(!var) {
			fprintf(stderr, "Unknown obfs key `%s'.\n", argv[2]);
			return 1;
		}

		return obfs_config_call("set", var, argv[3]);
	}

	if(!strcasecmp(sub, "get")) {
		if(argc < 3) {
			obfs_usage();
			return 1;
		}

		const char *var = obfs_resolve_key(argv[2]);

		if(!var) {
			fprintf(stderr, "Unknown obfs key `%s'.\n", argv[2]);
			return 1;
		}

		return obfs_config_call("get", var, NULL);
	}

	if(!strcasecmp(sub, "tag")) {
		if(argc < 3) {
			obfs_usage();
			return 1;
		}

		static const char *const tag_vars[] = {
			"ObfsJunkPacketCount", "ObfsJunkPacketMinSize", "ObfsJunkPacketMaxSize",
			"ObfsInitHeaderJunkSize", "ObfsInitMagicHeader",
		};
		char spec[256];
		strncpy(spec, argv[2], sizeof(spec) - 1);
		spec[sizeof(spec) - 1] = 0;

		char *save = NULL;
		int i = 0;

		for(char *tok = strtok_r(spec, "/", &save); tok && i < 5; tok = strtok_r(NULL, "/", &save), i++) {
			if(!*tok) {
				continue; /* an empty field leaves that parameter unchanged */
			}

			int r = obfs_config_call("set", tag_vars[i], tok);

			if(r) {
				return r;
			}
		}

		fprintf(stderr, "obfs tag applied (%d field(s)).\n", i);
		return 0;
	}

	obfs_usage();
	return 1;
}

static int cmd_init(int argc, char *argv[]) {
	if(yamlconf_path) {
		if(yamlconf_global && yamlconf_has_network(yamlconf_global, netname)) {
			fprintf(stderr, "Configuration for `%s' in %s already exists!\n", netname, yamlconf_path);
			return 1;
		}
	} else if(!access(tinc_conf, F_OK)) {
		fprintf(stderr, "Configuration file %s already exists!\n", tinc_conf);
		return 1;
	}

	if(argc > 2) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	} else if(argc < 2) {
		if(tty) {
			char buf[1024];
			fprintf(stderr, "Enter the Name you want your tinc node to have: ");

			if(!fgets(buf, sizeof(buf), stdin)) {
				fprintf(stderr, "Error while reading stdin: %s\n", strerror(errno));
				return 1;
			}

			size_t len = rstrip(buf);

			if(!len) {
				fprintf(stderr, "No name given!\n");
				return 1;
			}

			name = strdup(buf);
		} else if(yamlconf_path) {
			name = zeroconf_default_name();
		} else {
			fprintf(stderr, "No Name given!\n");
			return 1;
		}
	} else {
		name = strdup(argv[1]);

		if(!*name) {
			fprintf(stderr, "No Name given!\n");
			return 1;
		}
	}

	if(!check_id(name)) {
		fprintf(stderr, "Invalid Name! Only a-z, A-Z, 0-9 and _ are allowed characters.\n");
		return 1;
	}

	if(yamlconf_path) {
		if(!yamlconf_lock(yamlconf_path)) {
			fprintf(stderr, "Could not lock %s: %s\n", yamlconf_path, strerror(errno));
			return 1;
		}

		if(!access(yamlconf_path, F_OK) && !yamlconf_reload_global()) {
			fprintf(stderr, "Could not read YAML config %s\n", yamlconf_path);
			yamlconf_unlock();
			return 1;
		}

		if(!yamlconf_global) {
			yamlconf_global = yamlconf_new();
		}

		yamlconf_set_option(yamlconf_global, netname, "Name", name);
		bool ok = zeroconf_materialise(false);
		yamlconf_unlock();
		return ok ? 0 : 1;
	}

	if(!makedirs(DIR_HOSTS | DIR_CONFBASE | DIR_CONFDIR | DIR_CACHE)) {
		return 1;
	}

	FILE *f = fopen(tinc_conf, "w");

	if(!f) {
		fprintf(stderr, "Could not create file %s: %s\n", tinc_conf, strerror(errno));
		return 1;
	}

	fprintf(f, "Name = %s\n", name);
	fclose(f);

#ifndef DISABLE_LEGACY

	if(!rsa_keygen(2048, false)) {
		return 1;
	}

#endif

	if(!ed25519_keygen(false)) {
		return 1;
	}

	check_port(name);

#ifndef HAVE_WINDOWS
	char filename[PATH_MAX];
	snprintf(filename, sizeof(filename), "%s" SLASH "tinc-up", confbase);

	if(access(filename, F_OK)) {
		FILE *f = fopenmask(filename, "w", 0777);

		if(!f) {
			fprintf(stderr, "Could not create file %s: %s\n", filename, strerror(errno));
			return 1;
		}

		fprintf(f, "#!/bin/sh\n\necho 'Unconfigured tinc-up script, please edit '$0'!'\n\n#ifconfig $INTERFACE <your vpn IP address> netmask <netmask of whole VPN>\n");
		fclose(f);
	}

#endif

	return 0;

}

static int cmd_generate_keys(int argc, char *argv[]) {
#ifdef DISABLE_LEGACY
	(void)argv;

	if(argc > 1) {
#else

	if(argc > 2) {
#endif
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

	if(!name) {
		name = get_my_name(false);
	}

#ifndef DISABLE_LEGACY

	if(!rsa_keygen(argc > 1 ? atoi(argv[1]) : 2048, true)) {
		return 1;
	}

#endif

	if(!ed25519_keygen(true)) {
		return 1;
	}

	return 0;
}

#ifndef DISABLE_LEGACY
static int cmd_generate_rsa_keys(int argc, char *argv[]) {
	if(argc > 2) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

	if(!name) {
		name = get_my_name(false);
	}

	return !rsa_keygen(argc > 1 ? atoi(argv[1]) : 2048, true);
}
#endif

static int cmd_generate_ed25519_keys(int argc, char *argv[]) {
	(void)argv;

	if(argc > 1) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

	if(!name) {
		name = get_my_name(false);
	}

	return !ed25519_keygen(true);
}

static int cmd_help(int argc, char *argv[]) {
	(void)argc;
	(void)argv;

	usage(false);
	return 0;
}

static int cmd_version(int argc, char *argv[]) {
	(void)argv;

	if(argc > 1) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

	version();
	return 0;
}

static int cmd_info(int argc, char *argv[]) {
	if(argc != 2) {
		fprintf(stderr, "Invalid number of arguments.\n");
		return 1;
	}

	if(!connect_tincd(true)) {
		return 1;
	}

	return info(fd, argv[1]);
}

static const char *conffiles[] = {
	"tinc.conf",
	"tinc-up",
	"tinc-down",
	"subnet-up",
	"subnet-down",
	"host-up",
	"host-down",
	NULL,
};

static int cmd_edit(int argc, char *argv[]) {
	if(argc != 2) {
		fprintf(stderr, "Invalid number of arguments.\n");
		return 1;
	}

	char filename[PATH_MAX] = "";

	if(strncmp(argv[1], "hosts" SLASH, 6)) {
		for(int i = 0; conffiles[i]; i++) {
			if(!strcmp(argv[1], conffiles[i])) {
				snprintf(filename, sizeof(filename), "%s" SLASH "%s", confbase, argv[1]);
				break;
			}
		}
	} else {
		argv[1] += 6;
	}

	if(!*filename) {
		snprintf(filename, sizeof(filename), "%s" SLASH "%s", hosts_dir, argv[1]);
		char *dash = strchr(argv[1], '-');

		if(dash) {
			*dash++ = 0;

			if((strcmp(dash, "up") && strcmp(dash, "down")) || !check_id(argv[1])) {
				fprintf(stderr, "Invalid configuration filename.\n");
				return 1;
			}
		}
	}

	char *command;
#ifndef HAVE_WINDOWS
	const char *editor = getenv("VISUAL");

	if(!editor) {
		editor = getenv("EDITOR");
	}

	if(!editor) {
		editor = "vi";
	}

	xasprintf(&command, "\"%s\" \"%s\"", editor, filename);
#else
	xasprintf(&command, "edit \"%s\"", filename);
#endif
	int result = system(command);
	free(command);

	if(result) {
		return result;
	}

	// Silently try notifying a running tincd of changes.
	reload_configuration_control();

	return 0;
}

static void maybe_materialise_yaml(void) {
	if(!yamlconf_path || !yamlconf_global) {
		return;
	}

	if(!yamlconf_has_network(yamlconf_global, netname)) {
		return;
	}

	if(!yamlconf_key_pem(yamlconf_global, netname, "ed25519_priv") ||
	                !yamlconf_has_option(yamlconf_global, netname, "Name")) {
		zeroconf_materialise(true);
	}
}

static int export(const char *name, FILE *out) {
	char filename[PATH_MAX];
	snprintf(filename, sizeof(filename), "%s" SLASH "%s", hosts_dir, name);
	FILE *in = config_fopen(filename, "r");

	if(!in) {
		fprintf(stderr, "Could not open configuration file %s: %s\n",
		        yamlconf_path ? yamlconf_path : filename, strerror(errno));
		return 1;
	}

	fprintf(out, "Name = %s\n", name);
	char buf[4096];

	while(fgets(buf, sizeof(buf), in)) {
		if(strcspn(buf, "\t =") != 4 || strncasecmp(buf, "Name", 4)) {
			fputs(buf, out);
		}
	}

	if(ferror(in)) {
		fprintf(stderr, "Error while reading configuration file %s: %s\n",
		        yamlconf_path ? yamlconf_path : filename, strerror(errno));
		fclose(in);
		return 1;
	}

	fclose(in);
	return 0;
}

static int cmd_export(int argc, char *argv[]) {
	(void)argv;

	if(argc > 1) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

	maybe_materialise_yaml();

	char *name = get_my_name(true);

	if(!name) {
		return 1;
	}

	int result = export(name, stdout);

	if(!tty) {
		fclose(stdout);
	}

	free(name);
	return result;
}

static int cmd_export_all(int argc, char *argv[]) {
	(void)argv;

	if(argc > 1) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

	if(yamlconf_path) {
		maybe_materialise_yaml();

		if(!yamlconf_global) {
			fprintf(stderr, "Could not open YAML configuration %s\n", yamlconf_path);
			return 1;
		}

		const char **hosts = yamlconf_host_names(yamlconf_global, netname);

		if(!hosts) {
			return 1;
		}

		bool first = true;
		int result = 0;

		for(size_t i = 0; hosts[i]; i++) {
			if(!check_id(hosts[i])) {
				continue;
			}

			if(first) {
				first = false;
			} else {
				printf("\n#---------------------------------------------------------------#\n");
			}

			result |= export(hosts[i], stdout);
		}

		free(hosts);

		if(!tty) {
			fclose(stdout);
		}

		return result;
	}

	DIR *dir = opendir(hosts_dir);

	if(!dir) {
		fprintf(stderr, "Could not open host configuration directory %s: %s\n", hosts_dir, strerror(errno));
		return 1;
	}

	bool first = true;
	int result = 0;
	struct dirent *ent;

	while((ent = readdir(dir))) {
		if(!check_id(ent->d_name)) {
			continue;
		}

		if(first) {
			first = false;
		} else {
			printf("\n#---------------------------------------------------------------#\n");
		}

		result |= export(ent->d_name, stdout);
	}

	closedir(dir);

	if(!tty) {
		fclose(stdout);
	}

	return result;
}

static int cmd_import_yaml(FILE *in) {
	if(!yamlconf_lock(yamlconf_path)) {
		fprintf(stderr, "Could not lock %s: %s\n", yamlconf_path, strerror(errno));
		return 1;
	}

	if(!access(yamlconf_path, F_OK) && !yamlconf_reload_global()) {
		fprintf(stderr, "Could not read YAML config %s\n", yamlconf_path);
		yamlconf_unlock();
		return 1;
	}

	if(!yamlconf_global) {
		yamlconf_global = yamlconf_new();
	}

	char buf[4096];
	char hname[4096];
	char cur_host[4096] = "";
	bool have_host = false;
	size_t hcap = 0, hlen = 0;
	char *htext = NULL;
	int count = 0;
	bool firstline = true;

	while(fgets(buf, sizeof(buf), in)) {
		if(sscanf(buf, "Name = %4095s", hname) == 1) {
			firstline = false;

			if(!check_id(hname)) {
				fprintf(stderr, "Invalid Name in input!\n");
				free(htext);
				yamlconf_unlock();
				return 1;
			}

			if(have_host) {
				yamlconf_host_set_text(yamlconf_global, netname, cur_host, htext ? htext : "");
				count++;
				free(htext);
				htext = NULL;
				hcap = hlen = 0;
				have_host = false;
			}

			if(!force && yamlconf_has_host(yamlconf_global, netname, hname)) {
				fprintf(stderr, "Host configuration %s already exists in %s [%s], skipping.\n",
				        hname, yamlconf_path, netname ? netname : "");
				continue;
			}

			snprintf(cur_host, sizeof(cur_host), "%s", hname);
			hcap = 512;
			hlen = 0;
			htext = xmalloc(hcap);
			htext[0] = 0;
			have_host = true;
			continue;
		} else if(firstline) {
			fprintf(stderr, "Junk at the beginning of the input, ignoring.\n");
			firstline = false;
		}

		if(!strcmp(buf, "#---------------------------------------------------------------#\n")) {
			continue;
		}

		if(have_host) {
			size_t bl = strlen(buf);

			if(hlen + bl + 1 > hcap) {
				hcap = (hlen + bl + 1) * 2;
				htext = xrealloc(htext, hcap);
			}

			memcpy(htext + hlen, buf, bl + 1);
			hlen += bl;
		}
	}

	if(have_host) {
		yamlconf_host_set_text(yamlconf_global, netname, cur_host, htext ? htext : "");
		count++;
		free(htext);
		htext = NULL;
	}

	if(!count) {
		yamlconf_unlock();
		fprintf(stderr, "No host configuration files imported.\n");
		return 1;
	}

	bool saved = yamlconf_save(yamlconf_global, yamlconf_path);
	yamlconf_unlock();

	if(!saved) {
		fprintf(stderr, "Error writing %s: %s\n", yamlconf_path, strerror(errno));
		return 1;
	}

	reload_configuration_control();
	fprintf(stderr, "Imported %d host configuration files.\n", count);
	return 0;
}

static int cmd_import(int argc, char *argv[]) {
	(void)argv;

	if(argc > 1) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

	if(yamlconf_path) {
		return cmd_import_yaml(stdin);
	}

	FILE *in = stdin;
	FILE *out = NULL;

	char buf[4096];
	char name[4096];
	char filename[PATH_MAX] = "";
	int count = 0;
	bool firstline = true;

	while(fgets(buf, sizeof(buf), in)) {
		if(sscanf(buf, "Name = %4095s", name) == 1) {
			firstline = false;

			if(!check_id(name)) {
				fprintf(stderr, "Invalid Name in input!\n");
				return 1;
			}

			if(out) {
				fclose(out);
			}

			if((size_t)snprintf(filename, sizeof(filename), "%s" SLASH "%s", hosts_dir, name) >= sizeof(filename)) {
				fprintf(stderr, "Filename too long: %s" SLASH "%s\n", hosts_dir, name);
				return 1;
			}

			if(!force && !access(filename, F_OK)) {
				fprintf(stderr, "Host configuration file %s already exists, skipping.\n", filename);
				out = NULL;
				continue;
			}

			out = fopen(filename, "w");

			if(!out) {
				fprintf(stderr, "Error creating configuration file %s: %s\n", filename, strerror(errno));
				return 1;
			}

			count++;
			continue;
		} else if(firstline) {
			fprintf(stderr, "Junk at the beginning of the input, ignoring.\n");
			firstline = false;
		}


		if(!strcmp(buf, "#---------------------------------------------------------------#\n")) {
			continue;
		}

		if(out) {
			if(fputs(buf, out) < 0) {
				fprintf(stderr, "Error writing to host configuration file %s: %s\n", filename, strerror(errno));
				return 1;
			}
		}
	}

	if(out) {
		fclose(out);
	}

	if(count) {
		fprintf(stderr, "Imported %d host configuration files.\n", count);
		return 0;
	} else {
		fprintf(stderr, "No host configuration files imported.\n");
		return 1;
	}
}

static int cmd_exchange(int argc, char *argv[]) {
	return cmd_export(argc, argv) ? 1 : cmd_import(argc, argv);
}

static int cmd_exchange_all(int argc, char *argv[]) {
	return cmd_export_all(argc, argv) ? 1 : cmd_import(argc, argv);
}

static int switch_network(char *name) {
	if(strcmp(name, ".")) {
		if(!check_netname(name, false)) {
			fprintf(stderr, "Invalid character in netname!\n");
			return 1;
		}

		if(!check_netname(name, true)) {
			fprintf(stderr, "Warning: unsafe character in netname!\n");
		}
	}

	if(fd >= 0) {
		closesocket(fd);
		reset_rx_buffer();
		fd = -1;
	}

	char *saved_yaml = yamlconf_path ? xstrdup(yamlconf_path) : NULL;

	if(saved_yaml) {
		yamlconf_free(yamlconf_global);
		yamlconf_global = NULL;
		free(yamlconf_path);
		yamlconf_path = NULL;
	}

	free_names();

	if(saved_yaml) {
		confbase = saved_yaml;
	}

	netname = strcmp(name, ".") ? xstrdup(name) : NULL;
	make_names(false);

	free(tinc_conf);
	free(hosts_dir);
	free(prompt);

	xasprintf(&tinc_conf, "%s" SLASH "tinc.conf", confbase);
	xasprintf(&hosts_dir, "%s" SLASH "hosts", confbase);
	xasprintf(&prompt, "%s> ", identname);

	return 0;
}

static int cmd_network(int argc, char *argv[]) {
	if(argc > 2) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

	if(argc == 2) {
		return switch_network(argv[1]);
	}

	if(yamlconf_path) {
		if(!yamlconf_global && !yamlconf_reload_global()) {
			fprintf(stderr, "Could not read YAML config %s\n", yamlconf_path);
			return 1;
		}

		const char **nets = yamlconf_network_names(yamlconf_global);

		if(!nets) {
			return 1;
		}

		for(size_t i = 0; nets[i]; i++) {
			printf("%s\n", nets[i]);
		}

		free(nets);
		return 0;
	}

	DIR *dir = opendir(confdir);

	if(!dir) {
		fprintf(stderr, "Could not read directory %s: %s\n", confdir, strerror(errno));
		return 1;
	}

	struct dirent *ent;

	while((ent = readdir(dir))) {
		if(*ent->d_name == '.') {
			continue;
		}

		if(!strcmp(ent->d_name, "tinc.conf")) {
			printf(".\n");
			continue;
		}

		char fname[PATH_MAX];
		snprintf(fname, sizeof(fname), "%s/%s/tinc.conf", confdir, ent->d_name);

		if(!access(fname, R_OK)) {
			printf("%s\n", ent->d_name);
		}
	}

	closedir(dir);

	return 0;
}

static int cmd_fsck(int argc, char *argv[]) {
	(void)argv;

	if(argc > 1) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

	return fsck(orig_argv[0]);
}

static void *readfile(FILE *in, size_t *len) {
	size_t count = 0;
	size_t bufsize = 4096;
	char *buf = xmalloc(bufsize);

	while(!feof(in)) {
		size_t read = fread(buf + count, 1, bufsize - count, in);

		if(!read) {
			break;
		}

		count += read;

		if(count >= bufsize) {
			bufsize *= 2;
			buf = xrealloc(buf, bufsize);
		}
	}

	if(len) {
		*len = count;
	}

	return buf;
}

static int cmd_sign(int argc, char *argv[]) {
	if(argc > 2) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

	maybe_materialise_yaml();

	if(!name) {
		name = get_my_name(true);

		if(!name) {
			return 1;
		}
	}

	char fname[PATH_MAX];
	snprintf(fname, sizeof(fname), "%s" SLASH "ed25519_key.priv", confbase);
	FILE *fp = config_fopen(fname, "r");

	if(!fp) {
		fprintf(stderr, "Could not open %s: %s\n",
		        yamlconf_path ? yamlconf_path : fname, strerror(errno));
		return 1;
	}

	ecdsa_t *key = ecdsa_read_pem_private_key(fp);

	if(!key) {
		fprintf(stderr, "Could not read private key from %s\n", fname);
		fclose(fp);
		return 1;
	}

	fclose(fp);

	FILE *in;

	if(argc == 2) {
		in = fopen(argv[1], "rb");

		if(!in) {
			fprintf(stderr, "Could not open %s: %s\n", argv[1], strerror(errno));
			ecdsa_free(key);
			return 1;
		}
	} else {
		in = stdin;
	}

	size_t len;
	char *data = readfile(in, &len);

	if(in != stdin) {
		fclose(in);
	}

	if(!data) {
		fprintf(stderr, "Error reading %s: %s\n", argv[1], strerror(errno));
		ecdsa_free(key);
		return 1;
	}

	// Ensure we sign our name and current time as well
	long t = time(NULL);
	char *trailer;
	xasprintf(&trailer, " %s %ld", name, t);
	size_t trailer_len = strlen(trailer);

	data = xrealloc(data, len + trailer_len);
	memcpy(data + len, trailer, trailer_len);
	free(trailer);

	char sig[87];

	if(!ecdsa_sign(key, data, len + trailer_len, sig)) {
		fprintf(stderr, "Error generating signature\n");
		free(data);
		ecdsa_free(key);
		return 1;
	}

	b64encode_tinc(sig, sig, 64);
	ecdsa_free(key);

	fprintf(stdout, "Signature = %s %ld %s\n", name, t, sig);
	fwrite(data, len, 1, stdout);

	free(data);
	return 0;
}

static int cmd_verify(int argc, char *argv[]) {
	if(argc < 2) {
		fprintf(stderr, "Not enough arguments!\n");
		return 1;
	}

	if(argc > 3) {
		fprintf(stderr, "Too many arguments!\n");
		return 1;
	}

	char *node = argv[1];

	if(!strcmp(node, ".")) {
		if(!name) {
			name = get_my_name(true);

			if(!name) {
				return 1;
			}
		}

		node = name;
	} else if(!strcmp(node, "*")) {
		node = NULL;
	} else {
		if(!check_id(node)) {
			fprintf(stderr, "Invalid node name\n");
			return 1;
		}
	}

	FILE *in;

	if(argc == 3) {
		in = fopen(argv[2], "rb");

		if(!in) {
			fprintf(stderr, "Could not open %s: %s\n", argv[2], strerror(errno));
			return 1;
		}
	} else {
		in = stdin;
	}

	size_t len;
	char *data = readfile(in, &len);

	if(in != stdin) {
		fclose(in);
	}

	if(!data) {
		fprintf(stderr, "Error reading %s: %s\n", argv[1], strerror(errno));
		return 1;
	}

	char *newline = memchr(data, '\n', len);

	if(!newline || (newline - data > MAX_STRING_SIZE - 1)) {
		fprintf(stderr, "Invalid input\n");
		free(data);
		return 1;
	}

	*newline++ = '\0';
	size_t skip = newline - data;

	char signer[MAX_STRING_SIZE] = "";
	char sig[MAX_STRING_SIZE] = "";
	long t = 0;

	if(sscanf(data, "Signature = %s %ld %s", signer, &t, sig) != 3 || strlen(sig) != 86 || !t || !check_id(signer)) {
		fprintf(stderr, "Invalid input\n");
		free(data);
		return 1;
	}

	if(node && strcmp(node, signer)) {
		fprintf(stderr, "Signature is not made by %s\n", node);
		free(data);
		return 1;
	}

	if(!node) {
		node = signer;
	}

	char *trailer;
	xasprintf(&trailer, " %s %ld", signer, t);
	size_t trailer_len = strlen(trailer);

	// NOLINTNEXTLINE
	data = xrealloc(data, len + trailer_len);
	memcpy(data + len, trailer, trailer_len);
	free(trailer);

	newline = data + skip;

	char fname[PATH_MAX];
	snprintf(fname, sizeof(fname), "%s" SLASH "hosts" SLASH "%s", confbase, node);
	FILE *fp = config_fopen(fname, "r");

	if(!fp) {
		fprintf(stderr, "Could not open %s: %s\n",
		        yamlconf_path ? yamlconf_path : fname, strerror(errno));
		free(data);
		return 1;
	}

	ecdsa_t *key = get_pubkey(fp);

	if(!key) {
		if(fseek(fp, 0, SEEK_SET) == 0) {
			key = ecdsa_read_pem_public_key(fp);
		}
	}

	if(!key) {
		fprintf(stderr, "Could not read public key from %s\n", fname);
		fclose(fp);
		free(data);
		return 1;
	}

	fclose(fp);

	if(b64decode_tinc(sig, sig, 86) != 64 || !ecdsa_verify(key, newline, len + trailer_len - (newline - data), sig)) {
		fprintf(stderr, "Invalid signature\n");
		free(data);
		ecdsa_free(key);
		return 1;
	}

	ecdsa_free(key);

	fwrite(newline, len - (newline - data), 1, stdout);

	free(data);
	return 0;
}

static const struct {
	const char *command;
	int (*function)(int argc, char *argv[]);
	bool hidden;
} commands[] = {
	{"start", cmd_start, false},
	{"stop", cmd_stop, false},
	{"restart", cmd_restart, false},
	{"reload", cmd_reload, false},
	{"dump", cmd_dump, false},
	{"list", cmd_dump, false},
	{"purge", cmd_purge, false},
	{"debug", cmd_debug, false},
	{"retry", cmd_retry, false},
	{"connect", cmd_connect, false},
	{"disconnect", cmd_disconnect, false},
	{"top", cmd_top, false},
	{"pcap", cmd_pcap, false},
	{"log", cmd_log, false},
	{"pid", cmd_pid, false},
	{"diag-port", cmd_diag_port, false},
	{"diag-ping", cmd_diag_ping, false},
	{"multipath", cmd_multipath, false},
	{"doctor", cmd_doctor, false},
	{"diag", cmd_doctor, false},
	{"config", cmd_config, true},
	{"add", cmd_config, false},
	{"del", cmd_config, false},
	{"get", cmd_config, false},
	{"set", cmd_config, false},
	{"obfs", cmd_obfs, false},
	{"cert", cert_command, false},
	{"init", cmd_init, false},
	{"generate-keys", cmd_generate_keys, false},
#ifndef DISABLE_LEGACY
	{"generate-rsa-keys", cmd_generate_rsa_keys, false},
#endif
	{"generate-ed25519-keys", cmd_generate_ed25519_keys, false},
	{"help", cmd_help, false},
	{"version", cmd_version, false},
	{"info", cmd_info, false},
	{"edit", cmd_edit, false},
	{"export", cmd_export, false},
	{"export-all", cmd_export_all, false},
	{"import", cmd_import, false},
	{"exchange", cmd_exchange, false},
	{"exchange-all", cmd_exchange_all, false},
	{"invite", cmd_invite, false},
	{"join", cmd_join, false},
	{"network", cmd_network, false},
	{"fsck", cmd_fsck, false},
	{"sign", cmd_sign, false},
	{"verify", cmd_verify, false},
	{NULL, NULL, false},
};

#ifdef HAVE_READLINE
static char *complete_command(const char *text, int state) {
	static int i;

	if(!state) {
		i = 0;
	} else {
		i++;
	}

	while(commands[i].command) {
		if(!commands[i].hidden && !strncasecmp(commands[i].command, text, strlen(text))) {
			return xstrdup(commands[i].command);
		}

		i++;
	}

	return NULL;
}

static char *complete_dump(const char *text, int state) {
	const char *matches[] = {"reachable", "nodes", "edges", "subnets", "connections", "graph", NULL};
	static int i;

	if(!state) {
		i = 0;
	} else {
		i++;
	}

	while(matches[i]) {
		if(!strncasecmp(matches[i], text, strlen(text))) {
			return xstrdup(matches[i]);
		}

		i++;
	}

	return NULL;
}

static char *complete_config(const char *text, int state) {
	static int i;

	if(!state) {
		i = 0;
	} else {
		i++;
	}

	while(variables[i].name) {
		const char *dot = strchr(text, '.');

		if(dot) {
			if((variables[i].type & VAR_HOST) && !strncasecmp(variables[i].name, dot + 1, strlen(dot + 1))) {
				char *match;
				xasprintf(&match, "%.*s.%s", (int)(dot - text), text, variables[i].name);
				return match;
			}
		} else {
			if(!strncasecmp(variables[i].name, text, strlen(text))) {
				return xstrdup(variables[i].name);
			}
		}

		i++;
	}

	return NULL;
}

static char *complete_info(const char *text, int state) {
	static int i;

	if(!state) {
		i = 0;

		if(!connect_tincd(false)) {
			return NULL;
		}

		// Check the list of nodes
		sendline(fd, "%d %d", CONTROL, REQ_DUMP_NODES);
		sendline(fd, "%d %d", CONTROL, REQ_DUMP_SUBNETS);
	}

	while(recvline(fd, line, sizeof(line))) {
		char item[4096];
		int n = sscanf(line, "%d %d %4095s", &code, &req, item);

		if(n == 2) {
			i++;

			if(i >= 2) {
				break;
			} else {
				continue;
			}
		}

		if(n != 3) {
			fprintf(stderr, "Unable to parse dump from tincd, n = %d, i = %d.\n", n, i);
			break;
		}

		if(!strncmp(item, text, strlen(text))) {
			return xstrdup(strip_weight(item));
		}
	}

	return NULL;
}

static char *complete_nothing(const char *text, int state) {
	(void)text;
	(void)state;
	return NULL;
}

static char **completion(const char *text, int start, int end) {
	(void)end;
	char **matches = NULL;

	if(!start) {
		matches = rl_completion_matches(text, complete_command);
	} else if(!strncasecmp(rl_line_buffer, "dump ", 5)) {
		matches = rl_completion_matches(text, complete_dump);
	} else if(!strncasecmp(rl_line_buffer, "add ", 4)) {
		matches = rl_completion_matches(text, complete_config);
	} else if(!strncasecmp(rl_line_buffer, "del ", 4)) {
		matches = rl_completion_matches(text, complete_config);
	} else if(!strncasecmp(rl_line_buffer, "get ", 4)) {
		matches = rl_completion_matches(text, complete_config);
	} else if(!strncasecmp(rl_line_buffer, "set ", 4)) {
		matches = rl_completion_matches(text, complete_config);
	} else if(!strncasecmp(rl_line_buffer, "info ", 5)) {
		matches = rl_completion_matches(text, complete_info);
	}

	return matches;
}
#endif

static int cmd_shell(int argc, char *argv[]) {
	xasprintf(&prompt, "%s> ", identname);
	int result = 0;
	char buf[4096];
	char *line = NULL;
	int maxargs = argc + 16;
	char **nargv = xmalloc(maxargs * sizeof(*nargv));

	for(int i = 0; i < argc; i++) {
		nargv[i] = argv[i];
	}

#ifdef HAVE_READLINE
	rl_readline_name = "tinc";
	rl_basic_word_break_characters = "\t\n ";
	rl_completion_entry_function = complete_nothing;
	rl_attempted_completion_function = completion;
	rl_filename_completion_desired = 0;
	char *copy = NULL;
#endif

	while(true) {
#ifdef HAVE_READLINE

		if(tty) {
			free(copy);
			free(line);
			line = readline(prompt);
			copy = line ? xstrdup(line) : NULL;
		} else {
			line = fgets(buf, sizeof(buf), stdin);
		}

#else

		if(tty) {
			fputs(prompt, stdout);
		}

		line = fgets(buf, sizeof(buf), stdin);
#endif

		if(!line) {
			break;
		}

		/* Ignore comments */

		if(*line == '#') {
			continue;
		}

		/* Split */

		int nargc = argc;
		char *p = line + strspn(line, " \t\n");
		char *next = strtok(p, " \t\n");

		// NOLINTNEXTLINE
		while(p && *p) {
			if(nargc >= maxargs) {
				maxargs *= 2;
				nargv = xrealloc(nargv, maxargs * sizeof(*nargv));
			}

			nargv[nargc++] = p;
			p = next;
			next = strtok(NULL, " \t\n");
		}

		if(nargc == argc) {
			continue;
		}

		if(!strcasecmp(nargv[argc], "exit") || !strcasecmp(nargv[argc], "quit")) {
#ifdef HAVE_READLINE
			free(copy);
#endif
			free(nargv);
			return result;
		}

		bool found = false;

		for(int i = 0; commands[i].command; i++) {
			if(!strcasecmp(nargv[argc], commands[i].command)) {
				result |= commands[i].function(nargc - argc - 1, nargv + argc + 1);
				found = true;
				break;
			}
		}

#ifdef HAVE_READLINE

		if(tty && found) {
			add_history(copy);
		}

#endif

		if(!found) {
			fprintf(stderr, "Unknown command `%s'.\n", nargv[argc]);
			result |= 1;
		}
	}

#ifdef HAVE_READLINE
	free(copy);
#endif
	free(nargv);

	if(tty) {
		printf("\n");
	}

	return result;
}

static void cleanup(void) {
	free(tinc_conf);
	free(hosts_dir);
	free_names();
}

static int run_command(int argc, char *argv[]) {
	if(optind >= argc) {
		return cmd_shell(argc, argv);
	}

	for(int i = 0; commands[i].command; i++) {
		if(!strcasecmp(argv[optind], commands[i].command)) {
			return commands[i].function(argc - optind, argv + optind);
		}
	}

	fprintf(stderr, "Unknown command `%s'.\n", argv[optind]);
	usage(true);
	return 1;
}

int main(int argc, char *argv[]) {
	program_name = argv[0];
	orig_argv = argv;
	tty = isatty(0) && isatty(1);

	if(!parse_options(argc, argv)) {
		return 1;
	}

	make_names(false);
	xasprintf(&tinc_conf, "%s" SLASH "tinc.conf", confbase);
	xasprintf(&hosts_dir, "%s" SLASH "hosts", confbase);
	atexit(cleanup);

	if(show_version) {
		version();
		return 0;
	}

	if(show_help) {
		usage(false);
		return 0;
	}

#ifdef HAVE_WINDOWS
	static struct WSAData wsa_state;

	if(WSAStartup(MAKEWORD(2, 2), &wsa_state)) {
		fprintf(stderr, "System call `%s' failed: %s\n", "WSAStartup", winerror(GetLastError()));
		return 1;
	}

#endif

	gettimeofday(&now, NULL);
	random_init();
	crypto_init();
	prng_init();

	sandbox_set_level(SANDBOX_NORMAL);
	sandbox_enter();

	int result = run_command(argc, argv);

	random_exit();

	return result;
}
