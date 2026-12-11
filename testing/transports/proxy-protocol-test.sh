#!/usr/bin/env bash
# End-to-end proof for HttpsProxyProtocol (HAProxy PROXY protocol v1/v2 on HttpsPort):
#   * An L4 SNI stream proxy (nginx:alpine with `ssl_preread on; proxy_protocol on;`)
#     listens on :443 and forwards SNI `portal.test` to tincstack's HttpsPort :8443.
#   * A tincstack client dials `https` to the proxy on :443 (with SNI `portal.test`),
#     activates the link, and passes VPN ICMP traffic end-to-end.
#   * The server logs and `tinc doctor` see the client container's REAL IP, NOT the proxy IP.
#   * Active probe `curl -skI https://portal.test:443/` receives the 200 OK decoy page,
#     and a directory redirect does NOT leak internal backend port `:8443`.
#   * A direct raw TLS probe straight to `<server>:8443` without a PROXY header is rejected.
#
# Usage: [CORE_IMAGE=tincstack/core:dev] testing/transports/proxy-protocol-test.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMG="${CORE_IMAGE:-tincstack/core:${TINCSTACK_TAG:-dev}}"
PROXY_IMG="${NGINX_IMAGE:-nginx:1.27-alpine}"
RUN="$HERE/run-proxyproto"
PFX="pproto"
NET="${PFX}net"
SUBNET="10.48.9"
SRV_IP="$SUBNET.10"
PRX_IP="$SUBNET.11"
CLI_IP="$SUBNET.12"
NETNAME="lab"
YAML="/c/tinc.yaml"
FAILED=0

log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
ok()  { log "PASS $1"; }
bad() { log "FAIL $1"; FAILED=1; }

cleanup() {
	docker rm -f "$PFX-srv" "$PFX-cli" "$PFX-prx" >/dev/null 2>&1 || true
	docker network rm "$NET" >/dev/null 2>&1 || true
	docker run --rm -v "$RUN:/r" "$IMG" sh -c 'rm -rf /r/*' >/dev/null 2>&1 || true
	rm -rf "$RUN" 2>/dev/null || true
}
trap cleanup EXIT
cleanup

mkdir -p "$RUN/srv/decoy/sub" "$RUN/cli" "$RUN/prx"
printf '<html><body>decoy ok</body></html>\n' > "$RUN/srv/decoy/index.html"
printf '<html><body>sub ok</body></html>\n' > "$RUN/srv/decoy/sub/index.html"

cat > "$RUN/prx/nginx.conf" <<EOF
worker_processes 1;
events { worker_connections 256; }
stream {
    server {
        listen 443;
        ssl_preread on;
        proxy_protocol on;
        proxy_pass ${SRV_IP}:8443;
    }
}
EOF

docker network create --subnet "$SUBNET.0/24" "$NET" >/dev/null

log "starting server ($SRV_IP), L4 SNI proxy ($PRX_IP), and client ($CLI_IP)"
docker run -d --name "$PFX-srv" --network "$NET" --ip "$SRV_IP" \
	--cap-add NET_ADMIN --device /dev/net/tun \
	-v "$RUN/srv:/c" "$IMG" \
	sh -c '
		install -m 0600 /dev/null /c/tinc.yaml
		tinc -n lab -c /c/tinc.yaml set Name srv
		tinc -n lab -c /c/tinc.yaml set Port 655
		tinc -n lab -c /c/tinc.yaml set HttpsPort 8443
		tinc -n lab -c /c/tinc.yaml set HttpsPortPublic 443
		tinc -n lab -c /c/tinc.yaml set HttpsProxyProtocol yes
		tinc -n lab -c /c/tinc.yaml set HttpsDecoyRoot /c/decoy
		tinc -n lab -c /c/tinc.yaml set QuicPort 0
		tinc -n lab -c /c/tinc.yaml set AllowPlainMeta no
		tinc -n lab -c /c/tinc.yaml set Transports https
		tinc -n lab -c /c/tinc.yaml set PreferredTransports https
		tinc -n lab -c /c/tinc.yaml set AddressPool 10.99.48.0/24
		exec tincd -n lab -c /c/tinc.yaml -D -d2
	' >/dev/null

for _ in $(seq 1 30); do
	if docker exec "$PFX-srv" tinc -n "$NETNAME" -c "$YAML" pid >/dev/null 2>&1; then
		break
	fi
	sleep 0.5
done

# Point srv's own host record at the proxy IP + advertised HttpsPort 443 so the
# client dials the proxy on :443 over https.
docker exec "$PFX-srv" tinc -n "$NETNAME" -c "$YAML" set srv.Address "$PRX_IP" >/dev/null
docker exec "$PFX-srv" tinc -n "$NETNAME" -c "$YAML" set AllowPlainMeta yes >/dev/null
docker exec "$PFX-srv" tinc -n "$NETNAME" -c "$YAML" reload >/dev/null

# Invite client via srv directly (tinc join is plain TCP on 655), then disable plain meta.
INV=$(docker exec "$PFX-srv" tinc -n "$NETNAME" -c "$YAML" invite cli | tail -n 1)
# Swap proxy IP in invitation URL for srv IP only for the join bootstrap, then set Address back to proxy.
INV_JOIN="${INV//$PRX_IP/$SRV_IP}"

docker run -d --name "$PFX-prx" --network "$NET" --ip "$PRX_IP" \
	-v "$RUN/prx/nginx.conf:/etc/nginx/nginx.conf:ro" "$PROXY_IMG" >/dev/null

docker run -d --name "$PFX-cli" --network "$NET" --ip "$CLI_IP" \
	--cap-add NET_ADMIN --device /dev/net/tun \
	--add-host "portal.test:$PRX_IP" \
	-v "$RUN/cli:/c" "$IMG" \
	sh -c "
		tinc -n lab -c /c/tinc.yaml join '$INV_JOIN'
		tinc -n lab -c /c/tinc.yaml set srv.Address portal.test
		tinc -n lab -c /c/tinc.yaml set srv.HttpsPort 443
		tinc -n lab -c /c/tinc.yaml set PreferredTransports https
		tinc -n lab -c /c/tinc.yaml set Transports https
		exec tincd -n lab -c /c/tinc.yaml -D -d2
	" >/dev/null

# Now lock srv to AllowPlainMeta=no so only proxied :443 https works.
for _ in $(seq 1 30); do
	if docker exec "$PFX-cli" tinc -n "$NETNAME" -c "$YAML" pid >/dev/null 2>&1; then
		break
	fi
	sleep 0.5
done
docker exec "$PFX-srv" tinc -n "$NETNAME" -c "$YAML" set AllowPlainMeta no >/dev/null
docker exec "$PFX-srv" tinc -n "$NETNAME" -c "$YAML" reload >/dev/null

# Wait for https link activation and end-to-end ping
linked=0
for _ in $(seq 1 30); do
	if docker exec "$PFX-cli" ping -c 2 -W 1 10.99.48.1 >/dev/null 2>&1; then
		linked=1
		break
	fi
	sleep 1
done

if [ "$linked" -eq 1 ]; then
	ok "https tunnel through L4 PROXY protocol reverse proxy activates and passes ping"
else
	bad "https tunnel through L4 PROXY protocol reverse proxy did not pass ping"
fi

DOC=$(docker exec "$PFX-srv" tinc -n "$NETNAME" -c "$YAML" doctor 2>&1 || true)
LOGS=$(docker logs "$PFX-srv" 2>&1 || true)
if printf '%s\n' "$DOC" | grep -q "carrier=https.*ep=${CLI_IP}:"; then
	ok "server tinc doctor reports real client IP ($CLI_IP) instead of proxy IP ($PRX_IP)"
else
	bad "server tinc doctor did not report real client IP ($CLI_IP): $DOC"
fi

if printf '%s\n' "$LOGS" | grep -q "Connection from ${CLI_IP} port .* (PROXY protocol)"; then
	ok "server log records real client IP via PROXY protocol"
else
	bad "server log missing PROXY protocol real IP line"
fi

# Decoy check + redirect check through proxy on :443 (must NOT leak :8443)
DECOY_HDR=$(docker run --rm --network "$NET" --add-host "portal.test:$PRX_IP" curlimages/curl:8.11.1 \
	-skI https://portal.test/ 2>&1 || true)
if printf '%s\n' "$DECOY_HDR" | grep -q "200 OK"; then
	ok "decoy probe via proxy :443 returns 200 OK"
else
	bad "decoy probe via proxy :443 failed: $DECOY_HDR"
fi

REDIR_HDR=$(docker run --rm --network "$NET" --add-host "portal.test:$PRX_IP" curlimages/curl:8.11.1 \
	-skI https://portal.test/sub 2>&1 || true)
if printf '%s\n' "$REDIR_HDR" | grep -qi "location: https://portal.test/sub/" && \
   ! printf '%s\n' "$REDIR_HDR" | grep -q ":8443"; then
	ok "decoy 301 redirect preserves external :443 origin without leaking :8443"
else
	bad "decoy 301 redirect leaked backend port or failed: $REDIR_HDR"
fi

# Direct raw TLS probe to srv:8443 without PROXY header must be rejected
docker run --rm --network "$NET" curlimages/curl:8.11.1 \
	-skI --max-time 3 "https://${SRV_IP}:8443/" >/dev/null 2>&1 && DIRECT_OK=1 || DIRECT_OK=0
LOGS_AFTER=$(docker logs "$PFX-srv" 2>&1 || true)
if [ "$DIRECT_OK" -eq 0 ] && printf '%s\n' "$LOGS_AFTER" | grep -q "invalid PROXY protocol header"; then
	ok "direct raw TLS connection to HttpsPort without PROXY header is rejected"
else
	bad "direct raw TLS connection to HttpsPort was not rejected as invalid PROXY header"
fi

if [ "$FAILED" -ne 0 ]; then
	log "proxy-protocol-test.sh: FAILED"
	exit 1
fi
log "proxy-protocol-test.sh: OK"
