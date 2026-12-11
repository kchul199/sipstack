#!/usr/bin/env bash
# Dry run of docs/quickstart.md section 2 (systemd) in a fresh Debian 12
# container with Go and systemd, before a teammate does DOC-001 for real.
# It follows the document's commands, with SERVER_IP the container's address
# and PHONE_NET the container's own address (sipsim calls from there), and
# sipsim stands in for the softphone (section 4). It does not close DOC-001:
# that needs a person, a real server and a softphone.
#   test/quickstart/dryrun.sh          build, run, print PASS/FAIL, remove the container
#   KEEP=1 test/quickstart/dryrun.sh   leave the container (docker exec -it qsdry bash)
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
D=${D:-/tmp/qsdry}
REF=${REF:-origin/main}
rm -rf "$D"; mkdir -p "$D"
git archive --format=tar --prefix=sipstack/ "$REF" | gzip > "$D/src.tgz"
cat > "$D/Dockerfile" <<'EOF'
FROM golang:1.26.1-bookworm
RUN apt-get update -qq && apt-get install -y -qq systemd systemd-sysv procps curl iproute2 >/dev/null && apt-get clean
COPY src.tgz /root/src.tgz
CMD ["/lib/systemd/systemd"]
EOF
docker build -q -t sipstack-qsdry "$D" >/dev/null
docker rm -f qsdry >/dev/null 2>&1 || true
docker run -d --name qsdry --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  --tmpfs /run --tmpfs /run/lock sipstack-qsdry >/dev/null
trap '[ -n "${KEEP:-}" ] || docker rm -f qsdry >/dev/null 2>&1' EXIT
sleep 4
t0=$(date +%s)
docker exec -i qsdry bash -s <<'EOS'
set -uo pipefail
ok=1
step() { printf '%-58s' "$1"; }
res() { if [ "$1" = 0 ]; then echo PASS; else echo "FAIL ${2:-}"; ok=0; fi; }
SERVER_IP=$(hostname -I | awk '{print $1}')
PHONE_NET="$SERVER_IP/32" # sipsim calls from the container's own address
cd /root && tar xzf src.tgz && cd sipstack
# --- quickstart 2: build and install ---
step "2. go build (CGO_ENABLED=0 -trimpath)"
CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/vbgw ./cmd/vbgw-media ./cmd/sipproxy >/tmp/build.log 2>&1; res $? "$(tail -1 /tmp/build.log)"
step "2. deploy/systemd/install.sh bin"
deploy/systemd/install.sh bin >/tmp/install.log 2>&1; res $? "$(tail -1 /tmp/install.log)"
step "2. env files: 192.0.2.10 -> SERVER_IP, 192.0.2.0/24 -> PHONE_NET"
sed -i "s#192.0.2.10#$SERVER_IP#g; s#192.0.2.0/24#$PHONE_NET#g" /etc/sipstack/vbgw-media.env /etc/sipstack/vbgw.env; res $?
step "2. systemctl enable --now vbgw-media vbgw"
systemctl enable --now vbgw-media vbgw >/dev/null 2>&1; res $?
sleep 2
step "2. first log line is the version"
journalctl -u vbgw -o cat --no-pager | grep -m1 '^{' | grep -q '"msg":"vbgw ' ; res $? # systemd's own "Starting" line comes before it
# --- quickstart 3: check ---
step "3. vbgw-media /readyz"
r=$(curl -s 127.0.0.1:9091/readyz); [ "$r" = ready ]; res $? "$r"
step "3. vbgw /readyz"
r=$(curl -s 127.0.0.1:9090/readyz); [ "$r" = ready ]; res $? "$r"
step "3. sipstack_build_info in /metrics"
curl -s 127.0.0.1:9090/metrics | grep -q '^sipstack_build_info{'; res $?
# --- quickstart 4: a call (sipsim instead of the softphone) ---
go build -o /tmp/sipsim ./tools/sipsim >/dev/null 2>&1
step "4. echo call to sip:echo@SERVER_IP:5060 with RTP"
out=$(/tmp/sipsim -target "$SERVER_IP:5060" -bind "$SERVER_IP" -scenario call -calls 1 -cps 1 -hold 3s -duration 2s -rtp 2>&1 | tail -1) # sipsim binds 127.0.0.1 by default, outside PHONE_NET
echo "$out" | grep -q '"ok":[1-9]' && echo "$out" | grep -q '"failed":0' && echo "$out" | grep -q '"rtp_silent":0'; res $? "$out"
sleep 1
step "4. vbgw_calls back to 0"
n=$(curl -s 127.0.0.1:9090/metrics | awk '/^vbgw_calls /{print $2}'); [ "$n" = 0 ]; res $? "vbgw_calls=$n"
step "4. CDR written under /var/lib/sipstack/cdr"
ls /var/lib/sipstack/cdr/*.jsonl >/dev/null 2>&1; res $?
# --- section 2: stop order ---
step "2. systemctl stop vbgw vbgw-media (vbgw stops first)"
systemctl stop vbgw vbgw-media
a=$(journalctl --no-pager -o short-unix | awk '/Stopped vbgw\.service/{print $1}' | tail -1)
b=$(journalctl --no-pager -o short-unix | awk '/Stopped vbgw-media\.service/{print $1}' | tail -1)
awk -v a="$a" -v b="$b" 'BEGIN{exit !(a!="" && b!="" && a<=b)}'; res $? "vbgw $a media $b"
# --- review P1-6, P1-7: the units themselves ---
step "unit: relative -instance-file lands in /var/lib/sipstack"
cp /etc/sipstack/vbgw.env /tmp/vbgw.env.orig
sed "s#\"next_hop\": \"192.0.2.20:5060\"#\"next_hop\": \"127.0.0.1:5999\"#" deploy/examples/register/register.json > /etc/sipstack/register.json
echo "PBX_PASSWORD=dryrun" >> /etc/sipstack/vbgw.env
sed -i 's#^ARGS=\(.*\)#ARGS=\1 -register /etc/sipstack/register.json#' /etc/sipstack/vbgw.env
systemctl start vbgw; sleep 2
[ "$(systemctl is-active vbgw)" = active ] && [ -s /var/lib/sipstack/vbgw.instance ]; res $? "$(systemctl is-active vbgw) $(journalctl -u vbgw -o cat --no-pager | tail -1)"
systemctl stop vbgw
step "unit: a bad flag (exit 2) is not restarted"
cp /tmp/vbgw.env.orig /etc/sipstack/vbgw.env
sed -i 's#^ARGS=\(.*\)#ARGS=\1 -no-such-flag#' /etc/sipstack/vbgw.env
systemctl reset-failed vbgw 2>/dev/null; systemctl start vbgw; sleep 6
n=$(systemctl show -p NRestarts --value vbgw); st=$(systemctl show -p Result --value vbgw)
[ "$n" = 0 ] && [ "$(systemctl is-active vbgw)" != active ]; res $? "restarts=$n result=$st"
cp /tmp/vbgw.env.orig /etc/sipstack/vbgw.env
step "unit: systemd-analyze verify"
systemd-analyze verify /etc/systemd/system/vbgw.service /etc/systemd/system/vbgw-media.service /etc/systemd/system/sipproxy.service >/tmp/verify.log 2>&1; res $? "$(tail -1 /tmp/verify.log)"
[ $ok = 1 ] && echo "ALL PASS" || { echo "SOME FAILED"; exit 1; }
EOS
echo "took $(( $(date +%s) - t0 )) s inside the container"
