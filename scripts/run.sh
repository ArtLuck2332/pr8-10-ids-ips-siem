#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
for x in docker suricata tcpdump iptables nsenter python3; do
  command -v "$x" >/dev/null || { echo "Missing $x. Install dependencies listed in README."; exit 1; }
done
sudo -v
out="$root/reports/run-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$out/live"
ln -sfn "$(basename "$out")" "$root/reports/latest"
spid="$out/live/suricata.pid"; tpid="$out/tcpdump.pid"
cleanup() {
  for p in "$tpid" "$spid"; do
    if [[ -s "$p" ]]; then sudo kill -INT "$(sudo cat "$p")" 2>/dev/null || true; fi
  done
  sudo docker compose down >/dev/null 2>&1 || true
  sudo chown -R "$(id -u):$(id -g)" "$out" || true
  rm -f "$tpid" "$spid"
}
trap cleanup EXIT
sudo docker compose up -d --wait
sudo docker compose ps | tee "$out/topology.txt"
for s in target testclient control; do
  c=$(sudo docker compose ps -q "$s")
  sudo docker inspect --format '{{.Name}} {{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$c" | tee -a "$out/topology.txt"
done
sudo docker network inspect artem-pr810-helpdesk_lab --format 'Internal={{.Internal}} {{range .IPAM.Config}}{{.Subnet}}{{end}}' | tee -a "$out/topology.txt"
pid=$(sudo docker inspect --format '{{.State.Pid}}' "$(sudo docker compose ps -q target)")
{ sudo suricata -V; tcpdump --version | head -n 1; } | tee "$out/versions.txt"
# Only target network namespace; never modify host firewall or sniff host interfaces.
sudo nsenter -t "$pid" -n suricata -T -S "$root/rules/live.rules" -l "$out/live" --init-errors-fatal > "$out/config-check.txt" 2>&1
sudo nsenter -t "$pid" -n suricata -D -i eth0 -S "$root/rules/live.rules" -l "$out/live" -k none --runmode single --pidfile "$spid" --init-errors-fatal
for i in {1..25}; do
  if sudo test -s "$spid" && sudo grep -qi 'engine started\|all.*threads.*initialized' "$out/live/suricata.log"; then break; fi
  sleep 1
done
sudo test -s "$spid"
sudo kill -0 "$(sudo cat "$spid")"
sudo nsenter -t "$pid" -n bash -c 'echo $$ > "$1"; exec tcpdump -i eth0 -s 0 -U -w "$2" "tcp port 8080 and (host 172.31.81.11 or host 172.31.81.12)"' _ "$tpid" "$out/live.pcap" > "$out/tcpdump.txt" 2>&1 &
for i in {1..10}; do [[ -s "$tpid" ]] && break; sleep 1; done
sleep 2
req() { sudo docker compose exec -T "$1" python /lab/client.py "$2" | tee "$out/$3.jsonl"; }
echo '=== Baseline (no block) ==='
req testclient normal baseline-test
req control normal baseline-control
# Watch real IDS EVE events, apply a single exact namespace-only deny rule.
sudo python3 "$root/scripts/react.py" "$out/live/eve.json" "$pid" "$out/ips.jsonl" > "$out/react-console.txt" 2>&1 &
agent=$!
echo '=== Synthetic HTTP signal (no real login) ==='
req testclient signal signals
wait "$agent" || { cat "$out/react-console.txt"; exit 1; }
cat "$out/react-console.txt"
sudo nsenter -t "$pid" -n iptables -L INPUT -n -v | tee "$out/firewall-before-control.txt"
echo '=== After block ==='
req testclient normal after-test
req control normal after-control
sudo nsenter -t "$pid" -n iptables -L INPUT -n -v | tee "$out/firewall-after-control.txt"
sudo docker compose logs --no-color target > "$out/server.txt"
sudo kill -INT "$(sudo cat "$tpid")"; sleep 2
rm -f "$tpid"
sensor_pid=$(sudo cat "$spid"); sudo kill -TERM "$sensor_pid"; for i in {1..20}; do sudo kill -0 "$sensor_pid" 2>/dev/null || break; [[ -e "$spid" ]] || break; sleep 1; done
sudo chown -R "$(id -u):$(id -g)" "$out"
rm -f "$spid"
tcpdump -nn -r "$out/live.pcap" -c 16 > "$out/packet-sample.txt" 2>&1
python3 scripts/fixtures.py "$out"
for s in synthetic-scan synthetic-syn-burst synthetic-low-volume; do
  for threshold in low high; do
    dest="$out/$s-$threshold"; mkdir -p "$dest"
    sudo suricata -r "$out/$s.pcap" -S "$root/rules/offline-$threshold.rules" -l "$dest" --runmode single --init-errors-fatal > "$dest/console.txt" 2>&1
    sudo chown -R "$(id -u):$(id -g)" "$dest"
  done
done
python3 scripts/summary.py "$out" | tee "$out/summary.txt"
echo "Evidence: $out"
echo 'Open reports/latest/dashboard.html in a browser.'
