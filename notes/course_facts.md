# Course facts (from Phase 0; read once, 2026-12-16)
## Paths (Session 3 lab lives in /opt/sdwn-lab, not /opt/rss-session3)
- sender:   /opt/sdwn-lab/scripts/iot_sender.py (32 lines)
- gateway:  /opt/sdwn-lab/scripts/iot_gateway.py (59 lines)
- topology: /opt/sdwn-lab/topology.py (ends in CLI(net); net.stop() in finally)
- README:   /opt/sdwn-lab/README.txt; Suricata cfg/rules: /opt/sdwn-lab/config/suricata.{yaml,rules} (IoT SID 1000004)
- POX app:  /opt/sdwn-lab/scripts/sdwn_learning.py (installed to /opt/pox/ext/)
- Session 4 TLS: client /opt/rss-session4/scripts/net_message_client.py (ssl.create_default_context(cafile=...)),
  server /opt/rss-session4/scripts/service_control.py; plain 8080, TLS 8443; topologies topology_open.py / topology_wpa2.py
- Session 4 cert: /opt/rss-session4/state/server.crt (CN rss-s4-lab-server, SAN IP 10.0.0.2); key state/server.key (root 0600, never copy)
## Topology (Session 3)
- AP ap1: ssid "sdwn-lab", mode g, ch 1, OVSAP dpid 1, OpenFlow10, failMode=secure, client_isolation=True,
  mac 02:00:00:00:00:10, pos 50,50,0
- sta1 10.0.0.1/24 mac 00:00:00:00:00:01 pos 40,50,0 (course: attacker)
- sta2 10.0.0.2/24 mac 00:00:00:00:00:02 pos 60,50,0 (gateway / SSH target)
- sta3 10.0.0.3/24 mac 00:00:00:00:00:03 pos 50,60,0 (comparison client)
- Next free IP for "att": 10.0.0.4, mac 00:00:00:00:00:04
- link=wmediumd, wmediumd_mode=interference; setPropagationModel(logDistance, exp=3.0)
- Controller: RemoteController 127.0.0.1:6633 (POX, started separately). failMode=secure => NO forwarding
  without POX; client isolation forces all sta<->sta frames through OpenFlow. Topology does NOT start Suricata.
## Message format (sender)
- UDP to 10.0.0.2:56830 (target restricted to 10.0.0.2 or 127.0.0.1)
- JSON {"device": name[:40], "seq": i (1..count), "temp_c": float, "sent_at": round(time.time(),3)}
- CLI: --device (req) --target --port --count 1..100 --interval 0.01..5 --temp (default 23.0); prints "SENT N ..."
- Device names are free text; we use sensor-A (sta1) and sensor-B (sta3) [assumption]
## Gateway
- bind 10.0.0.2:56830, recvfrom(4096), timeout 1 s, SIGTERM/SIGINT stop; prints "GATEWAY READY on ..."
- log default /opt/sdwn-lab/state/iot-gateway.jsonl (append, sort_keys JSONL)
- accepted record: {ts, src_ip, device, seq, temp_c, application_anomaly: temp>=70}; temp must be -50..150
- invalid record: {ts, src_ip, error: "invalid telemetry: <ExcName>"}
- NO authentication: trusts "device" field => anyone can claim sensor-A
## Launch
- sudo python3 /opt/sdwn-lab/topology.py (after POX); in CLI: sta2 python3 iot_gateway.py &; sta1/sta3 iot_sender.py
