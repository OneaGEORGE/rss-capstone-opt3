#!/usr/bin/env python3
"""Capstone copy of /opt/sdwn-lab/topology.py plus station "att" (attacker, 10.0.0.4, same SSID).
Headless: build() returns a started net (POX must already listen on 127.0.0.1:6633).
Running this file directly keeps the original behaviour (CLI)."""
from mn_wifi.net import Mininet_wifi
from mn_wifi.node import OVSAP
from mn_wifi.link import wmediumd
from mn_wifi.wmediumdConnector import interference
from mininet.node import RemoteController
from mininet.log import setLogLevel


def build():
    net = Mininet_wifi(controller=None, accessPoint=OVSAP,
                       link=wmediumd, wmediumd_mode=interference)
    c0 = net.addController('c0', controller=RemoteController, ip='127.0.0.1', port=6633)
    ap1 = net.addAccessPoint('ap1', ssid='sdwn-lab', mode='g', channel='1',
                             dpid='0000000000000001', protocols='OpenFlow10', failMode='secure',
                             client_isolation=True, mac='02:00:00:00:00:10', position='50,50,0')
    sta1 = net.addStation('sta1', ip='10.0.0.1/24', mac='00:00:00:00:00:01', position='40,50,0')
    sta2 = net.addStation('sta2', ip='10.0.0.2/24', mac='00:00:00:00:00:02', position='60,50,0')
    sta3 = net.addStation('sta3', ip='10.0.0.3/24', mac='00:00:00:00:00:03', position='50,60,0')
    # Capstone addition: attacker station on the same open SSID, next free IP/MAC.
    att = net.addStation('att', ip='10.0.0.4/24', mac='00:00:00:00:00:04', position='50,40,0')
    net.setPropagationModel(model='logDistance', exp=3.0)
    net.configureNodes()
    for sta in (sta1, sta2, sta3, att):
        net.addLink(sta, ap1)
    net.build()
    c0.start()
    ap1.start([c0])
    return net


if __name__ == '__main__':
    from mn_wifi.cli import CLI
    setLogLevel('info')
    net = build()
    try:
        CLI(net)
    finally:
        net.stop()
