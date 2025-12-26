#!/usr/bin/env python3
"""
topo_simple.py
Simple linear topology without loops (easier to debug)
Once ping works, you can move to redundant topology

Topology:
    
                    s1 ----- s2 ----- s3 
     attacker1 -----|        |         |----- victim1
     attacker2 -----|        |         |----- victim2
     attacker3 --------------|      
     attacker4 --------------|
      

Run:
    1) ryu-manager sdn_controller.py
    2) sudo python3 topo_simple.py
"""

from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.topo import Topo
from mininet.link import TCLink
from mininet.cli import CLI
from mininet.log import setLogLevel, info

class SimpleLinearTopo(Topo):
    def build(self):
        # Switches
        s1 = self.addSwitch('s1')
        s2 = self.addSwitch('s2')
        s3 = self.addSwitch('s3')
        
        # Connect switches linearly (no loops)
        self.addLink(s1, s2, cls=TCLink, bw=100)
        self.addLink(s2, s3, cls=TCLink, bw=100)
        
        # Hosts
        attacker1 = self.addHost('attacker1', ip='10.0.0.1/24', mac='00:00:00:00:00:01')
        attacker2 = self.addHost('attacker2', ip='10.0.0.2/24', mac='00:00:00:00:00:02')
        attacker3 = self.addHost('attacker3', ip='10.0.0.3/24', mac='00:00:00:00:00:03')
        attacker4 = self.addHost('attacker4', ip='10.0.0.4/24', mac='00:00:00:00:00:04')
        victim1 = self.addHost('victim1', ip='10.0.0.10/24', mac='00:00:00:00:00:10')
        victim2 = self.addHost('victim2', ip='10.0.0.20/24', mac='00:00:00:00:00:20')
        
        # Attach hosts to switches
        self.addLink(attacker1, s1)
        self.addLink(attacker2, s1)
        self.addLink(attacker3, s2)
        self.addLink(attacker4, s2)
        self.addLink(victim1, s3)
        self.addLink(victim2, s3)

def run():
    setLogLevel('info')
    topo = SimpleLinearTopo()
    
    c0 = RemoteController('c0', ip='127.0.0.1', port=6633)
    
    net = Mininet(topo=topo, switch=OVSSwitch, controller=None,
                  autoSetMacs=True, link=TCLink)
    net.addController(c0)
    net.start()
    
    info("\n*** Network topology (no loops):\n")
    info("               s1 ----- s2 ----- s3 \n")
    info("attacker1 -----|        |         |----- victim1\n")
    info("attacker2 -----|        |         |----- victim2\n")
    info("attacker3 --------------|\n")
    info("attacker4 --------------|\n")
    
    info("*** Hosts:\n")
    for h in net.hosts:
        info(f"  {h.name:10s} -> {h.IP()}\n")
    
    info("""
Test commands:
  pingall                       # Test connectivity
  victim1 ping -c3 victim2                # Ping across switches
  sh ovs-ofctl -O OpenFlow13 dump-flows s1
  
Attack simulation:
  attacker1 python3 ../attacks/attack_tools.py icmp 10.0.0.10     # ICMP flood
  attacker2 python3 ../attacks/attack_tools.py udp 10.0.0.10      # UDP flood
  attacker3 python3 ../attacks/attack_tools.py isyn 10.0.0.20     # TCP-SYN flood
  attacker4 python3 ../attacks/attack_tools.py scan 10.0.0.20     # Port Scan

Exit: exit
\n""")
    
    CLI(net)
    net.stop()

if __name__ == '__main__':
    run()
