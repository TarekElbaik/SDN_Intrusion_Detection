#!/usr/bin/env python3
"""
sdn_controller_fixed.py - FULLY FIXED VERSION
Detects: TCP SYN flood, UDP flood, ICMP flood, Port scan
Fixed: UDP/ICMP detection, Port scan blocking correct IP
"""

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import (
    CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
)
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import (
    packet, ethernet, ether_types, ipv4, tcp, udp, icmp
)
from ryu.lib import hub
from collections import defaultdict
from datetime import datetime
import time


class Colors:
    """ANSI color codes"""
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BOLD = '\033[1m'
    END = '\033[0m'


class SDNSecurityController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        
        # Network state
        self.mac_to_port = {}
        self.datapaths = {}
        
        # PacketIn counters (for TCP SYN and port scan detection)
        self.packet_counters = defaultdict(lambda: {
            'tcp_syn': 0,
            'udp': 0,
            'icmp': 0,
            'total': 0,
            'unique_dst_ports': set(),
            'unique_src_ports': set(),
            'last_reset': time.time()
        })
        
        # Flow statistics (backup detection method)
        self.flow_stats = defaultdict(lambda: defaultdict(dict))
        self.previous_stats = defaultdict(lambda: defaultdict(dict))
        
        # Blocked attackers
        self.blocked_ips = {}
        
        # Detection thresholds (lowered for easier testing)
        self.THRESHOLDS = {
            'tcp_syn_pps': 30,        # SYN packets per second
            'udp_pps': 50,            # UDP packets per second
            'icmp_pps': 50,           # ICMP packets per second
            'port_scan_ports': 10,    # Different ports accessed per second
            'total_pps': 100,         # Total packets per second
        }
        
        self.CHECK_INTERVAL = 2  # seconds
        
        # Statistics
        self.stats = {
            'attacks_detected': 0,
            'attacks_by_type': defaultdict(int),
            'ips_blocked': 0,
            'packets_dropped': 0,
            'legitimate_flows': 0,
            'detection_times': [],
            'start_time': time.time()
        }
        
        # Threads
        self.monitor_thread = hub.spawn(self._monitor)
        self.stats_thread = hub.spawn(self._periodic_stats)
        self.flow_stats_thread = hub.spawn(self._request_stats_loop)
        
        self._print_banner()

    def _print_banner(self):
        banner = f"""
{Colors.CYAN}╔══════════════════════════════════════════════════════════════════════╗
║                                                                      ║
║     {Colors.BOLD}🛡️  SDN INTRUSION DETECTION & PREVENTION SYSTEM  🛡️{Colors.END}{Colors.CYAN}      ║
║                         FULLY FIXED VERSION                          ║
║                                                                      ║
║  {Colors.GREEN}✓{Colors.CYAN} Multi-Attack Detection:  SYN | UDP | ICMP | Port Scan      ║
║  {Colors.GREEN}✓{Colors.CYAN} Dual Detection Mode:     PacketIn + Flow Statistics        ║
║  {Colors.GREEN}✓{Colors.CYAN} Automatic Response:      Real-time IP Blocking              ║
║  {Colors.GREEN}✓{Colors.CYAN} Fixed Issues:            UDP/ICMP + Port Scan IP Blocking   ║
║                                                                      ║
╚══════════════════════════════════════════════════════════════════════╝{Colors.END}

{Colors.YELLOW}📊 Detection Thresholds:{Colors.END}
   • TCP SYN Flood:    {self.THRESHOLDS['tcp_syn_pps']} packets/s
   • UDP Flood:        {self.THRESHOLDS['udp_pps']} packets/s
   • ICMP Flood:       {self.THRESHOLDS['icmp_pps']} packets/s
   • Port Scan:        {self.THRESHOLDS['port_scan_ports']} ports/s
   • High Traffic:     {self.THRESHOLDS['total_pps']} packets/s

{Colors.YELLOW}⏱️  Check Interval:{Colors.END}     {self.CHECK_INTERVAL} seconds
{Colors.YELLOW}🕐 Started At:{Colors.END}         {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
{Colors.YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{Colors.END}
"""
        self.logger.info(banner)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change_handler(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
            self.logger.info(f"{Colors.GREEN}✅ Switch {dp.id:016x} CONNECTED{Colors.END}")
        elif ev.state == DEAD_DISPATCHER:
            self.datapaths.pop(dp.id, None)
            self.logger.info(f"{Colors.RED}❌ Switch {dp.id:016x} DISCONNECTED{Colors.END}")

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp = ev.msg.datapath
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        
        # Table-miss flow: send to controller
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        self.add_flow(dp, 0, match, actions)
        
        self.logger.info(f"{Colors.CYAN}🔧 Switch {dp.id:016x} configured{Colors.END}")

    def add_flow(self, dp, priority, match, actions, idle_timeout=0, hard_timeout=0):
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=dp, priority=priority, match=match,
            instructions=inst, idle_timeout=idle_timeout, hard_timeout=hard_timeout
        )
        dp.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        dp = msg.datapath
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        in_port = msg.match['in_port']
        
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        
        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        
        dpid = dp.id
        src_mac = eth.src
        dst_mac = eth.dst
        
        # MAC learning
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src_mac] = in_port
        
        # Protocol analysis
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        udp_pkt = pkt.get_protocol(udp.udp)
        icmp_pkt = pkt.get_protocol(icmp.icmp)
        
        # Count packets by protocol (MAIN FIX: Count all protocols in PacketIn)
        if ip_pkt:
            src_ip = ip_pkt.src
            
            # Ignore localhost and internal traffic
            if src_ip.startswith('127.') or src_ip.startswith('169.254.'):
                # Forward normally without counting
                out_port = self.mac_to_port[dpid].get(dst_mac, ofp.OFPP_FLOOD)
                actions = [parser.OFPActionOutput(out_port)]
                out = parser.OFPPacketOut(
                    datapath=dp, buffer_id=msg.buffer_id,
                    in_port=in_port, actions=actions, data=msg.data
                )
                dp.send_msg(out)
                return
            
            # Drop if blocked - check early and return immediately
            if src_ip in self.blocked_ips:
                self.stats['packets_dropped'] += 1
                # Don't forward, don't process, just drop
                return
            
            # Count all traffic types (but exclude ICMP replies from total)
            count_in_total = True
            
            # TCP SYN packets
            if tcp_pkt:
                if (tcp_pkt.bits & tcp.TCP_SYN) and not (tcp_pkt.bits & tcp.TCP_ACK):
                    self.packet_counters[src_ip]['tcp_syn'] += 1
                    self.packet_counters[src_ip]['unique_dst_ports'].add(tcp_pkt.dst_port)
                # Count source ports for port scan detection
                self.packet_counters[src_ip]['unique_src_ports'].add(tcp_pkt.src_port)
            
            # UDP packets (FIX: Actually count them!)
            elif udp_pkt:
                self.packet_counters[src_ip]['udp'] += 1
                self.packet_counters[src_ip]['unique_dst_ports'].add(udp_pkt.dst_port)
            
            # ICMP packets (FIX: Actually count them!)
            elif icmp_pkt:
                # Only count ICMP Echo Requests (type 8) as potential flood
                # ICMP Echo Replies (type 0) are legitimate responses
                if icmp_pkt.type == 8:  # Echo Request only
                    self.packet_counters[src_ip]['icmp'] += 1
                else:
                    # Don't count Echo Replies (type 0) in total either
                    count_in_total = False
                    
            # Only increment total for attack-like traffic
            if count_in_total:
                self.packet_counters[src_ip]['total'] += 1
                
                # Debug: Log every 100 packets with ICMP type info
                if self.packet_counters[src_ip]['total'] % 100 == 0:
                    icmp_info = ""
                    if icmp_pkt:
                        icmp_info = f" ICMP_Type={icmp_pkt.type}"
                    self.logger.debug(
                        f"DEBUG: {src_ip} - Total:{self.packet_counters[src_ip]['total']} "
                        f"TCP:{self.packet_counters[src_ip]['tcp_syn']} "
                        f"UDP:{self.packet_counters[src_ip]['udp']} "
                        f"ICMP:{self.packet_counters[src_ip]['icmp']}{icmp_info}"
                    )
        
        # Forwarding logic
        out_port = self.mac_to_port[dpid].get(dst_mac, ofp.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]
        
        # DON'T install flows - keep all packets coming to controller for detection
        # This ensures we can detect all attack traffic
        # In production, you'd want smarter flow installation
        
        # Just forward the packet
        out = parser.OFPPacketOut(
            datapath=dp, buffer_id=msg.buffer_id,
            in_port=in_port, actions=actions, data=msg.data
        )
        dp.send_msg(out)

    def _request_stats_loop(self):
        """Request flow statistics periodically"""
        while True:
            for dp in self.datapaths.values():
                self._request_stats(dp)
            hub.sleep(self.CHECK_INTERVAL)

    def _request_stats(self, datapath):
        """Request flow statistics from switch"""
        parser = datapath.ofproto_parser
        req = parser.OFPFlowStatsRequest(datapath)
        datapath.send_msg(req)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        """Process flow statistics (backup detection method)"""
        body = ev.msg.body
        dpid = ev.msg.datapath.id
        current_time = time.time()
        
        # Aggregate by source IP
        ip_stats = defaultdict(lambda: {
            'total_packets': 0,
            'total_bytes': 0,
            'udp_packets': 0,
            'icmp_packets': 0,
            'tcp_packets': 0,
            'unique_dst_ports': set()
        })
        
        for stat in body:
            if stat.priority <= 0:  # Skip table-miss
                continue
            
            match = stat.match
            if 'ipv4_src' not in match:
                continue
            
            src_ip = match['ipv4_src']
            
            # Get previous stats
            flow_key = (match.get('ipv4_src'), match.get('ipv4_dst'), 
                       match.get('ip_proto'), match.get('tcp_dst'), match.get('udp_dst'))
            prev = self.previous_stats[dpid].get(flow_key, {})
            prev_packets = prev.get('packet_count', 0)
            prev_bytes = prev.get('byte_count', 0)
            
            # Calculate delta
            delta_packets = stat.packet_count - prev_packets
            delta_bytes = stat.byte_count - prev_bytes
            
            if delta_packets < 0:  # Flow was reset
                delta_packets = stat.packet_count
                delta_bytes = stat.byte_count
            
            # Aggregate by IP
            ip_stats[src_ip]['total_packets'] += delta_packets
            ip_stats[src_ip]['total_bytes'] += delta_bytes
            
            # Protocol detection
            if 'ip_proto' in match:
                ip_proto = match['ip_proto']
                if ip_proto == 17:  # UDP
                    ip_stats[src_ip]['udp_packets'] += delta_packets
                    if 'udp_dst' in match:
                        ip_stats[src_ip]['unique_dst_ports'].add(match['udp_dst'])
                elif ip_proto == 1:  # ICMP
                    ip_stats[src_ip]['icmp_packets'] += delta_packets
                elif ip_proto == 6:  # TCP
                    ip_stats[src_ip]['tcp_packets'] += delta_packets
                    if 'tcp_dst' in match:
                        ip_stats[src_ip]['unique_dst_ports'].add(match['tcp_dst'])
            
            # Store current stats
            self.previous_stats[dpid][flow_key] = {
                'packet_count': stat.packet_count,
                'byte_count': stat.byte_count,
                'timestamp': current_time
            }
        
        # Store for detection in _monitor
        self.flow_stats[dpid] = ip_stats

    def _monitor(self):
        """Main detection loop - checks PacketIn counters primarily"""
        while True:
            hub.sleep(self.CHECK_INTERVAL)
            
            current_time = time.time()
            
            self.logger.info(f"\n{Colors.CYAN}{'='*70}")
            self.logger.info(f"📊 TRAFFIC ANALYSIS - {datetime.now().strftime('%H:%M:%S')}")
            self.logger.info(f"{'='*70}{Colors.END}")
            
            detected_ips = {}  # {ip: [attack_types]}
            
            # === PRIMARY DETECTION: PacketIn counters ===
            for ip, counters in list(self.packet_counters.items()):
                if ip in self.blocked_ips:
                    continue
                
                time_elapsed = current_time - counters['last_reset']
                if time_elapsed < 0.5:  # Skip very short intervals
                    continue
                
                # Calculate rates
                total_pps = counters['total'] / time_elapsed
                syn_pps = counters['tcp_syn'] / time_elapsed
                udp_pps = counters['udp'] / time_elapsed
                icmp_pps = counters['icmp'] / time_elapsed
                dst_ports_per_sec = len(counters['unique_dst_ports']) / time_elapsed
                
                # Log significant traffic
                if total_pps > 5:
                    self.logger.info(
                        f"{Colors.BLUE}[PacketIn] {ip:15s}:{Colors.END} "
                        f"Total={total_pps:6.1f}/s | "
                        f"SYN={syn_pps:5.1f}/s | "
                        f"UDP={udp_pps:5.1f}/s | "
                        f"ICMP={icmp_pps:5.1f}/s | "
                        f"Ports={len(counters['unique_dst_ports']):3d}"
                    )
                
                # === ATTACK DETECTION ===
                
                # 1. TCP SYN Flood
                if syn_pps > self.THRESHOLDS['tcp_syn_pps']:
                    detected_ips.setdefault(ip, []).append('TCP_SYN_FLOOD')
                    self.stats['attacks_by_type']['syn_flood'] += 1
                
                # 2. UDP Flood (FIX: Now properly detected!)
                if udp_pps > self.THRESHOLDS['udp_pps']:
                    detected_ips.setdefault(ip, []).append('UDP_FLOOD')
                    self.stats['attacks_by_type']['udp_flood'] += 1
                
                # 3. ICMP Flood (FIX: Now properly detected!)
                if icmp_pps > self.THRESHOLDS['icmp_pps']:
                    detected_ips.setdefault(ip, []).append('ICMP_FLOOD')
                    self.stats['attacks_by_type']['icmp_flood'] += 1
                
                # 4. Port Scan (FIX: Detects scanning to many different ports)
                if dst_ports_per_sec > self.THRESHOLDS['port_scan_ports']:
                    detected_ips.setdefault(ip, []).append('PORT_SCAN')
                    self.stats['attacks_by_type']['port_scan'] += 1
                
                # 5. Generic high traffic
                if total_pps > self.THRESHOLDS['total_pps']:
                    if ip not in detected_ips:
                        detected_ips.setdefault(ip, []).append('HIGH_TRAFFIC')
                        self.stats['attacks_by_type']['generic'] += 1
                
                # Reset counters
                counters['tcp_syn'] = 0
                counters['udp'] = 0
                counters['icmp'] = 0
                counters['total'] = 0
                counters['unique_dst_ports'] = set()
                counters['unique_src_ports'] = set()
                counters['last_reset'] = current_time
            
            # === BACKUP DETECTION: Flow statistics ===
            for dpid, ip_stats in self.flow_stats.items():
                for ip, stats in ip_stats.items():
                    if ip in self.blocked_ips or ip in detected_ips:
                        continue
                    
                    if stats['total_packets'] == 0:
                        continue
                    
                    # Calculate rates
                    pps = stats['total_packets'] / self.CHECK_INTERVAL
                    udp_pps = stats['udp_packets'] / self.CHECK_INTERVAL
                    icmp_pps = stats['icmp_packets'] / self.CHECK_INTERVAL
                    
                    # Backup detection if PacketIn missed it
                    if udp_pps > self.THRESHOLDS['udp_pps'] * 1.5:  # Higher threshold for flow stats
                        detected_ips.setdefault(ip, []).append('UDP_FLOOD')
                        self.stats['attacks_by_type']['udp_flood'] += 1
                    
                    if icmp_pps > self.THRESHOLDS['icmp_pps'] * 1.5:
                        detected_ips.setdefault(ip, []).append('ICMP_FLOOD')
                        self.stats['attacks_by_type']['icmp_flood'] += 1
            
            # Clear flow stats for next iteration
            self.flow_stats.clear()
            
            # === Block detected attackers ===
            for ip, attack_types in detected_ips.items():
                self._display_attack_alert(ip, attack_types)
                self.block_ip(ip, attack_types)
                self.stats['attacks_detected'] += 1
            
            if not detected_ips:
                active_ips = [ip for ip, c in self.packet_counters.items() 
                             if c['tcp_syn'] > 0 or c['udp'] > 0 or c['icmp'] > 0]
                if not active_ips:
                    self.logger.info(f"{Colors.GREEN}✓ Network clean - no attacks detected{Colors.END}")
            
            self.logger.info(f"{Colors.CYAN}{'='*70}{Colors.END}\n")

    def _display_attack_alert(self, ip, attack_types):
        """Display attack alert"""
        alert = f"""
{Colors.RED}{'🚨 '*35}
{Colors.BOLD}⚠️  ATTACK DETECTED!{Colors.END}

{Colors.YELLOW}Source IP:{Colors.END}        {Colors.RED}{ip}{Colors.END}
{Colors.YELLOW}Attack Types:{Colors.END}     {Colors.RED}{', '.join(attack_types)}{Colors.END}
{Colors.YELLOW}Timestamp:{Colors.END}        {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
{Colors.YELLOW}Action:{Colors.END}           {Colors.BOLD}BLOCKING IP{Colors.END}

{Colors.RED}{'🚨 '*35}{Colors.END}
"""
        self.logger.warning(alert)

    def block_ip(self, ip, attack_types, duration=300):
        """Block attacker IP - Only blocks outgoing traffic from attacker"""
        if ip in self.blocked_ips:
            return
        
        self.blocked_ips[ip] = {
            'reason': ', '.join(attack_types),
            'time': datetime.now().strftime('%H:%M:%S'),
            'duration': duration
        }
        self.stats['ips_blocked'] += 1
        
        # Install blocking flows on all switches
        for dp in self.datapaths.values():
            parser = dp.ofproto_parser
            ofp = dp.ofproto
            
            # Block ALL traffic FROM the attacker (any protocol, any destination)
            match = parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_IP,
                ipv4_src=ip
            )
            # Empty actions = drop packet, high priority to override other flows
            self.add_flow(dp, 1000, match, [], hard_timeout=duration)
            
            # Delete any existing flows that might be forwarding attacker traffic
            mod = parser.OFPFlowMod(
                datapath=dp,
                command=ofp.OFPFC_DELETE,
                out_port=ofp.OFPP_ANY,
                out_group=ofp.OFPG_ANY,
                match=match
            )
            dp.send_msg(mod)
            
            # Re-add the blocking rule to ensure it's active
            self.add_flow(dp, 1000, match, [], hard_timeout=duration)
        
        self.logger.warning(
            f"{Colors.RED}🚫 BLOCKED:{Colors.END} "
            f"{Colors.BOLD}{ip}{Colors.END} "
            f"(Reason: {', '.join(attack_types)}) "
            f"for {duration}s"
        )
        
        # Schedule unblock
        hub.spawn_after(duration, self._unblock_ip, ip)

    def _unblock_ip(self, ip):
        """Remove IP from blocked list after timeout"""
        if ip in self.blocked_ips:
            del self.blocked_ips[ip]
            
            # Remove blocking flows from all switches
            for dp in self.datapaths.values():
                parser = dp.ofproto_parser
                ofp = dp.ofproto
                
                match = parser.OFPMatch(
                    eth_type=ether_types.ETH_TYPE_IP,
                    ipv4_src=ip
                )
                
                mod = parser.OFPFlowMod(
                    datapath=dp,
                    command=ofp.OFPFC_DELETE,
                    out_port=ofp.OFPP_ANY,
                    out_group=ofp.OFPG_ANY,
                    match=match
                )
                dp.send_msg(mod)
            
            self.logger.info(f"{Colors.GREEN}✓ UNBLOCKED:{Colors.END} {ip}")

    def _periodic_stats(self):
        """Display periodic statistics"""
        while True:
            hub.sleep(30)
            
            uptime = time.time() - self.stats['start_time']
            
            stats_display = f"""
{Colors.CYAN}{'='*70}
📈 SYSTEM STATISTICS
{'='*70}{Colors.END}

{Colors.YELLOW}Uptime:{Colors.END}                {int(uptime)}s ({int(uptime/60)}m {int(uptime%60)}s)
{Colors.YELLOW}Attacks Detected:{Colors.END}     {self.stats['attacks_detected']}
{Colors.YELLOW}IPs Blocked:{Colors.END}          {self.stats['ips_blocked']}
{Colors.YELLOW}Packets Dropped:{Colors.END}      {self.stats['packets_dropped']}
{Colors.YELLOW}Legitimate Flows:{Colors.END}     {self.stats['legitimate_flows']}

{Colors.YELLOW}Attacks by Type:{Colors.END}
  • SYN Floods:      {self.stats['attacks_by_type']['syn_flood']}
  • UDP Floods:      {self.stats['attacks_by_type']['udp_flood']}
  • ICMP Floods:     {self.stats['attacks_by_type']['icmp_flood']}
  • Port Scans:      {self.stats['attacks_by_type']['port_scan']}
  • Generic:         {self.stats['attacks_by_type']['generic']}

{Colors.YELLOW}Currently Blocked:{Colors.END} {len(self.blocked_ips)} IPs
"""
            if self.blocked_ips:
                for ip, info in list(self.blocked_ips.items())[:5]:
                    stats_display += f"  • {ip:15s} - {info['reason']} (blocked at {info['time']})\n"
            
            stats_display += f"{Colors.CYAN}{'='*70}{Colors.END}\n"
            self.logger.info(stats_display)
