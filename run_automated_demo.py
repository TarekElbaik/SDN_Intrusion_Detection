#!/usr/bin/env python3
"""
run_automated_demo.py - Fully Automated SDN IDS/IPS Demo

Opens controller in separate terminal and runs all attacks automatically.
"""

import sys
import time
import subprocess
import signal
import os
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.topo import Topo
from mininet.link import TCLink
from mininet.log import setLogLevel, info, error
from mininet.cli import CLI

# ANSI Colors
class Colors:
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BLUE = '\033[94m'
    BOLD = '\033[1m'
    END = '\033[0m'


class SimpleLinearTopo(Topo):
    """Simple linear topology for demo"""
    def build(self):
        # Switches
        s1 = self.addSwitch('s1')
        s2 = self.addSwitch('s2')
        s3 = self.addSwitch('s3')
        
        # Links between switches
        self.addLink(s1, s2, cls=TCLink, bw=100)
        self.addLink(s2, s3, cls=TCLink, bw=100)
        
        # Hosts
        attacker1 = self.addHost('attacker1', ip='10.0.0.1/24', mac='00:00:00:00:00:01')
        attacker2 = self.addHost('attacker2', ip='10.0.0.2/24', mac='00:00:00:00:00:02')
        attacker3 = self.addHost('attacker3', ip='10.0.0.3/24', mac='00:00:00:00:00:03')
        attacker4 = self.addHost('attacker4', ip='10.0.0.4/24', mac='00:00:00:00:00:04')
        victim1 = self.addHost('victim1', ip='10.0.0.10/24', mac='00:00:00:00:00:05')
        victim2 = self.addHost('victim2', ip='10.0.0.20/24', mac='00:00:00:00:00:99')
        
        # Attach hosts to switches
        self.addLink(attacker1, s1)
        self.addLink(attacker2, s1)
        self.addLink(attacker3, s2)
        self.addLink(attacker4, s2)
        self.addLink(victim1, s3)
        self.addLink(victim2, s3)


def print_banner():
    """Print demo banner"""
    banner = f"""
{Colors.CYAN}╔══════════════════════════════════════════════════════════════════════╗
║                                                                      ║
║     {Colors.BOLD}🛡️  SDN INTRUSION DETECTION & PREVENTION DEMO  🛡️{Colors.END}{Colors.CYAN}      ║
║                     AUTOMATED EXECUTION                              ║
║                                                                      ║
║  {Colors.GREEN}✓{Colors.CYAN} Live Controller Monitoring in Separate Window                 ║
║  {Colors.GREEN}✓{Colors.CYAN} Automatic Attack Sequence Execution                           ║
║  {Colors.GREEN}✓{Colors.CYAN} Real-time Detection & Blocking Verification                   ║
║                                                                      ║
╚══════════════════════════════════════════════════════════════════════╝{Colors.END}
"""
    print(banner)


def print_step(step, text):
    """Print step header"""
    print(f"\n{Colors.BLUE}{Colors.BOLD}[STEP {step}]{Colors.END} {text}")
    print(f"{Colors.BLUE}{'━'*70}{Colors.END}")


def print_attack(num, name, attacker, target):
    """Print attack header"""
    print(f"\n{Colors.YELLOW}{'═'*70}")
    print(f"ATTACK {num}/4: {name}")
    print(f"{'═'*70}{Colors.END}")
    print(f"{Colors.CYAN}Attacker: {attacker} → Target: {target}{Colors.END}")
    print(f"{Colors.YELLOW}Watch the controller terminal for detection!{Colors.END}\n")


def run_demo():
    """Main demo function"""
    
    print_banner()
    
    # Configuration
    controller_script = "controllers/sdn_controller_final.py"
    attack_script = "attacks/attack_tools.py"
    controller_process = None
    
    try:
        # Step 1: Check dependencies
        print_step(1, "Checking Dependencies")
        
        # Check if files exist
        if not os.path.exists(controller_script):
            error(f"Controller script not found: {controller_script}\n")
            return
        
        if not os.path.exists(attack_script):
            error(f"Attack script not found: {attack_script}\n")
            return
        
        info(f"{Colors.GREEN}✓{Colors.END} All files found\n")
        
        # Step 2: Start controller in new terminal
        print_step(2, "Starting Ryu Controller")
        info(f"{Colors.CYAN}Opening controller in new xterm window...{Colors.END}\n")
        info(f"{Colors.YELLOW}IMPORTANT: Watch the xterm window for live attack detection!{Colors.END}\n")
        
        # Open controller in xterm
        controller_process = subprocess.Popen([
            'xterm',
            '-T', 'SDN Controller - Live Detection',
            '-geometry', '140x45+0+0',
            '-fa', 'Monospace',
            '-fs', '10',
            '-hold',
            '-e',
            f'ryu-manager {controller_script} '
        ])
        
        info(f"{Colors.GREEN}✓{Colors.END} Controller started in separate window (PID: {controller_process.pid})\n")
        info(f"{Colors.CYAN}Waiting 5 seconds for controller to initialize...{Colors.END}\n")
        time.sleep(5)
        
        # Step 3: Create network topology
        print_step(3, "Creating Network Topology")
        
        setLogLevel('info')
        topo = SimpleLinearTopo()
        c0 = RemoteController('c0', ip='127.0.0.1', port=6633)
        
        net = Mininet(topo=topo, switch=OVSSwitch, controller=None,
                      autoSetMacs=True, link=TCLink)
        net.addController(c0)
        net.start()
        
        info(f"{Colors.GREEN}✓{Colors.END} Network started successfully\n")
        info(f"{Colors.CYAN}Topology: 6 hosts (attacker1-4, victim1 , victim2) across 3 switches{Colors.END}\n")
        
        # Wait for network to stabilize
        info(f"{Colors.CYAN}Waiting 3 seconds for network convergence...{Colors.END}\n")
        time.sleep(3)
        
        # Step 4: Test initial connectivity
        print_step(4, "Testing Initial Connectivity")
        info("\nRunning pingall (may take a moment)...\n")
        
        result = net.pingAll()
        if result == 0:
            info(f"{Colors.GREEN}✓{Colors.END} All hosts can communicate (0% packet loss)\n")
        else:
            info(f"{Colors.YELLOW}⚠{Colors.END} Initial connectivity: {result:.1f}% packet loss\n")
            info(f"{Colors.CYAN}Running pingall again to establish paths...{Colors.END}\n")
            time.sleep(2)
            result = net.pingAll()
            if result < 10:
                info(f"{Colors.GREEN}✓{Colors.END} Connectivity established ({result:.1f}% loss)\n")
        
        time.sleep(2)
        
        # Step 5: Run attacks
        print_step(5, "Executing Attack Sequence")
        info(f"{Colors.YELLOW}Watch the controller terminal window for real-time detection!{Colors.END}\n")
        time.sleep(2)
        
        # Get host objects
        victim1 = net.get('victim1')
        victim2 = net.get('victim2')
        attacker1 = net.get('attacker1')
        attacker2 = net.get('attacker2')
        attacker3 = net.get('attacker3')
        attacker4 = net.get('attacker4')
        
        # Attack 1: ICMP Flood
        print_attack(1, "ICMP FLOOD", "10.0.0.1 (attacker1)", "10.0.0.10 (victim1)")
        result = attacker1.cmd(f'python3 {attack_script} icmp 10.0.0.10')
        print(result)
        info(f"{Colors.GREEN}✓{Colors.END} ICMP flood completed\n")
        time.sleep(3)
        
        # Attack 2: UDP Flood
        print_attack(2, "UDP FLOOD", "10.0.0.2 (attacker2)", "10.0.0.10 (victim1)")
        result = attacker2.cmd(f'python3 {attack_script} udp 10.0.0.10')
        print(result)
        info(f"{Colors.GREEN}✓{Colors.END} UDP flood completed\n")
        time.sleep(3)
        
        # Attack 3: TCP SYN Flood
        print_attack(3, "TCP SYN FLOOD", "10.0.0.3 (attacker3)", "10.0.0.20 (victim2)")
        result = attacker3.cmd(f'python3 {attack_script} syn 10.0.0.20')
        print(result)
        info(f"{Colors.GREEN}✓{Colors.END} TCP SYN flood completed\n")
        time.sleep(3)
        
        # Attack 4: Port Scan
        print_attack(4, "PORT SCAN", "10.0.0.4 (attacker4)", "10.0.0.20 (victim2)")
        result = attacker4.cmd(f'python3 {attack_script} scan 10.0.0.20')
        print(result)
        info(f"{Colors.GREEN}✓{Colors.END} Port scan completed\n")
        time.sleep(3)
        
        # Step 6: Verification
        print_step(6, "Verifying Attack Detection")
        info(f"\n{Colors.CYAN}Testing if attackers are blocked...{Colors.END}\n")
        
        # Test if attacker1 is blocked
        info(f"Testing: attacker1 (10.0.0.1) → victim1 (10.0.0.10)\n")
        result = attacker1.cmd('ping -c 2 -W 1 10.0.0.10')
        if '0 received' in result or '100% packet loss' in result:
            info(f"{Colors.GREEN}✓{Colors.END} Attacker1 10.0.0.1 is BLOCKED\n")
        else:
            info(f"{Colors.YELLOW}⚠{Colors.END} Attacker may not be fully blocked yet\n")
        
        time.sleep(1)
        
        # Test if attacker2 is blocked
        info(f"Testing: attacker2 (10.0.0.2) → victim1 (10.0.0.10)\n")
        result = attacker2.cmd('ping -c 2 -W 1 10.0.0.10')
        if '0 received' in result or '100% packet loss' in result:
            info(f"{Colors.GREEN}✓{Colors.END} Attacker2 10.0.0.2 is BLOCKED\n")
        else:
            info(f"{Colors.YELLOW}⚠{Colors.END} Attacker may not be fully blocked yet\n")
        
        time.sleep(1)
        
        # Test if attacker3 is blocked
        info(f"Testing: attacker3 (10.0.0.3) → victim2 (10.0.0.20)\n")
        result = attacker3.cmd('ping -c 2 -W 1 10.0.0.20')
        if '0 received' in result or '100% packet loss' in result:
            info(f"{Colors.GREEN}✓{Colors.END} Attacker3 10.0.0.3 is BLOCKED\n")
        else:
            info(f"{Colors.YELLOW}⚠{Colors.END} Attacker may not be fully blocked yet\n")
        
        time.sleep(1)
        
        # Test if attacker4 is blocked
        info(f"Testing: attacker4 (10.0.0.4) → victim2 (10.0.0.20)\n")
        result = attacker4.cmd('ping -c 2 -W 1 10.0.0.20')
        if '0 received' in result or '100% packet loss' in result:
            info(f"{Colors.GREEN}✓{Colors.END} Attacker4 10.0.0.4 is BLOCKED\n")
        else:
            info(f"{Colors.YELLOW}⚠{Colors.END} Attacker may not be fully blocked yet\n")
        
        time.sleep(1)
        
        # Test if victims can still communicate
        info(f"Testing: victim1 (10.0.0.10) → victim2 (10.0.0.20)\n")
       
        result = victim1.cmd('ping -c 2 -W 1 10.0.0.20')
        if '0% packet loss' in result or '2 received' in result:
            info(f"{Colors.GREEN}✓{Colors.END} Legitimate hosts can still communicate\n")
        else:
            info(f"{Colors.YELLOW}⚠{Colors.END} Some connectivity issues\n")
        
        # Test if victims can still communicate
        info(f"Testing: victim2 (10.0.0.20) → victim1 (10.0.0.10)\n")
       
        result = victim2.cmd('ping -c 2 -W 1 10.0.0.10')
        if '0% packet loss' in result or '2 received' in result:
            info(f"{Colors.GREEN}✓{Colors.END} Legitimate hosts can still communicate\n")
        else:
            info(f"{Colors.YELLOW}⚠{Colors.END} Some connectivity issues\n")
        
        
        # Step 7: Summary
        print_step(7, "Demo Summary")
        
        summary = f"""
{Colors.CYAN}╔══════════════════════════════════════════════════════════════════════╗
║                          DEMO RESULTS                                ║
╠══════════════════════════════════════════════════════════════════════╣
║{Colors.END}  ✓ Network topology created and tested                            {Colors.CYAN}║
║{Colors.END}  ✓ 4 attack types executed successfully:                          {Colors.CYAN}║
║{Colors.END}    • ICMP Flood (attacker1 → victim1)                                   {Colors.CYAN}║
║{Colors.END}    • UDP Flood (attacker2 → victim1)                                          {Colors.CYAN}║
║{Colors.END}    • TCP SYN Flood (attacker3 → victim2)                                      {Colors.CYAN}║
║{Colors.END}    • Port Scan (attacker4 → victim2)                                          {Colors.CYAN}║
║{Colors.END}  ✓ Controller monitored and detected attacks in real-time         {Colors.CYAN}║
║{Colors.END}                                                                    {Colors.CYAN}║
║{Colors.END}  {Colors.YELLOW}Check the controller terminal for detailed statistics!{Colors.END}         {Colors.CYAN}║
╚══════════════════════════════════════════════════════════════════════╝{Colors.END}
"""
        print(summary)
        
        # Optional: Drop into CLI
        info(f"\n{Colors.YELLOW}Options:{Colors.END}\n")
        info(f"  1. Press Enter to open Mininet CLI for manual testing\n")
        info(f"  2. Type 'skip' and Enter to exit immediately\n\n")
        
        choice = input(f"{Colors.CYAN}Your choice: {Colors.END}")
        
        if choice.lower() != 'skip':
            info(f"\n{Colors.GREEN}Opening Mininet CLI...{Colors.END}\n")
            info(f"{Colors.YELLOW}Available commands:{Colors.END}\n")
            info(f"  pingall              - Test connectivity\n")
            info(f"  victim1 ping victim2           - Ping between hosts\n")
            info(f"  attacker1 ping 10.0.0.1  - Test if attacker is blocked\n")
            info(f"  exit                 - Close demo\n\n")
            CLI(net)
        
        # Cleanup
        net.stop()
        info(f"\n{Colors.GREEN}✓{Colors.END} Network stopped\n")
        
    except KeyboardInterrupt:
        info(f"\n\n{Colors.YELLOW}Demo interrupted by user{Colors.END}\n")
    
    except Exception as e:
        error(f"\n{Colors.RED}Error: {e}{Colors.END}\n")
    
    finally:
        # Cleanup
        info(f"\n{Colors.CYAN}Cleaning up...{Colors.END}\n")
        
        # Stop controller
        if controller_process and controller_process.poll() is None:
            info(f"Stopping controller...\n")
            controller_process.terminate()
            time.sleep(1)
            if controller_process.poll() is None:
                controller_process.kill()
        
        # Clean Mininet
        info(f"Cleaning Mininet...\n")
        subprocess.run(['mn', '-c'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        
        info(f"{Colors.GREEN}✓{Colors.END} Cleanup complete\n")
        info(f"\n{Colors.BOLD}Thank you for watching the demo!{Colors.END}\n")


if __name__ == '__main__':
    # Check if running as root
    if os.geteuid() != 0:
        print(f"{Colors.RED}Error: This script must be run with sudo{Colors.END}")
        print(f"Usage: sudo python3 run_automated_demo.py")
        sys.exit(1)
    
    run_demo()
