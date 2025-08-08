#!/usr/bin/env python3
"""
Advanced Network Scanner
Discovers devices on local network, scans ports, and provides detailed network analysis.
"""

import argparse
import socket
import threading
import subprocess
import ipaddress
import json
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Tuple, Optional
import sys
import platform

class NetworkScanner:
    def __init__(self, timeout: float = 1.0, max_threads: int = 100):
        self.timeout = timeout
        self.max_threads = max_threads
        self.common_ports = [
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 993, 995,
            1723, 3306, 3389, 5432, 5900, 8080, 8443, 8888, 9090
        ]
        self.service_names = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
            80: "HTTP", 110: "POP3", 111: "RPC", 135: "RPC", 139: "NetBIOS",
            143: "IMAP", 443: "HTTPS", 993: "IMAPS", 995: "POP3S",
            1723: "PPTP", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
            5900: "VNC", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 8888: "HTTP-Alt",
            9090: "HTTP-Alt"
        }
        
    def get_local_networks(self) -> List[str]:
        """Get all local network ranges."""
        networks = []
        
        try:
            # Get network interfaces
            if platform.system() == "Windows":
                result = subprocess.run(["ipconfig"], capture_output=True, text=True)
                lines = result.stdout.split('\n')
                
                for line in lines:
                    if "IPv4 Address" in line or "IP Address" in line:
                        ip = line.split(':')[-1].strip()
                        if ip and not ip.startswith("127."):
                            try:
                                network = ipaddress.IPv4Network(f"{ip}/24", strict=False)
                                networks.append(str(network))
                            except:
                                pass
            else:
                # Linux/macOS
                result = subprocess.run(["ip", "route"], capture_output=True, text=True)
                lines = result.stdout.split('\n')
                
                for line in lines:
                    if "src" in line and "/" in line:
                        parts = line.split()
                        for part in parts:
                            if "/" in part and not part.startswith("127."):
                                try:
                                    network = ipaddress.IPv4Network(part, strict=False)
                                    networks.append(str(network))
                                except:
                                    pass
                                    
        except Exception as e:
            print(f"Warning: Could not auto-detect networks: {e}")
            # Fallback to common private networks
            networks = ["192.168.1.0/24", "192.168.0.0/24", "10.0.0.0/24"]
            
        return list(set(networks))  # Remove duplicates
    
    def ping_host(self, ip: str) -> bool:
        """Check if host is alive using ping."""
        try:
            if platform.system() == "Windows":
                cmd = ["ping", "-n", "1", "-w", "1000", ip]
            else:
                cmd = ["ping", "-c", "1", "-W", "1", ip]
                
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
            return result.returncode == 0
        except:
            return False
    
    def scan_port(self, ip: str, port: int) -> bool:
        """Check if a specific port is open."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((ip, port))
            sock.close()
            return result == 0
        except:
            return False
    
    def get_hostname(self, ip: str) -> Optional[str]:
        """Try to resolve hostname for IP."""
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except:
            return None
    
    def get_mac_address(self, ip: str) -> Optional[str]:
        """Try to get MAC address for IP (Windows only)."""
        try:
            if platform.system() == "Windows":
                result = subprocess.run(["arp", "-a", ip], capture_output=True, text=True)
                lines = result.stdout.split('\n')
                for line in lines:
                    if ip in line:
                        parts = line.split()
                        if len(parts) >= 2:
                            mac = parts[1]
                            if "-" in mac and len(mac) == 17:
                                return mac
        except:
            pass
        return None
    
    def scan_host_ports(self, ip: str, ports: List[int]) -> List[Dict]:
        """Scan multiple ports on a host."""
        open_ports = []
        
        with ThreadPoolExecutor(max_workers=min(50, len(ports))) as executor:
            future_to_port = {executor.submit(self.scan_port, ip, port): port for port in ports}
            
            for future in as_completed(future_to_port):
                port = future_to_port[future]
                try:
                    if future.result():
                        service = self.service_names.get(port, "Unknown")
                        open_ports.append({
                            "port": port,
                            "service": service,
                            "state": "open"
                        })
                except:
                    pass
                    
        return sorted(open_ports, key=lambda x: x["port"])
    
    def discover_hosts(self, network: str, ping_only: bool = False) -> List[Dict]:
        """Discover active hosts in network."""
        try:
            net = ipaddress.IPv4Network(network, strict=False)
        except ValueError:
            raise ValueError(f"Invalid network: {network}")
            
        hosts = []
        total_hosts = net.num_addresses
        
        print(f"🔍 Scanning network {network} ({total_hosts} addresses)...")
        
        def scan_host(ip_str):
            if self.ping_host(ip_str):
                host_info = {
                    "ip": ip_str,
                    "status": "up",
                    "hostname": self.get_hostname(ip_str),
                    "mac": self.get_mac_address(ip_str),
                    "ports": []
                }
                
                if not ping_only:
                    # Scan common ports
                    open_ports = self.scan_host_ports(ip_str, self.common_ports)
                    host_info["ports"] = open_ports
                    
                return host_info
            return None
        
        # Use threading for faster scanning
        with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            futures = [executor.submit(scan_host, str(ip)) for ip in net.hosts()]
            
            completed = 0
            for future in as_completed(futures):
                completed += 1
                if completed % 10 == 0 or completed == len(futures):
                    progress = (completed / len(futures)) * 100
                    print(f"\r⏳ Progress: {progress:.1f}% ({completed}/{len(futures)})", end="", flush=True)
                    
                try:
                    result = future.result()
                    if result:
                        hosts.append(result)
                except:
                    pass
                    
        print()  # New line after progress
        return sorted(hosts, key=lambda x: ipaddress.IPv4Address(x["ip"]))
    
    def port_scan(self, target: str, ports: List[int]) -> Dict:
        """Perform detailed port scan on specific target."""
        print(f"🎯 Scanning {target} for {len(ports)} ports...")
        
        # Check if target is alive
        if not self.ping_host(target):
            return {
                "target": target,
                "status": "down",
                "hostname": None,
                "ports": []
            }
            
        hostname = self.get_hostname(target)
        open_ports = self.scan_host_ports(target, ports)
        
        return {
            "target": target,
            "status": "up",
            "hostname": hostname,
            "ports": open_ports
        }
    
    def service_detection(self, ip: str, port: int) -> Dict:
        """Try to detect service version and details."""
        service_info = {
            "port": port,
            "service": self.service_names.get(port, "Unknown"),
            "version": None,
            "banner": None
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            sock.connect((ip, port))
            
            # Try to grab banner
            if port in [21, 22, 23, 25, 110, 143]:  # Services that send banners
                banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                service_info["banner"] = banner
                
            # Send HTTP request for web services
            elif port in [80, 443, 8080, 8443, 8888]:
                request = b"HEAD / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\n\r\n"
                sock.send(request)
                response = sock.recv(1024).decode('utf-8', errors='ignore')
                if "Server:" in response:
                    for line in response.split('\n'):
                        if line.startswith('Server:'):
                            service_info["version"] = line.split(':', 1)[1].strip()
                            break
                            
            sock.close()
        except:
            pass
            
        return service_info
    
    def network_info(self) -> Dict:
        """Get detailed network information."""
        info = {
            "hostname": socket.gethostname(),
            "platform": platform.system(),
            "interfaces": [],
            "dns_servers": [],
            "default_gateway": None
        }
        
        try:
            # Get network interfaces
            if platform.system() == "Windows":
                result = subprocess.run(["ipconfig", "/all"], capture_output=True, text=True)
                # Parse ipconfig output (simplified)
                lines = result.stdout.split('\n')
                current_interface = None
                
                for line in lines:
                    line = line.strip()
                    if "adapter" in line.lower() and ":" in line:
                        current_interface = {
                            "name": line.split(":")[0].strip(),
                            "ip": None,
                            "mac": None
                        }
                    elif current_interface and "IPv4 Address" in line:
                        ip = line.split(":")[-1].strip().rstrip("(Preferred)")
                        current_interface["ip"] = ip
                    elif current_interface and "Physical Address" in line:
                        mac = line.split(":")[-1].strip()
                        current_interface["mac"] = mac
                        if current_interface["ip"]:
                            info["interfaces"].append(current_interface)
                        current_interface = None
            
            # Get default gateway
            if platform.system() == "Windows":
                result = subprocess.run(["route", "print", "0.0.0.0"], capture_output=True, text=True)
                lines = result.stdout.split('\n')
                for line in lines:
                    if "0.0.0.0" in line and "0.0.0.0" in line:
                        parts = line.split()
                        if len(parts) >= 3:
                            info["default_gateway"] = parts[2]
                            break
                            
        except Exception as e:
            print(f"Warning: Could not get network info: {e}")
            
        return info

def main():
    parser = argparse.ArgumentParser(
        description="Advanced Network Scanner - Discover devices and scan ports",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python network_scanner.py --discover                    # Auto-discover and scan local networks
  python network_scanner.py --network 192.168.1.0/24     # Scan specific network
  python network_scanner.py --target 192.168.1.1 --ports 1-1000  # Port scan target
  python network_scanner.py --ping-sweep 10.0.0.0/24     # Quick ping sweep
  python network_scanner.py --service-detect 192.168.1.1 80  # Detect service on port
  python network_scanner.py --network-info               # Show network information
        """
    )
    
    # Discovery options
    parser.add_argument("--discover", action="store_true",
                       help="Auto-discover and scan local networks")
    parser.add_argument("--network", type=str,
                       help="Scan specific network (e.g., 192.168.1.0/24)")
    parser.add_argument("--ping-sweep", type=str,
                       help="Perform ping sweep only (no port scanning)")
    
    # Port scanning options
    parser.add_argument("--target", type=str,
                       help="Target IP address for port scanning")
    parser.add_argument("--ports", type=str, default="common",
                       help="Ports to scan: 'common', 'all', '1-1000', or '80,443,22'")
    
    # Service detection
    parser.add_argument("--service-detect", nargs=2, metavar=("IP", "PORT"),
                       help="Detect service on specific IP and port")
    
    # Network information
    parser.add_argument("--network-info", action="store_true",
                       help="Show detailed network information")
    
    # General options
    parser.add_argument("--timeout", type=float, default=1.0,
                       help="Connection timeout in seconds (default: 1.0)")
    parser.add_argument("--threads", type=int, default=100,
                       help="Maximum number of threads (default: 100)")
    parser.add_argument("--save", type=str,
                       help="Save results to JSON file")
    parser.add_argument("--quiet", action="store_true",
                       help="Minimal output")
    
    args = parser.parse_args()
    
    scanner = NetworkScanner(timeout=args.timeout, max_threads=args.threads)
    results = {}
    
    try:
        # Show network information
        if args.network_info:
            if not args.quiet:
                print("🌐 NETWORK INFORMATION")
                print("=" * 50)
            
            info = scanner.network_info()
            results["network_info"] = info
            
            if not args.quiet:
                print(f"Hostname: {info['hostname']}")
                print(f"Platform: {info['platform']}")
                if info['default_gateway']:
                    print(f"Default Gateway: {info['default_gateway']}")
                print("\nNetwork Interfaces:")
                for iface in info['interfaces']:
                    print(f"  {iface['name']}")
                    if iface['ip']:
                        print(f"    IP: {iface['ip']}")
                    if iface['mac']:
                        print(f"    MAC: {iface['mac']}")
                print()
        
        # Service detection
        if args.service_detect:
            ip, port = args.service_detect
            port = int(port)
            
            if not args.quiet:
                print(f"🔍 SERVICE DETECTION: {ip}:{port}")
                print("=" * 50)
            
            service_info = scanner.service_detection(ip, port)
            results["service_detection"] = service_info
            
            if not args.quiet:
                print(f"Port: {service_info['port']}")
                print(f"Service: {service_info['service']}")
                if service_info['version']:
                    print(f"Version: {service_info['version']}")
                if service_info['banner']:
                    print(f"Banner: {service_info['banner']}")
                print()
        
        # Parse ports
        ports_to_scan = []
        if args.ports == "common":
            ports_to_scan = scanner.common_ports
        elif args.ports == "all":
            ports_to_scan = list(range(1, 65536))
        elif "-" in args.ports:
            start, end = map(int, args.ports.split("-"))
            ports_to_scan = list(range(start, end + 1))
        elif "," in args.ports:
            ports_to_scan = [int(p.strip()) for p in args.ports.split(",")]
        else:
            try:
                ports_to_scan = [int(args.ports)]
            except:
                ports_to_scan = scanner.common_ports
        
        # Target port scan
        if args.target:
            if not args.quiet:
                print(f"🎯 PORT SCAN: {args.target}")
                print("=" * 50)
            
            scan_result = scanner.port_scan(args.target, ports_to_scan)
            results["port_scan"] = scan_result
            
            if not args.quiet:
                print(f"Target: {scan_result['target']}")
                print(f"Status: {scan_result['status']}")
                if scan_result['hostname']:
                    print(f"Hostname: {scan_result['hostname']}")
                
                if scan_result['ports']:
                    print(f"\nOpen Ports ({len(scan_result['ports'])}):"))
                    for port_info in scan_result['ports']:
                        print(f"  {port_info['port']}/tcp - {port_info['service']}")
                else:
                    print("\nNo open ports found.")
                print()
        
        # Network discovery
        networks_to_scan = []
        if args.discover:
            networks_to_scan = scanner.get_local_networks()
        elif args.network:
            networks_to_scan = [args.network]
        elif args.ping_sweep:
            networks_to_scan = [args.ping_sweep]
        
        if networks_to_scan:
            all_hosts = []
            
            for network in networks_to_scan:
                if not args.quiet:
                    print(f"🌐 NETWORK DISCOVERY: {network}")
                    print("=" * 50)
                
                ping_only = bool(args.ping_sweep)
                hosts = scanner.discover_hosts(network, ping_only)
                all_hosts.extend(hosts)
                
                if not args.quiet:
                    print(f"\n📊 Found {len(hosts)} active hosts:")
                    print()
                    
                    for host in hosts:
                        print(f"🖥️  {host['ip']}")
                        if host['hostname']:
                            print(f"    Hostname: {host['hostname']}")
                        if host['mac']:
                            print(f"    MAC: {host['mac']}")
                        
                        if host['ports']:
                            print(f"    Open Ports: {', '.join([str(p['port']) for p in host['ports']])}")
                            for port_info in host['ports']:
                                print(f"      {port_info['port']}/tcp - {port_info['service']}")
                        print()
            
            results["discovered_hosts"] = all_hosts
            
            if not args.quiet and all_hosts:
                total_ports = sum(len(host['ports']) for host in all_hosts)
                print(f"\n📈 SUMMARY")
                print("=" * 50)
                print(f"Networks scanned: {len(networks_to_scan)}")
                print(f"Active hosts: {len(all_hosts)}")
                print(f"Total open ports: {total_ports}")
        
        # Save results
        if args.save:
            with open(args.save, 'w') as f:
                json.dump(results, f, indent=2)
            if not args.quiet:
                print(f"\n💾 Results saved to {args.save}")
                
    except KeyboardInterrupt:
        print("\n⚠️  Scan interrupted by user")
        return 1
    except Exception as e:
        print(f"❌ Error: {e}")
        return 1
        
    return 0

if __name__ == "__main__":
    exit(main())