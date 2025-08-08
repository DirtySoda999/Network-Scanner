# Advanced Network Scanner

## What It Is
A powerful network discovery and port scanning tool that can map your local network, discover active devices, scan for open ports, and detect running services. Perfect for network administrators, security professionals, and anyone who needs to understand their network topology.

## What It Can Do
* **Network Discovery**: Automatically find all devices on your local network
* **Port Scanning**: Scan for open ports on specific targets or entire networks
* **Service Detection**: Identify services running on open ports with version detection
* **Host Discovery**: Ping sweep to quickly find active hosts
* **Network Information**: Display detailed network interface and routing information
* **MAC Address Resolution**: Attempt to resolve MAC addresses for discovered devices
* **Hostname Resolution**: Resolve hostnames for IP addresses
* **Multi-threaded Scanning**: Fast scanning using concurrent threads
* **Flexible Port Ranges**: Scan common ports, all ports, or custom ranges
* **JSON Export**: Save scan results for analysis or reporting

## How To Use

### Quick Network Discovery
```bash
# Auto-discover and scan local networks
python network_scanner.py --discover

# Scan specific network
python network_scanner.py --network 192.168.1.0/24

# Quick ping sweep (no port scanning)
python network_scanner.py --ping-sweep 192.168.1.0/24
```

### Port Scanning
```bash
# Scan common ports on target
python network_scanner.py --target 192.168.1.1

# Scan specific port range
python network_scanner.py --target 192.168.1.1 --ports 1-1000

# Scan specific ports
python network_scanner.py --target 192.168.1.1 --ports 22,80,443,3389

# Scan all ports (1-65535)
python network_scanner.py --target 192.168.1.1 --ports all
```

### Service Detection
```bash
# Detect service on specific port
python network_scanner.py --service-detect 192.168.1.1 80

# Get network information
python network_scanner.py --network-info
```

### Advanced Options
```bash
# Fast scanning with more threads
python network_scanner.py --discover --threads 200 --timeout 0.5

# Save results to file
python network_scanner.py --network 192.168.1.0/24 --save network_scan.json

# Quiet mode (minimal output)
python network_scanner.py --discover --quiet --save results.json
```

## Requirements
* Python 3.6+
* No additional dependencies (uses only standard library)
* Administrative privileges recommended for some features

## Example Output

### Network Discovery
```
🌐 NETWORK DISCOVERY: 192.168.1.0/24
==================================================
🔍 Scanning network 192.168.1.0/24 (254 addresses)...
⏳ Progress: 100.0% (254/254)

📊 Found 8 active hosts:

🖥️  192.168.1.1
    Hostname: router.local
    MAC: aa-bb-cc-dd-ee-ff
    Open Ports: 22, 80, 443
      22/tcp - SSH
      80/tcp - HTTP
      443/tcp - HTTPS

🖥️  192.168.1.100
    Hostname: desktop-pc
    MAC: 11-22-33-44-55-66
    Open Ports: 135, 445, 3389
      135/tcp - RPC
      445/tcp - SMB
      3389/tcp - RDP

📈 SUMMARY
==================================================
Networks scanned: 1
Active hosts: 8
Total open ports: 24
```

### Port Scan Results
```
🎯 PORT SCAN: 192.168.1.1
==================================================
🎯 Scanning 192.168.1.1 for 23 ports...
Target: 192.168.1.1
Status: up
Hostname: router.local

Open Ports (3):
  22/tcp - SSH
  80/tcp - HTTP
  443/tcp - HTTPS
```

### Service Detection
```
🔍 SERVICE DETECTION: 192.168.1.1:80
==================================================
Port: 80
Service: HTTP
Version: nginx/1.18.0
Banner: HTTP/1.1 200 OK
```

## Features

### Network Discovery
* **Auto-detection**: Automatically finds your local network ranges
* **Multi-network**: Can scan multiple networks simultaneously
* **Host enumeration**: Discovers all active devices
* **MAC resolution**: Attempts to resolve MAC addresses (Windows)
* **Hostname resolution**: Resolves hostnames where possible

### Port Scanning
* **Flexible ranges**: Common ports, all ports, or custom ranges
* **Service identification**: Maps ports to known services
* **Multi-threaded**: Fast concurrent scanning
* **Timeout control**: Adjustable connection timeouts

### Service Detection
* **Banner grabbing**: Captures service banners
* **Version detection**: Identifies service versions
* **HTTP detection**: Special handling for web services
* **Protocol analysis**: Analyzes different protocols

### Performance
* **Multi-threading**: Up to 200 concurrent threads
* **Optimized timeouts**: Configurable for speed vs accuracy
* **Progress tracking**: Real-time progress indicators
* **Memory efficient**: Handles large network ranges

## Command Line Options

### Discovery Options
```
--discover              Auto-discover and scan local networks
--network NETWORK       Scan specific network (e.g., 192.168.1.0/24)
--ping-sweep NETWORK    Perform ping sweep only (no port scanning)
```

### Port Scanning Options
```
--target IP             Target IP address for port scanning
--ports PORTS           Ports to scan:
                        'common' - Common ports (default)
                        'all' - All ports (1-65535)
                        '1-1000' - Port range
                        '80,443,22' - Specific ports
```

### Service Detection
```
--service-detect IP PORT    Detect service on specific IP and port
```

### Network Information
```
--network-info          Show detailed network information
```

### General Options
```
--timeout SECONDS       Connection timeout (default: 1.0)
--threads NUMBER        Maximum threads (default: 100)
--save FILENAME         Save results to JSON file
--quiet                 Minimal output
```

## Use Cases

### Network Administration
* **Asset Discovery**: Find all devices on your network
* **Security Auditing**: Identify open ports and services
* **Network Mapping**: Create network topology maps
* **Troubleshooting**: Diagnose connectivity issues

### Security Testing
* **Reconnaissance**: Gather information about targets
* **Vulnerability Assessment**: Identify potential attack vectors
* **Service Enumeration**: Catalog running services
* **Network Monitoring**: Regular security scans

### IT Management
* **Inventory Management**: Track network devices
* **Compliance Checking**: Verify security policies
* **Change Detection**: Monitor network changes
* **Documentation**: Generate network reports

## JSON Output Format

When using `--save`, creates structured JSON with all scan data:

```json
{
  "discovered_hosts": [
    {
      "ip": "192.168.1.1",
      "status": "up",
      "hostname": "router.local",
      "mac": "aa-bb-cc-dd-ee-ff",
      "ports": [
        {
          "port": 22,
          "service": "SSH",
          "state": "open"
        }
      ]
    }
  ],
  "network_info": {
    "hostname": "my-computer",
    "platform": "Windows",
    "interfaces": [
      {
        "name": "Ethernet",
        "ip": "192.168.1.100",
        "mac": "11-22-33-44-55-66"
      }
    ]
  }
}
```

## Tips for Best Results

### Performance Optimization
* Use `--threads 200` for faster scanning on powerful machines
* Reduce `--timeout 0.5` for faster scans (may miss slow services)
* Use `--ping-sweep` for quick host discovery without port scanning
* Scan common ports first, then do detailed scans on interesting hosts

### Accuracy Improvements
* Increase timeout for slow networks: `--timeout 3.0`
* Run as administrator/root for better MAC address resolution
* Use smaller network ranges for more detailed scanning
* Combine multiple scan types for comprehensive results

### Security Considerations
* Only scan networks you own or have permission to scan
* Be aware that scanning may trigger security alerts
* Some firewalls may block or rate-limit scan attempts
* Consider scanning during maintenance windows

## Troubleshooting

### Common Issues
* **"Permission denied"**: Run as administrator for full functionality
* **"Network unreachable"**: Check network connectivity and routing
* **"No hosts found"**: Verify network range and firewall settings
* **"Slow scanning"**: Reduce threads or increase timeout

### Platform-Specific Notes
* **Windows**: MAC address resolution works best
* **Linux/macOS**: May need sudo for some network operations
* **Firewalls**: May block scanning or give false negatives
* **VPNs**: May affect local network discovery

### Performance Issues
* Large networks (>/24) can take significant time
* Reduce thread count if system becomes unresponsive
* Use ping sweep first to identify active ranges
* Consider scanning in smaller chunks

## Advanced Examples

### Comprehensive Network Audit
```bash
# Step 1: Get network info
python network_scanner.py --network-info --save network_info.json

# Step 2: Discover all hosts
python network_scanner.py --discover --save discovery.json

# Step 3: Detailed scan of interesting hosts
python network_scanner.py --target 192.168.1.1 --ports all --save detailed_scan.json

# Step 4: Service detection on key ports
python network_scanner.py --service-detect 192.168.1.1 80
```

### Security Assessment
```bash
# Quick security scan
python network_scanner.py --network 192.168.1.0/24 --ports 21,22,23,80,135,139,443,445,3389 --save security_scan.json

# Look for common vulnerable services
python network_scanner.py --discover --ports 21,23,135,139,445,1433,3306,3389,5432,5900
```

### Network Monitoring
```bash
# Regular monitoring script
python network_scanner.py --ping-sweep 192.168.1.0/24 --quiet --save "scan_$(date +%Y%m%d).json"
```

This tool provides enterprise-grade network scanning capabilities while remaining easy to use for both beginners and advanced users.