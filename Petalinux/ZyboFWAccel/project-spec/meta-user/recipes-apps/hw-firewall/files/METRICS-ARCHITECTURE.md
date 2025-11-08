# Firewall Performance Metrics Collection - Improved Architecture

## 🔧 **Architecture Changes Made**

### **Problem Identified:**
- Originally had 2 separate C files in one hw-firewall app recipe (confusing)
- No clear unified way to collect both hardware and software metrics
- sw-firewall-monitor.c didn't logically belong in hw-firewall recipe

### **Solution Implemented:**
- **Unified Single Binary**: All functionality now in `hw-firewall.c`
- **Mode-based Operation**: Same program handles both hardware and software monitoring
- **Consistent JSON API**: Both modes provide compatible JSON output

## 📦 **New Unified Command Structure**

### **Hardware Firewall Operations:**
```bash
# Hardware firewall with performance metrics
hw-firewall server                    # Start hardware firewall processing
hw-firewall server --api 8080        # Start with HTTP API for remote metrics
hw-firewall stats                     # Human-readable hardware stats
hw-firewall stats json               # JSON format for API consumption
hw-firewall --daemon --api           # Background daemon with API
```

### **Software Firewall Monitoring:**
```bash
# Software firewall monitoring (same binary, different mode)
hw-firewall sw-monitor stats         # Human-readable software firewall stats  
hw-firewall sw-monitor stats json    # JSON format for API consumption
```

### **HTTP API Endpoints:**
```bash
# Hardware firewall API (when started with --api)
curl http://192.168.58.62:8080/status    # Basic status
curl http://192.168.58.62:8080/metrics   # Full hardware performance metrics
curl http://192.168.58.62:8080/           # Web interface
```

## 🏗️ **Implementation Details**

### **Single Binary Architecture:**
- **hw-firewall.c**: Main program with integrated modes
- **Mode Detection**: Command line determines hardware vs software mode
- **Shared Functions**: Common utilities for JSON export, logging, etc.
- **No Hardware Init**: Software mode doesn't initialize UIO/hardware

### **Metrics Collection Methods:**

#### **Hardware Mode (`hw-firewall stats json`):**
```json
{
  "firewall_type": "hardware",
  "software_metrics": {
    "total_packets": 1234,
    "packets_passed": 987,
    "packets_dropped": 247,
    "packets_per_second": 456.78,
    "mbps_throughput": 12.34
  },
  "timing_metrics": {
    "avg_processing_time_us": 45.67,
    "min_processing_time_us": 12,
    "max_processing_time_us": 156
  },
  "hardware_counters": {
    "hw_packets_processed": 1234,
    "hw_packets_passed": 987,
    "hw_packets_dropped": 247
  }
}
```

#### **Software Mode (`hw-firewall sw-monitor stats json`):**
```json
{
  "firewall_type": "software",
  "iptables_metrics": {
    "total_packets": 5678,
    "packets_passed": 4321,
    "packets_dropped": 1357,
    "total_bytes": 987654321,
    "bytes_passed": 765432109,
    "bytes_dropped": 222222212
  },
  "interface_counters": {
    "rx_packets": 12345678,
    "rx_bytes": 987654321,
    "tx_packets": 87654321,
    "tx_bytes": 123456789
  }
}
```

## 🔄 **Laptop Coordinator Integration**

### **Updated Collection Method:**
```python
def collect_firewall_metrics(self, test_start_time, test_duration, firewall_mode='hardware'):
    if firewall_mode == 'hardware':
        # Try HTTP API first
        api_url = f"http://{self.zybo_config['ip']}:8080/metrics"
        # Fallback to SSH: "hw-firewall stats json"
        
    else:  # software mode
        # SSH: "hw-firewall sw-monitor stats json"
```

### **Benefits:**
- **Single Binary**: Only one program to manage and deploy
- **Consistent Interface**: Same JSON structure for both modes
- **HTTP API**: Hardware mode supports remote collection via HTTP
- **SSH Fallback**: Both modes work via SSH if API unavailable
- **Clear Separation**: Mode clearly specified in firewall_type field

## 🎯 **Usage Examples**

### **1. Hardware Firewall Performance Testing:**
```bash
# Start hardware firewall with API
hw-firewall server --api 8080

# From laptop coordinator (automatic)
coordinator.collect_firewall_metrics(start_time, duration, 'hardware')

# Manual testing
curl http://192.168.58.62:8080/metrics
```

### **2. Software Firewall Performance Testing:**
```bash
# Configure iptables rules first
iptables -A INPUT -p tcp --dport 80 -j ACCEPT
iptables -A INPUT -p tcp --dport 443 -j ACCEPT
iptables -A INPUT -j DROP

# Get software firewall stats
hw-firewall sw-monitor stats json

# From laptop coordinator (automatic)
coordinator.collect_firewall_metrics(start_time, duration, 'software')
```

### **3. Comparison Testing:**
```bash
# Laptop coordinator automatically calls both
coordinator.run_comparison_test(duration=60)
# This will collect both hardware and software metrics for comparison
```

## ✅ **Validation Results**

### **Code Structure:**
- ✅ Single binary (`hw-firewall`)
- ✅ Mode-based operation (hardware vs software)
- ✅ Consistent JSON output format
- ✅ HTTP API for hardware mode
- ✅ SSH fallback for both modes
- ✅ No syntax errors or compilation issues

### **Functionality:**
- ✅ Hardware firewall: Real-time packet processing with timing metrics
- ✅ Software firewall: iptables statistics parsing from /proc filesystem  
- ✅ HTTP API: Remote metrics collection capability
- ✅ Laptop coordinator: Automatic mode detection and collection
- ✅ Error handling: Graceful fallbacks and proper error reporting

This architecture provides a clean, unified solution for collecting performance metrics from both hardware and software firewalls using a single well-structured program.