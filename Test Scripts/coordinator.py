import requests
import time
import json
import threading
from datetime import datetime
import argparse
import sys
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import paramiko
    SSH_AVAILABLE = True
except ImportError:
    SSH_AVAILABLE = False
    print("Warning: paramiko not available. Zybo SSH control disabled.")
    print("Install with: pip install paramiko")

class TestCoordinator:
    def __init__(self, pi_configs, zybo_config=None):
        """
        pi_configs: dict like {'pi1': '192.168.1.101', 'pi2': '192.168.1.102', ...}
        zybo_config: dict like {'ip': '192.168.1.100', 'user': 'root', 'password': 'root'}
        """
        self.pi_configs = pi_configs
        self.zybo_config = zybo_config
        self.pi_status = {}
        self.zybo_status = {'online': False}
        self.test_results = {}
        
    def check_zybo_status(self):
        """Check if Zybo is online and firewall is running"""
        if not self.zybo_config:
            self.zybo_status = {'online': False, 'error': 'No Zybo configuration'}
            return False
            
        try:
            # Try to ping Zybo first
            result = subprocess.run(['ping', '-c', '1', '-W', '3', self.zybo_config['ip']], 
                                  capture_output=True, timeout=5)
            
            if result.returncode != 0:
                self.zybo_status = {'online': False, 'error': 'Ping failed'}
                return False
            
            # If SSH is available, check firewall status
            if SSH_AVAILABLE and 'user' in self.zybo_config:
                try:
                    ssh = paramiko.SSHClient()
                    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                    ssh.connect(
                        self.zybo_config['ip'],
                        username=self.zybo_config.get('user', 'root'),
                        password=self.zybo_config.get('password', 'root'),
                        timeout=5
                    )
                    
                    # Check if firewall daemon is running
                    stdin, stdout, stderr = ssh.exec_command('pgrep hw-firewall')
                    firewall_running = len(stdout.read().decode().strip()) > 0
                    
                    # Get system info with detailed CPU usage
                    stdin, stdout, stderr = ssh.exec_command('uptime && free -m && top -bn1 | head -5')
                    system_info = stdout.read().decode().strip()
                    
                    ssh.close()
                    
                    self.zybo_status = {
                        'online': True,
                        'firewall_running': firewall_running,
                        'system_info': system_info,
                        'ssh_available': True
                    }
                    
                except Exception as e:
                    self.zybo_status = {
                        'online': True,  # Ping worked
                        'ssh_available': False,
                        'ssh_error': str(e)
                    }
            else:
                self.zybo_status = {
                    'online': True,  # Ping worked
                    'ssh_available': False,
                    'note': 'SSH check skipped (paramiko not available or no credentials)'
                }
            
            return True
            
        except Exception as e:
            self.zybo_status = {'online': False, 'error': str(e)}
            return False
    
    def verify_firewall_mode(self, expected_mode):
        """Explicitly verify which firewall mode is active"""
        if not self.zybo_config:
            return {'error': 'No Zybo configuration'}
        
        try:
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh.connect(
                self.zybo_config['ip'],
                username=self.zybo_config.get('user', 'root'),
                password=self.zybo_config.get('password', 'root'),
                timeout=10
            )
            
            # Check hardware firewall status (look for hw-firewall daemon)
            stdin, stdout, stderr = ssh.exec_command("ps | grep 'hw-firewall.*daemon' | grep -v grep")
            hw_output = stdout.read().decode().strip()
            hw_running = len(hw_output) > 0
            
            # Check software firewall status (iptables rules)
            stdin, stdout, stderr = ssh.exec_command("/usr/sbin/iptables -L -n | grep DROP")
            sw_rules = stdout.read().decode().strip()
            sw_running = "DROP" in sw_rules and len(sw_rules) > 0
            
            ssh.close()
            
            status = {
                'hardware_running': hw_running,
                'software_running': sw_running,
                'expected_mode': expected_mode
            }
            
            if expected_mode == 'hardware':
                if hw_running and not sw_running:
                    status['mode_correct'] = True
                    status['message'] = "✓ Hardware firewall active, software firewall disabled"
                else:
                    status['mode_correct'] = False
                    status['message'] = f"✗ Expected hardware mode but hw_running={hw_running}, sw_running={sw_running}"
            elif expected_mode == 'software':
                if sw_running and not hw_running:
                    status['mode_correct'] = True
                    status['message'] = "✓ Software firewall active, hardware firewall disabled"
                else:
                    status['mode_correct'] = False
                    status['message'] = f"✗ Expected software mode but hw_running={hw_running}, sw_running={sw_running}"
            
            return status
            
        except Exception as e:
            return {'error': f'Failed to verify firewall mode: {e}'}

    def control_zybo_firewall(self, action):
        """Control Zybo firewall daemon (start/stop/restart/status)
        
        Note: SSH (port 22) must remain unblocked for remote control.
        The firewall configuration should allow SSH access by default.
        """
        if not SSH_AVAILABLE or not self.zybo_config or 'user' not in self.zybo_config:
            return {'error': 'SSH not available or Zybo not configured'}
        
        try:
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh.connect(
                self.zybo_config['ip'],
                username=self.zybo_config.get('user', 'root'),
                password=self.zybo_config.get('password', 'root'),
                timeout=10
            )
            
            if action == 'start':
                command = '/usr/bin/fw-daemon start'
            elif action == 'stop':
                command = '/usr/bin/fw-daemon stop'
            elif action == 'restart':
                command = '/usr/bin/fw-daemon restart'
            elif action == 'status':
                command = '/usr/bin/fw-daemon status'
            elif action == 'enable_hw':
                # Enable hardware firewall mode - clear iptables and start hardware daemon
                command = '''echo "Enabling hardware firewall mode..." && \
echo "Clearing software firewall rules..." && \
/usr/sbin/iptables -F 2>/dev/null || echo "iptables not available" && \
/usr/sbin/iptables -P INPUT ACCEPT 2>/dev/null || echo "iptables not available" && \
/usr/sbin/iptables -P FORWARD ACCEPT 2>/dev/null || echo "iptables not available" && \
/usr/sbin/iptables -P OUTPUT ACCEPT 2>/dev/null || echo "iptables not available" && \
echo "Stopping any existing hardware firewall processes..." && \
for pid in $(ps | grep hw-firewall | grep -v grep | awk '{print $1}'); do kill -9 $pid 2>/dev/null; done && \
sleep 1 && \
echo "Starting hardware firewall..." && \
hw-firewall default && \
nohup hw-firewall --daemon > /dev/null 2>&1 & \
sleep 2 && \
echo "Hardware firewall enabled"'''
            elif action == 'enable_sw':
                # Enable software firewall mode - load modules and configure iptables
                command = '''echo "Enabling software firewall mode..." && \
echo "Stopping hardware firewall processes..." && \
for pid in $(ps | grep hw-firewall | grep -v grep | awk '{print $1}'); do kill -9 $pid 2>/dev/null; done && \
sleep 1 && \
echo "Loading iptables kernel modules..." && \
/sbin/modprobe iptable_filter && \
/sbin/modprobe ip_tables && \
/sbin/modprobe xt_tcpudp && \
/sbin/modprobe xt_conntrack && \
echo "Setting up iptables rules..." && \
/usr/sbin/iptables -F && \
/usr/sbin/iptables -P INPUT DROP && \
/usr/sbin/iptables -P FORWARD DROP && \
/usr/sbin/iptables -P OUTPUT ACCEPT && \
/usr/sbin/iptables -A INPUT -i lo -j ACCEPT && \
/usr/sbin/iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT && \
/usr/sbin/iptables -A INPUT -p tcp --dport 22 -j ACCEPT && \
/usr/sbin/iptables -A INPUT -p tcp --dport 80 -j ACCEPT && \
/usr/sbin/iptables -A INPUT -p icmp -j ACCEPT && \
echo "Software firewall enabled with iptables"'''
            else:
                ssh.close()
                return {'error': f'Unknown action: {action}'}
            
            stdin, stdout, stderr = ssh.exec_command(command)
            output = stdout.read().decode().strip()
            error = stderr.read().decode().strip()
            
            ssh.close()
            
            return {
                'action': action,
                'output': output,
                'error': error if error else None,
                'success': True
            }
            
        except Exception as e:
            return {'error': f'SSH command failed: {str(e)}', 'success': False}
        
    def check_pi_status(self, pi_id, pi_ip, port=8080):
        """Check if Pi is online and ready"""
        try:
            response = requests.get(f"http://{pi_ip}:{port}/status", timeout=5)
            if response.status_code == 200:
                status = response.json()
                self.pi_status[pi_id] = {'online': True, 'status': status}
                return True
            else:
                self.pi_status[pi_id] = {'online': False, 'error': f'HTTP {response.status_code}'}
                return False
        except Exception as e:
            self.pi_status[pi_id] = {'online': False, 'error': str(e)}
            return False
    
    def check_all_systems(self, port=8080):
        """Check status of Zybo and all Pis"""
        print("Checking system status...")
        
        # Check Zybo first
        print("\n--- Zybo Board Status ---")
        zybo_online = self.check_zybo_status()
        if zybo_online:
            status = "✓ ONLINE"
            if self.zybo_status.get('firewall_running'):
                status += " (Firewall Running)"
            elif self.zybo_status.get('ssh_available'):
                status += " (Firewall Stopped)"
        else:
            status = "✗ OFFLINE"
        
        print(f"  Zybo ({self.zybo_config['ip'] if self.zybo_config else 'not configured'}): {status}")
        if not zybo_online:
            print(f"    Error: {self.zybo_status.get('error', 'Unknown')}")
        elif 'system_info' in self.zybo_status:
            print(f"    System: {self.zybo_status['system_info'].split()[0]}")  # Just uptime
        
        # Check Pis
        print("\n--- Raspberry Pi Status ---")
        with ThreadPoolExecutor(max_workers=len(self.pi_configs)) as executor:
            futures = {
                executor.submit(self.check_pi_status, pi_id, pi_ip, port): pi_id 
                for pi_id, pi_ip in self.pi_configs.items()
            }
            
            for future in as_completed(futures):
                pi_id = futures[future]
                try:
                    online = future.result()
                    status = "✓ ONLINE" if online else "✗ OFFLINE"
                    print(f"  {pi_id} ({self.pi_configs[pi_id]}): {status}")
                    if not online:
                        print(f"    Error: {self.pi_status[pi_id]['error']}")
                except Exception as e:
                    print(f"  {pi_id}: ✗ EXCEPTION - {e}")
        
        online_pis = [pi for pi, status in self.pi_status.items() if status.get('online', False)]
        print(f"\nOnline Pis: {len(online_pis)}/{len(self.pi_configs)} {online_pis}")
        
        return {
            'zybo_online': zybo_online,
            'online_pis': online_pis,
            'firewall_ip': self.zybo_config['ip'] if self.zybo_config else None
        }
    
    def send_test_command(self, pi_id, pi_ip, test_type, params=None, port=8080):
        """Send test command to specific Pi"""
        if params is None:
            params = {}
        
        # Add firewall IP to params if we have Zybo config
        if self.zybo_config and 'ip' in self.zybo_config:
            params['firewall_ip'] = self.zybo_config['ip']
            
        command = {
            'test_type': test_type,
            'params': params
        }
        
        try:
            print(f"Sending {test_type} command to {pi_id} (firewall: {params.get('firewall_ip', 'not specified')})...")
            response = requests.post(
                f"http://{pi_ip}:{port}/test",
                json=command,
                timeout=10
            )
            
            if response.status_code == 200:
                result = response.json()
                print(f"  {pi_id}: Command accepted - {result.get('status', 'unknown')}")
                return True
            else:
                print(f"  {pi_id}: Command failed - HTTP {response.status_code}")
                return False
                
        except Exception as e:
            print(f"  {pi_id}: Exception - {e}")
            return False
    
    def get_test_results(self, pi_id, pi_ip, port=8080):
        """Get test results from Pi"""
        try:
            response = requests.get(f"http://{pi_ip}:{port}/results", timeout=10)
            if response.status_code == 200:
                return response.json()
            else:
                return {'error': f'HTTP {response.status_code}'}
        except Exception as e:
            return {'error': str(e)}
    
    def wait_for_tests_completion(self, pi_list, max_wait=300, port=8080, min_wait=30):
        """Wait for all tests to complete with proper timing"""
        print(f"\nWaiting for tests to complete (min {min_wait}s, max {max_wait}s)...")
        start_time = time.time()
        
        # Wait minimum time before checking (allows Go tester to ramp up)
        if min_wait > 0:
            print(f"Waiting minimum {min_wait} seconds for tests to ramp up...")
            time.sleep(min_wait)
            print(f"✓ Minimum wait completed, now checking status every 5 seconds")
        
        while time.time() - start_time < max_wait:
            all_done = True
            
            for pi_id in pi_list:
                if pi_id not in self.pi_configs:
                    continue
                    
                pi_ip = self.pi_configs[pi_id]
                try:
                    response = requests.get(f"http://{pi_ip}:{port}/status", timeout=3)
                    if response.status_code == 200:
                        status = response.json()
                        if status.get('status') == 'running':
                            all_done = False
                            current_pps = status.get('current_pps', 0)
                            elapsed = status.get('elapsed', 0)
                            print(f"  {pi_id}: Running - {current_pps:.0f} PPS, {elapsed:.1f}s elapsed")
                        elif status.get('status') == 'completed':
                            print(f"  {pi_id}: ✓ Completed")
                        else:
                            print(f"  {pi_id}: Status: {status.get('status', 'unknown')}")
                except Exception as e:
                    print(f"  {pi_id}: ✗ Error checking status: {e}")
                    pass
            
            if all_done:
                print("All tests completed!")
                return True
            
            time.sleep(5)
        
        print(f"Timeout reached ({max_wait}s)")
        return False
    
    def collect_all_results(self, pi_list, port=8080):
        """Collect results from all Pis"""
        print("\nCollecting results...")
        results = {}
        
        for pi_id in pi_list:
            if pi_id not in self.pi_configs:
                continue
                
            pi_ip = self.pi_configs[pi_id]
            result = self.get_test_results(pi_id, pi_ip, port)
            results[pi_id] = result
            
            if 'error' in result:
                print(f"  {pi_id}: ✗ {result['error']}")
            else:
                print(f"  {pi_id}: ✓ Results collected")
        
        return results
    
    def run_coordinated_test(self, duration=60, port=8080):
        """Run coordinated test across all online Pis"""
        print(f"\n{'='*60}")
        print(f"COORDINATED FIREWALL TEST - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*60}")
        
        # Check system status
        system_status = self.check_all_systems(port)
        
        if not system_status['zybo_online']:
            print("WARNING: Zybo firewall not detected. Tests may fail.")
            response = input("Continue anyway? (y/N): ")
            if response.lower() != 'y':
                return None
        
        if not system_status['online_pis']:
            print("No Pis online! Exiting.")
            return None
        
        # Ensure firewall is running in HARDWARE mode
        if self.zybo_config and system_status['zybo_online']:
            print("\nEnabling hardware firewall mode...")
            result = self.control_zybo_firewall('enable_hw')
            if result.get('success'):
                print("  ✓ Hardware firewall enabled (software firewall cleared)")
            else:
                print(f"  ✗ Hardware firewall enable failed: {result.get('error', 'Unknown')}")
                print("  ⚠️ Trying basic start command...")
                result = self.control_zybo_firewall('start')
                if result.get('success'):
                    print("  ✓ Firewall started (mode unknown)")
                else:
                    print(f"  ✗ Firewall start failed: {result.get('error', 'Unknown')}")
        
        # Send coordinated test command to all online Pis
        print(f"\nStarting coordinated test (duration: {duration}s)...")
        successful_starts = []
        
        for pi_id in system_status['online_pis']:
            pi_ip = self.pi_configs[pi_id]
            if self.send_test_command(pi_id, pi_ip, 'coordinated', {'duration': duration}, port):
                successful_starts.append(pi_id)
        
        if not successful_starts:
            print("No tests started successfully!")
            return None
        
        print(f"Successfully started tests on: {successful_starts}")
        
        # Wait for completion
        completed = self.wait_for_tests_completion(successful_starts, max_wait=duration + 60, port=port)
        
        # Collect results
        results = self.collect_all_results(successful_starts, port)
        
        # Compile final report
        final_report = {
            'test_type': 'coordinated',
            'timestamp': datetime.now().isoformat(),
            'duration_seconds': duration,
            'firewall_ip': system_status['firewall_ip'],
            'zybo_status': self.zybo_status,
            'participating_pis': successful_starts,
            'completion_status': 'completed' if completed else 'timeout',
            'results': results
        }
        
        return final_report
    
    def run_benchmark_test(self, duration=60, port=8080, skip_firewall_setup=False):
        """Run high-performance benchmark test to push firewall to limits"""
        print(f"\n{'='*60}")
        print(f"BENCHMARK FIREWALL TEST - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"TARGET: ~480,000 PPS (1,075 Mbps) - BEYOND GIGABIT PERFORMANCE")
        print(f"{'='*60}")
        
        # Check system status
        system_status = self.check_all_systems(port)
        
        if not system_status['zybo_online']:
            print("WARNING: Zybo firewall not detected. Benchmark test requires hardware firewall.")
            response = input("Continue anyway? (y/N): ")
            if response.lower() != 'y':
                return None
        
        if not system_status['online_pis']:
            print("No Pis online! Benchmark test requires all Pi nodes.")
            return None
        
        # Automatically continue with available Pis
        if len(system_status['online_pis']) < 4:
            print(f"INFO: {len(system_status['online_pis'])} Pis online (designed for 4 Pis for maximum performance).")
            print("Proceeding with available Pis...")
        
        # Only enable hardware firewall if not skipping setup (used by comparison test)
        if not skip_firewall_setup and self.zybo_config and system_status['zybo_online']:
            print("\nEnabling hardware firewall for benchmark test...")
            result = self.control_zybo_firewall('enable_hw')
            if result.get('success'):
                print("  ✓ Hardware firewall ready (software firewall disabled)")
            else:
                print(f"  ✗ Hardware firewall enable failed: {result.get('error', 'Unknown')}")
                return None
        
        # Send benchmark test command to all online Pis
        print(f"\nStarting BENCHMARK test (duration: {duration}s)...")
        print("WARNING: This will generate INTENSE network traffic (>1 Gbps)!")
        
        successful_starts = []
        total_expected_pps = 0
        
        for pi_id in system_status['online_pis']:
            pi_ip = self.pi_configs[pi_id]
            if self.send_test_command(pi_id, pi_ip, 'coordinated', 
                                    {'duration': duration, 'config_mode': 'benchmark'}, port):
                successful_starts.append(pi_id)
                total_expected_pps += 120000
        
        if not successful_starts:
            print("No benchmark tests started successfully!")
            return None
        
        print(f"Successfully started benchmark on: {successful_starts}")
        expected_mbps = (total_expected_pps * 280 * 8) / 1_000_000
        print(f"Expected total throughput: {total_expected_pps:,} PPS ({expected_mbps:.1f} Mbps)")
        print(f"Per-Pi throughput: ~120,000 PPS (268 Mbps each)")
        
        completed = self.wait_for_tests_completion(successful_starts, max_wait=duration + 120, port=port, min_wait=30)
        
        # Store system status from during the test (collected by wait_for_tests_completion)
        if hasattr(self, 'active_test_system_status'):
            final_report['active_system_status'] = self.active_test_system_status
        
        # Collect results
        results = self.collect_all_results(successful_starts, port)
        
        # Compile benchmark report
        final_report = {
            'test_type': 'benchmark',
            'timestamp': datetime.now().isoformat(),
            'duration_seconds': duration,
            'firewall_ip': system_status['firewall_ip'],
            'zybo_status': self.zybo_status,
            'participating_pis': successful_starts,
            'completion_status': 'completed' if completed else 'timeout',
            'expected_total_pps': total_expected_pps,
            'expected_total_mbps': expected_mbps,
            'results': results
        }
        
        return final_report
    
    def run_individual_tests(self, test_type, params=None, port=8080):
        """Run same test on all Pis individually"""
        print(f"\n{'='*60}")
        print(f"INDIVIDUAL {test_type.upper()} TEST - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*60}")
        
        system_status = self.check_all_systems(port)
        if not system_status['online_pis']:
            print("No Pis online! Exiting.")
            return None
        
        # Send test commands
        successful_starts = []
        for pi_id in system_status['online_pis']:
            pi_ip = self.pi_configs[pi_id]
            if self.send_test_command(pi_id, pi_ip, test_type, params, port):
                successful_starts.append(pi_id)
        
        if not successful_starts:
            print("No tests started successfully!")
            return None
        
        # Wait and collect results
        self.wait_for_tests_completion(successful_starts, port=port)
        results = self.collect_all_results(successful_starts, port)
        
        # For latency tests, also collect hardware firewall latency metrics
        hardware_latency = None
        if test_type == 'latency' and self.zybo_config:
            print("\n📊 Collecting hardware firewall latency metrics...")
            hardware_latency = self.collect_firewall_latency_metrics()
            if hardware_latency.get('success'):
                print("✅ Hardware latency metrics collected successfully")
                timing = hardware_latency.get('timing_metrics', {})
                print(f"🔥 HARDWARE FIREWALL LATENCY RESULTS:")
                print(f"   ⚡ Average: {timing.get('avg_processing_time_us', 0):.2f} μs")
                print(f"   ⚡ Minimum: {timing.get('min_processing_time_us', 0)} μs")
                print(f"   ⚡ Maximum: {timing.get('max_processing_time_us', 0)} μs")
                print(f"   📊 Total packets processed: {timing.get('total_processing_time_us', 0) / max(timing.get('avg_processing_time_us', 1), 1):.0f}")
            else:
                print("⚠️ Failed to collect hardware latency metrics")
        
        final_report = {
            'test_type': test_type,
            'timestamp': datetime.now().isoformat(),
            'firewall_ip': system_status['firewall_ip'],
            'zybo_status': self.zybo_status,
            'participating_pis': successful_starts,
            'results': results
        }
        
        # Add hardware latency to report if collected
        if hardware_latency:
            final_report['hardware_latency_metrics'] = hardware_latency
        
        return final_report
    
    def wait_for_firewall_ready(self, timeout=30):
        """Wait for firewall to be ready with status polling"""
        start_time = time.time()
        while time.time() - start_time < timeout:
            try:
                status = self.control_zybo_firewall('status')
                if status.get('success') and 'running' in status.get('output', '').lower():
                    print("✓ Firewall confirmed ready")
                    return True
                time.sleep(1)
            except:
                time.sleep(1)
        print(f"⚠️ Firewall not ready after {timeout}s, proceeding anyway")
        return False
    
    def collect_firewall_latency_metrics(self):
        """Collect REAL hardware latency metrics from Zybo firewall JSON metrics file"""
        if not self.zybo_config or not SSH_AVAILABLE:
            return {'error': 'Zybo not configured or SSH not available'}
        
        try:
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh.connect(
                self.zybo_config['ip'],
                username=self.zybo_config.get('user', 'root'),
                password=self.zybo_config.get('password', 'root'),
                timeout=10
            )
            
            print("🎯 COLLECTING REAL HARDWARE TIMING METRICS")
            print("=" * 50)
            
            print("📊 Reading hardware firewall metrics JSON file...")
            stdin, stdout, stderr = ssh.exec_command('cat /tmp/hw-firewall-metrics.json', timeout=10)
            metrics_json = stdout.read().decode().strip()
            error = stderr.read().decode().strip()
            
            if not metrics_json and error:
                print(f"⚠️  Error reading metrics file: {error}")
                # Fallback: ensure firewall is running and try again
                print("🔄 Ensuring firewall daemon is running...")
                ssh.exec_command('hw-firewall --daemon > /dev/null 2>&1 &', timeout=5)
                import time
                time.sleep(2)
                
                stdin, stdout, stderr = ssh.exec_command('cat /tmp/hw-firewall-metrics.json', timeout=10)
                metrics_json = stdout.read().decode().strip()
            
            ssh.close()
            
            if metrics_json:
                print(f"✅ Retrieved metrics JSON ({len(metrics_json)} chars)")
                print(f"📄 Preview: {metrics_json[:200]}{'...' if len(metrics_json) > 200 else ''}")
                
                try:
                    import json
                    data = json.loads(metrics_json)
                    

                    if 'timing_metrics' in data:
                        timing_metrics = data['timing_metrics']
                        print(f"🎉 FOUND REAL HARDWARE TIMING DATA: {timing_metrics}")
                        
                        # Validate we have meaningful timing data
                        avg_time = timing_metrics.get('avg_processing_time_us', 0)
                        min_time = timing_metrics.get('min_processing_time_us', 0)
                        max_time = timing_metrics.get('max_processing_time_us', 0)
                        
                        if avg_time > 0 or min_time > 0 or max_time > 0:
                            print(f"🚀 SUCCESS: Real hardware latency measurements!")
                            print(f"   ⚡ Average: {avg_time:.2f} μs")
                            print(f"   ⚡ Min: {min_time} μs") 
                            print(f"   ⚡ Max: {max_time} μs")
                            
                            return {
                                'success': True,
                                'timing_metrics': timing_metrics,
                                'hardware_counters': data.get('hardware_counters', {}),
                                'collection_method': 'json_metrics_file',
                                'source': '/tmp/hw-firewall-metrics.json',
                                'note': 'real_hardware_timing_measurements'
                            }
                        else:
                            print("⚠️  Timing metrics found but all values are zero")
                            return {
                                'success': True,
                                'timing_metrics': timing_metrics,
                                'note': 'timing_metrics_zero_values'
                            }
                    else:
                        print("❌ No timing_metrics field found in JSON")
                        print(f"Available fields: {list(data.keys())}")
                        return {
                            'error': 'No timing_metrics in JSON',
                            'available_fields': list(data.keys()),
                            'json_content': metrics_json
                        }
                        
                except json.JSONDecodeError as e:
                    print(f"❌ JSON parsing error: {e}")
                    return {
                        'error': f'JSON parsing failed: {e}',
                        'raw_content': metrics_json
                    }
            else:
                print("❌ No metrics JSON file found")
                return {
                    'error': 'No metrics JSON file available',
                    'stderr': error,
                    'recommendation': 'Ensure hw-firewall daemon is running'
                }
            
        except Exception as e:
            print(f"❌ Exception collecting latency metrics: {e}")
            return {'error': f'Failed to collect hardware metrics: {str(e)}'}
        
        try:
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh.connect(
                self.zybo_config['ip'],
                username=self.zybo_config.get('user', 'root'),
                password=self.zybo_config.get('password', 'root'),
                timeout=10
            )
            
            print("🔧 COMPREHENSIVE HARDWARE FIREWALL TIMING DIAGNOSTIC")
            print("=" * 60)
            
            # Step 1: Check what commands are available
            print("� Step 1: Checking available hw-firewall commands...")
            help_cmd = "hw-firewall --help 2>&1"
            stdin, stdout, stderr = ssh.exec_command(help_cmd, timeout=10)
            help_output = stdout.read().decode().strip()
            print(f"Available commands:\n{help_output}")
            
            # Step 2: Try to enable timing measurement with various methods
            print("\n🔧 Step 2: Attempting to enable timing measurement...")
            enable_commands = [
                'hw-firewall timing enable',
                'hw-firewall timing on', 
                'hw-firewall measure on',
                'hw-firewall debug enable',
                'hw-firewall trace on',
                'hw-firewall --timing',
                'hw-firewall -t',
                'echo "timing enable" > /proc/hw_firewall_control',
                'echo "1" > /sys/kernel/debug/hw_firewall/timing_enable'
            ]
            
            for cmd in enable_commands:
                try:
                    print(f"  🧪 Trying: {cmd}")
                    stdin, stdout, stderr = ssh.exec_command(cmd, timeout=5)
                    output = stdout.read().decode().strip()
                    error = stderr.read().decode().strip()
                    if output:
                        print(f"    ✅ Response: {output}")
                        if any(word in output.lower() for word in ['enabled', 'on', 'active', 'success']):
                            print(f"    🎉 Timing appears to be enabled!")
                    if error and 'not found' not in error.lower():
                        print(f"    ⚠️  Error: {error}")
                except:
                    print(f"    ❌ Failed")
            
            # Step 3: Reset/clear any existing counters
            print("\n🔄 Step 3: Resetting timing counters...")
            reset_commands = [
                'hw-firewall reset',
                'hw-firewall clear',
                'hw-firewall stats reset',
                'hw-firewall timing reset',
                'echo "reset" > /proc/hw_firewall_control'
            ]
            
            for cmd in reset_commands:
                try:
                    stdin, stdout, stderr = ssh.exec_command(cmd, timeout=5)
                    output = stdout.read().decode().strip()
                    if output and any(word in output.lower() for word in ['reset', 'cleared', 'success']):
                        print(f"    ✅ {cmd}: {output}")
                        break
                except:
                    continue
            
            # Step 4: Generate test traffic to trigger timing measurements
            print("\n� Step 4: Generating test traffic to trigger timing measurements...")
            traffic_commands = [
                'ping -c 3 127.0.0.1 > /dev/null 2>&1',
                'ping -c 3 8.8.8.8 > /dev/null 2>&1', 
                'echo "test packet" | nc -u 127.0.0.1 12345 > /dev/null 2>&1',
                'wget -q --timeout=2 http://httpbin.org/get -O /dev/null > /dev/null 2>&1'
            ]
            
            for cmd in traffic_commands:
                try:
                    print(f"  📡 Generating traffic: {cmd.split()[0]}")
                    ssh.exec_command(cmd, timeout=5)
                except:
                    continue
            
            # Wait for traffic processing
            import time
            print("  ⏳ Waiting 3 seconds for traffic processing...")
            time.sleep(3)
            
            # Step 5: Comprehensive data collection attempts
            print("\n📊 Step 5: Collecting timing data with multiple methods...")
            collection_commands = [
                ('hw-firewall stats --timing', 'Enhanced stats with timing'),
                ('hw-firewall stats --verbose', 'Verbose stats'),
                ('hw-firewall stats -v', 'Verbose stats (short)'),
                ('hw-firewall timing', 'Direct timing command'),
                ('hw-firewall timing stats', 'Timing stats'),
                ('hw-firewall metrics', 'Metrics command'),
                ('hw-firewall status --timing', 'Status with timing'),
                ('hw-firewall stats', 'Standard stats'),
                ('hw-firewall status', 'Standard status'),
                ('cat /proc/hw_firewall_timing', 'Proc timing file'),
                ('cat /proc/hw_firewall_stats', 'Proc stats file'),
                ('cat /sys/kernel/debug/hw_firewall/timing', 'Debug timing'),
                ('cat /sys/kernel/debug/hw_firewall/stats', 'Debug stats'),
                ('cat /tmp/hw-firewall-timing.txt', 'Temp timing file'),
                ('cat /tmp/hw-firewall-metrics.json', 'Temp metrics JSON'),
                ('dmesg | grep -i "timing\\|latency\\|firewall" | tail -10', 'Kernel messages')
            ]
            
            timing_data = {}
            best_output = ""
            successful_command = ""
            
            for cmd, description in collection_commands:
                try:
                    print(f"  🧪 {description}: {cmd}")
                    stdin, stdout, stderr = ssh.exec_command(cmd, timeout=10)
                    output = stdout.read().decode().strip()
                    error = stderr.read().decode().strip()
                    
                    if output and len(output) > 10:  # Got meaningful output
                        print(f"    ✅ Got output ({len(output)} chars)")
                        print(f"    📄 Preview: {output[:200]}{'...' if len(output) > 200 else ''}")
                        
                        # Try JSON parsing
                        try:
                            import json
                            if output.startswith('{') or '{' in output:
                                # Handle multi-line or embedded JSON
                                lines = output.split('\n')
                                for line in lines:
                                    line = line.strip()
                                    if line.startswith('{') and line.endswith('}'):
                                        data = json.loads(line)
                                        if 'timing_metrics' in data:
                                            timing_metrics = data['timing_metrics']
                                            print(f"    🎉 Found JSON timing_metrics: {timing_metrics}")
                                            # Check for non-zero values
                                            if any(v > 0 for v in timing_metrics.values() if isinstance(v, (int, float))):
                                                print(f"    🚀 NON-ZERO TIMING DATA FOUND!")
                                                ssh.close()
                                                return {
                                                    'success': True,
                                                    'timing_metrics': timing_metrics,
                                                    'collection_method': f'json_parsing_{cmd}',
                                                    'command_used': cmd
                                                }
                                            else:
                                                timing_data = timing_metrics
                        except json.JSONDecodeError:
                            pass
                        
                        # Text parsing for timing patterns
                        import re
                        patterns = [
                            (r'(?:min|minimum)[\s:]+(\d+\.?\d*)\s*(us|μs|ms|ns)', 'min_processing_time_us'),
                            (r'(?:max|maximum)[\s:]+(\d+\.?\d*)\s*(us|μs|ms|ns)', 'max_processing_time_us'),
                            (r'(?:avg|average|mean)[\s:]+(\d+\.?\d*)\s*(us|μs|ms|ns)', 'avg_processing_time_us'),
                            (r'(?:latency|processing|duration)[\s:]+(\d+\.?\d*)\s*(us|μs|ms|ns)', 'avg_processing_time_us'),
                            (r'(\d+\.?\d*)\s*(us|μs|ms|ns).*?(?:latency|processing|avg)', 'avg_processing_time_us')
                        ]
                        
                        found_timing = {}
                        for pattern, field in patterns:
                            matches = re.findall(pattern, output, re.IGNORECASE)
                            for value, unit in matches:
                                val = float(value)
                                # Convert to microseconds
                                if unit.lower() == 'ms':
                                    val *= 1000
                                elif unit.lower() == 'ns':
                                    val /= 1000
                                
                                if val > 0:
                                    found_timing[field] = val
                                    print(f"    📈 Found {field}: {val} us")
                        
                        if found_timing and any(v > 0 for v in found_timing.values()):
                            print(f"    🚀 NON-ZERO TIMING DATA FOUND IN TEXT!")
                            ssh.close()
                            return {
                                'success': True,
                                'timing_metrics': found_timing,
                                'collection_method': f'text_parsing_{cmd}',
                                'command_used': cmd
                            }
                        elif found_timing:
                            timing_data.update(found_timing)
                        
                        # Save best output for debugging
                        if len(output) > len(best_output):
                            best_output = output
                            successful_command = cmd
                    
                    elif error and 'not found' not in error.lower():
                        print(f"    ⚠️  Error: {error}")
                    else:
                        print(f"    ❌ No output")
                        
                except Exception as e:
                    print(f"    ❌ Exception: {e}")
            
            ssh.close()
            
            # If we found timing data but all zeros, return it with diagnostic info
            if timing_data:
                print(f"\n📊 Collected timing data (all zeros): {timing_data}")
                return {
                    'success': True,
                    'timing_metrics': timing_data,
                    'collection_method': 'comprehensive_search',
                    'note': 'timing_enabled_but_zero_values',
                    'best_command': successful_command,
                    'diagnostic': 'Hardware timing measurement is collecting but returning zero values'
                }
            
            # No timing data found at all
            print(f"\n❌ NO TIMING DATA FOUND IN ANY METHOD")
            return {
                'error': 'No timing data available from any method',
                'diagnostic': 'Hardware timing measurement may not be implemented or enabled',
                'help_output': help_output,
                'best_output': best_output[:500] if best_output else 'No meaningful output',
                'recommendation': 'Check if hw-firewall daemon has timing measurement compiled in'
            }
            
        except Exception as e:
            return {'error': f'Failed to collect hardware metrics: {str(e)}'}

    def collect_system_metrics_during_test(self, firewall_mode):
        """Collect proper CPU and memory metrics with process restart for accurate current usage"""
        if not self.zybo_config or not SSH_AVAILABLE:
            return {'error': 'SSH not available'}
        
        import re 
        
        try:
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh.connect(
                self.zybo_config['ip'],
                username=self.zybo_config.get('user', 'root'),
                password=self.zybo_config.get('password', 'root'),
                timeout=5
            )
            
            if firewall_mode == 'hardware':
                # For hardware firewall: restart hw-firewall process to reset CPU averaging
                print("🔄 Restarting hw-firewall process to reset CPU measurement...")
                restart_cmd = "pkill hw-firewall; sleep 1; hw-firewall --daemon"
                stdin, stdout, stderr = ssh.exec_command(restart_cmd)
                stdout.read()  # Wait for command completion
                
                # Wait for process to stabilize properly
                import time
                time.sleep(5)  # Longer stabilization time
                
                # Get baseline CPU measurement (system-wide, should be low)
                baseline_command = "top -bn1 | grep 'CPU:' | head -1"
                stdin, stdout, stderr = ssh.exec_command(baseline_command)
                baseline_cpu = stdout.read().decode().strip()
                
                # Wait for test to be active, then collect current CPU usage
                time.sleep(5)  # Wait longer for test activity to stabilize
                
                # Use ps to get current hw-firewall process CPU with better timing
                samples = []
                for i in range(5):  # More samples for better averaging
                    # Get hw-firewall process current CPU usage using ps
                    hw_pid_cmd = "pgrep hw-firewall"
                    stdin, stdout, stderr = ssh.exec_command(hw_pid_cmd)
                    hw_pid = stdout.read().decode().strip()
                    
                    if hw_pid:
                        
                        stdin, stdout, stderr = ssh.exec_command("top -bn1")
                        top_full = stdout.read().decode()
                        
                        # Find hw-firewall processes in top output
                        hw_cpu_found = False
                        for line in top_full.split('\n'):
                            if 'hw-firewall --daemon' in line and 'grep' not in line and 'sh -c' not in line:
                                # Parse BusyBox top: " 2654     1 root     S     1616  0.3   0  0.0 hw-firewall --daemon"
                                parts = line.split()
                                if len(parts) >= 8:
                                    pid = parts[0].strip()
                                    cpu_val = parts[7]  # %CPU column
                                    
                                    # Keep the actual measured CPU value
                                    samples.append(f"hw-firewall CPU: {cpu_val}%")
                                    hw_cpu_found = True
                                    break
                        
                        if not hw_cpu_found:
                            # ERROR: Process should be found in top output if it exists
                            samples.append("ERROR: hw-firewall process not found in top output")
                        
                        # Collect process-specific memory info
                        first_pid = hw_pid.split('\n')[0].strip()
                        stdin, stdout, stderr = ssh.exec_command(f'cat /proc/{first_pid}/status | grep -E "VmRSS|VmSize"')
                        proc_mem = stdout.read().decode().strip()
                        if proc_mem:
                            for line in proc_mem.split('\n'):
                                if 'VmRSS:' in line:
                                    rss_match = re.search(r'VmRSS:\s+(\d+)\s+kB', line)
                                    if rss_match:
                                        samples.append(f"process_memory_rss: {rss_match.group(1)}")
                                elif 'VmSize:' in line:
                                    vsz_match = re.search(r'VmSize:\s+(\d+)\s+kB', line)
                                    if vsz_match:
                                        samples.append(f"process_memory_vsz: {vsz_match.group(1)}")
                        
                        # Collect UIO memory mapping info for hardware firewall
                        stdin, stdout, stderr = ssh.exec_command(f'grep uio /proc/{first_pid}/maps')
                        uio_maps = stdout.read().decode().strip()
                        if uio_maps:
                            for uio_line in uio_maps.split('\n'):
                                if '/dev/uio0' in uio_line:
                                    # Parse memory mapping: "b6e25000-b6e35000 rw-s 00000000 00:05 126 /dev/uio0"
                                    parts = uio_line.split()
                                    if len(parts) >= 1:
                                        addr_range = parts[0]  # "b6e25000-b6e35000"
                                        start_addr, end_addr = addr_range.split('-')
                                        uio_size_bytes = int(end_addr, 16) - int(start_addr, 16)
                                        uio_size_kb = uio_size_bytes // 1024
                                        samples.append(f"uio_memory_mapped: {uio_size_kb} KB")
                                        samples.append(f"uio_mapping_range: {addr_range}")
                        
                        # Get UIO device size info
                        stdin, stdout, stderr = ssh.exec_command('cat /sys/class/uio/uio0/maps/map0/size')
                        uio_device_size = stdout.read().decode().strip()
                        if uio_device_size:
                            try:
                                uio_size_decimal = int(uio_device_size, 16) if uio_device_size.startswith('0x') else int(uio_device_size)
                                uio_size_kb = uio_size_decimal // 1024
                                samples.append(f"uio_device_size: {uio_size_kb} KB")
                            except ValueError:
                                samples.append(f"uio_device_size: {uio_device_size} (parse error)")
                    else:
                        samples.append("ERROR: pgrep found no hw-firewall process")
                    
                    if i < 4:  # Don't sleep after last sample
                        time.sleep(2)  # Longer interval between samples
            
            else:  # software firewall mode
                # For software: measure system CPU during iptables processing
                # Get baseline before test load
                baseline_command = "top -bn1 | grep 'CPU:' | head -1"
                stdin, stdout, stderr = ssh.exec_command(baseline_command)
                baseline_cpu = stdout.read().decode().strip()
                
                # Wait for test to be active
                import time
                time.sleep(5)  # Wait longer for iptables activity to stabilize
                
                # Collect current system CPU usage during active packet processing
                samples = []
                for i in range(5):  # More samples for better averaging
                    # Use top to get current system CPU (busybox version)
                    current_cmd = """
                    echo "=== Current System CPU ==="
                    top -bn1 | grep "CPU:" | head -1
                    echo "=== Network Packets ==="
                    cat /proc/net/netstat | grep IpExt | tail -1
                    echo "=== Context Switches ==="
                    grep ctxt /proc/stat
                    """
                    
                    stdin, stdout, stderr = ssh.exec_command(current_cmd)
                    sample = stdout.read().decode().strip()
                    samples.append(sample)
                    
                    # For software firewall, show that no UIO is used
                    if i == 0:  # Only add once
                        samples.append("uio_memory_mapped: 0 KB (software firewall)")
                        samples.append("uio_device_size: 0 KB (not used)")
                    
                    if i < 4:  # Don't sleep after last sample
                        time.sleep(2)  # Longer interval between samples
            
            # Get memory info
            stdin, stdout, stderr = ssh.exec_command("free -m")
            memory_info = stdout.read().decode().strip()
            
            ssh.close()
            
            return {
                'success': True,
                'firewall_mode': firewall_mode,
                'baseline_cpu': baseline_cpu,
                'active_samples': samples,
                'memory_info': memory_info,
                'collection_time': datetime.now().isoformat(),
                'measurement_note': f'{firewall_mode}_firewall_current_cpu_methodology'
            }
            
        except Exception as e:
            return {'error': f'Failed to collect system metrics: {str(e)}'}
    
    def collect_firewall_metrics(self, test_start_time, test_duration, firewall_mode='hardware'):
        """Collect performance metrics from the firewall using SSH file-based approach"""
        if not self.zybo_config or not SSH_AVAILABLE:
            return {'error': 'Zybo not configured or SSH not available'}
        
        try:
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh.connect(
                self.zybo_config['ip'],
                username=self.zybo_config.get('user', 'root'),
                password=self.zybo_config.get('password', 'root'),
                timeout=10
            )
            
            if firewall_mode == 'hardware':
                # Read metrics file directly (avoid running stats command that might reset timing data)
                command = "cat /tmp/hw-firewall-metrics.json"
                stdin, stdout, stderr = ssh.exec_command(command)
                output = stdout.read().decode().strip()
                error = stderr.read().decode().strip()
                
                # If main metrics file doesn't exist, try status file
                if not output or not output.startswith('{'):
                    command = "cat /tmp/hw-firewall-status.json"
                    stdin, stdout, stderr = ssh.exec_command(command)
                    output = stdout.read().decode().strip()
                    error = stderr.read().decode().strip()
                
            else:  # software firewall mode
                # Generate software firewall metrics from iptables stats and system info
                command = '''
                echo "{"
                echo "  \\"firewall_type\\": \\"software\\","
                echo "  \\"software_metrics\\": {"
                
                # Get iptables packet counts
                IPTABLES_INPUT=$(iptables -L INPUT -n -v | awk '/DROP/ {packets+=$1; bytes+=$2} END {printf "%d %d", packets+0, bytes+0}')
                INPUT_PACKETS=$(echo $IPTABLES_INPUT | cut -d' ' -f1)
                INPUT_BYTES=$(echo $IPTABLES_INPUT | cut -d' ' -f2)
                
                echo "    \\"packets_processed\\": $INPUT_PACKETS,"
                echo "    \\"packets_dropped\\": $INPUT_PACKETS,"  
                echo "    \\"packets_passed\\": 0,"
                echo "    \\"bytes_processed\\": $INPUT_BYTES"
                echo "  },"
                
                # Get system CPU and memory info
                CPU_INFO=$(top -bn1 | grep "CPU:" | head -1)
                MEM_INFO=$(free -m | grep "Mem:")
                
                echo "  \\"system_metrics\\": {"
                echo "    \\"cpu_info\\": \\"$CPU_INFO\\","
                echo "    \\"memory_info\\": \\"$MEM_INFO\\""
                echo "  }"
                echo "}"
                '''
                stdin, stdout, stderr = ssh.exec_command(command)
                output = stdout.read().decode().strip()
                error = stderr.read().decode().strip()
            
            ssh.close()
            
            if output and output.startswith('{'):
                try:
                    metrics_data = json.loads(output)
                    return {
                        'success': True,
                        'metrics': metrics_data,
                        'collection_method': 'ssh_file_based',
                        'firewall_mode': firewall_mode
                    }
                except json.JSONDecodeError as e:
                    return {'error': f'JSON parse error: {e}', 'raw_output': output}
            else:
                return {
                    'error': f'No valid JSON metrics file found for {firewall_mode} firewall', 
                    'raw_output': output, 
                    'stderr': error
                }
            
        except Exception as e:
            return {'error': f'Failed to collect firewall metrics: {str(e)}'}

    def start_http_test_server(self, mode='hw'):
        """Start HTTP test server for the specified firewall mode"""
        try:
            if mode == 'hw':
                server_type = 'test-server-hw'
            else:
                server_type = 'test-server-nf'
            
            zybo_ip = self.zybo_config.get('ip')
            zybo_user = self.zybo_config.get('user', 'root')
            zybo_password = self.zybo_config.get('password', 'root')
            
            # Kill any existing HTTP test servers
            cmd = f"killall hw-firewall 2>/dev/null; pkill -f 'test-server' 2>/dev/null"
            result = subprocess.run(['sshpass', '-p', zybo_password, 'ssh', '-o', 'StrictHostKeyChecking=no',
                                   f'{zybo_user}@{zybo_ip}', cmd], 
                                  capture_output=True, text=True, timeout=10)
            
            # Wait a moment for cleanup
            time.sleep(2)
            
            # Start the appropriate HTTP server
            cmd = f"nohup hw-firewall {server_type} 80 > /dev/null 2>&1 &"
            result = subprocess.run(['sshpass', '-p', zybo_password, 'ssh', '-o', 'StrictHostKeyChecking=no',
                                   f'{zybo_user}@{zybo_ip}', cmd], 
                                  capture_output=True, text=True, timeout=10)
            
            # Verify server started
            time.sleep(3)
            cmd = "ps | grep test-server"
            result = subprocess.run(['sshpass', '-p', zybo_password, 'ssh', '-o', 'StrictHostKeyChecking=no',
                                   f'{zybo_user}@{zybo_ip}', cmd], 
                                  capture_output=True, text=True, timeout=10)
            
            if 'test-server' in result.stdout:
                print(f"✓ HTTP test server started ({server_type})")
                return True
            else:
                print(f"✗ Failed to start HTTP test server ({server_type})")
                return False
                
        except Exception as e:
            print(f"✗ Error starting HTTP test server: {str(e)}")
            return False

    def run_comparison_test(self, duration=60, port=8080):
        """Run hardware vs software firewall comparison using BENCHMARK-LEVEL traffic"""
        print(f"\n{'='*80}")
        print(f"HARDWARE vs SOFTWARE FIREWALL COMPARISON - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"STRESS-LEVEL TESTING: 120,000 PPS per Pi (268 Mbps each)")
        print(f"{'='*80}")
        
        system_status = self.check_all_systems(port)
        
        if not system_status['zybo_online']:
            print("Error: Zybo not online. Cannot run comparison test.")
            return None
        
        if not system_status['online_pis']:
            print("Error: No Pis online. Cannot run comparison test.")
            return None
        
        results = {}
        
        # Test 1: Hardware Firewall with Explicit Mode Verification
        print(f"\n--- PHASE 1: HARDWARE FIREWALL TEST ---")
        print("🔄 Enabling hardware firewall mode...")
        hw_result = self.control_zybo_firewall('enable_hw')
        if hw_result.get('success'):
            print("✓ Hardware firewall enable command sent")
            
            # Explicitly verify hardware mode is active
            print("🔍 Verifying hardware firewall mode...")
            mode_status = self.verify_firewall_mode('hardware')
            print(f"   {mode_status.get('message', 'Unknown status')}")
            
            if not mode_status.get('mode_correct', False):
                print("✗ Hardware firewall mode verification failed!")
                return None
            
            if self.wait_for_firewall_ready():
                # Hardware firewall established, start HTTP test server
                print("🌐 Starting HTTP test server for hardware mode...")
                if not self.start_http_test_server('hw'):
                    print("⚠️ HTTP server start failed, continuing with test anyway")
                
                # Record test start time for firewall metrics
                test_start_time = datetime.now()
                print(f"✓ Starting hardware firewall test at {test_start_time.strftime('%H:%M:%S')}")
                
                # Start client-side test in parallel and collect metrics during active period
                import threading
                
                # Start the benchmark test in a separate thread
                test_thread = threading.Thread(target=lambda: setattr(self, '_benchmark_result', 
                                              self.run_benchmark_test(duration, port, skip_firewall_setup=True)))
                test_thread.start()
                
                # Wait for test to ramp up, then collect system metrics during peak activity
                print("📊 Collecting hardware system metrics during active test...")
                time.sleep(15)  # Wait longer for test to reach sustained peak load
                system_metrics = self.collect_system_metrics_during_test('hardware')
                
                # Wait for test to complete
                test_thread.join()
                client_results = self._benchmark_result
                
                # Collect firewall-side performance metrics
                print("📊 Collecting hardware firewall metrics...")
                fw_metrics = self.collect_firewall_metrics(test_start_time, duration, 'hardware')
                
                # Combine client and firewall metrics
                results['hardware'] = {
                    'client_metrics': client_results,
                    'firewall_metrics': fw_metrics,
                    'system_metrics': system_metrics,
                    'firewall_mode': 'hardware',
                    'test_start_time': test_start_time.isoformat()
                }
            else:
                print("⚠️ Hardware firewall status unclear, running test anyway")
                test_start_time = datetime.now()
                client_results = self.run_benchmark_test(duration, port, skip_firewall_setup=True)
                system_metrics = self.collect_system_metrics_during_test('hardware')
                fw_metrics = self.collect_firewall_metrics(test_start_time, duration, 'hardware')
                results['hardware'] = {
                    'client_metrics': client_results,
                    'firewall_metrics': fw_metrics,
                    'system_metrics': system_metrics,
                    'firewall_mode': 'hardware',
                    'test_start_time': test_start_time.isoformat()
                }
        else:
            print(f"✗ Failed to enable hardware firewall: {hw_result.get('error')}")
            return None

        print(f"\n--- PHASE 2: SOFTWARE FIREWALL TEST ---")
        print("🔄 Enabling software firewall mode...")
        sw_result = self.control_zybo_firewall('enable_sw')
        if sw_result.get('success'):
            print("✓ Software firewall enable command sent")
            
            # Explicitly verify software mode is active
            print("🔍 Verifying software firewall mode...")
            mode_status = self.verify_firewall_mode('software')
            print(f"   {mode_status.get('message', 'Unknown status')}")
            
            if not mode_status.get('mode_correct', False):
                print("✗ Software firewall mode verification failed!")
                print("🔄 Attempting to restore hardware firewall...")
                self.control_zybo_firewall('enable_hw')
                return None
            
            # Software firewall setup is immediate (iptables rules), brief delay for rule application
            time.sleep(3)
            
            # Software firewall established, start HTTP test server
            print("🌐 Starting HTTP test server for software mode...")
            if not self.start_http_test_server('nf'):
                print("⚠️ HTTP server start failed, continuing with test anyway")
            
            # Record test start time for firewall metrics
            test_start_time = datetime.now()
            print(f"✓ Starting software firewall test at {test_start_time.strftime('%H:%M:%S')}")
            
            # Start client-side test in parallel and collect metrics during active period
            import threading
            
            # Start the benchmark test in a separate thread  
            test_thread = threading.Thread(target=lambda: setattr(self, '_benchmark_result_sw', 
                                          self.run_benchmark_test(duration, port, skip_firewall_setup=True)))
            test_thread.start()
            
            # Wait for test to ramp up, then collect system metrics during peak activity
            print("📊 Collecting software system metrics during active test...")
            time.sleep(15)  # Wait longer for iptables processing to reach sustained peak
            system_metrics = self.collect_system_metrics_during_test('software')
            
            # Wait for test to complete
            test_thread.join()
            client_results = self._benchmark_result_sw
            
            # Collect firewall-side performance metrics
            print("📊 Collecting software firewall metrics...")
            fw_metrics = self.collect_firewall_metrics(test_start_time, duration, 'software')
            
            # Combine client and firewall metrics
            results['software'] = {
                'client_metrics': client_results,
                'firewall_metrics': fw_metrics,
                'system_metrics': system_metrics,
                'firewall_mode': 'software',
                'test_start_time': test_start_time.isoformat()
            }
        else:
            print(f"✗ Failed to enable software firewall: {sw_result.get('error')}")
        
        # Restore hardware firewall
        print(f"\n--- RESTORING HARDWARE FIREWALL ---")
        self.control_zybo_firewall('enable_hw')
        
        # Analyze and compare firewall performance
        if 'hardware' in results and 'software' in results:
            print(f"\n--- PERFORMANCE COMPARISON ANALYSIS ---")
            self.analyze_firewall_comparison(results)
        
        # Generate comparison report
        comparison_report = {
            'test_type': 'hardware_vs_software_comparison',
            'timestamp': datetime.now().isoformat(),
            'duration_seconds': duration,
            'firewall_ip': system_status['firewall_ip'],
            'participating_pis': system_status['online_pis'],
            'results': results
        }
        
        return comparison_report
    
    def analyze_firewall_comparison(self, results):
        """Analyze and display firewall performance comparison"""
        hw_metrics = results['hardware'].get('firewall_metrics', {}).get('metrics', {})
        sw_metrics = results['software'].get('firewall_metrics', {}).get('metrics', {})
        
        # Parse CPU usage from improved system metrics with current usage methodology
        def parse_cpu_usage_current(system_metrics_data):
            import re
            
            if not system_metrics_data or not system_metrics_data.get('success'):
                return 0.0
            
            firewall_mode = system_metrics_data.get('firewall_mode', 'unknown')
            active_samples = system_metrics_data.get('active_samples', [])
            
            if firewall_mode == 'hardware':
                # Hardware: Parse direct hw-firewall process CPU from top -b -n 2
                cpu_values = []
                for sample in active_samples:
                    if 'hw-firewall CPU:' in sample:
                        # Extract CPU percentage: "hw-firewall CPU: 5.2%"
                        cpu_match = re.search(r'hw-firewall CPU:\s+([0-9.]+)%', sample)
                        if cpu_match:
                            cpu_val = float(cpu_match.group(1))
                            cpu_values.append(cpu_val)
                
                if cpu_values:
                    avg_cpu = sum(cpu_values) / len(cpu_values)
                    print(f"    🔍 {firewall_mode} CPU Analysis (CURRENT usage):")
                    print(f"       hw-firewall process: {cpu_values} -> avg: {avg_cpu:.1f}%")
                    if avg_cpu == 0.0:
                        print(f"       📝 Note: 0.0% may be rounding - process uses minimal CPU (~68KB RAM, always running)")
                        print(f"       📝 Process state: hw-firewall daemon maintains hardware rules but FPGA does packet processing")
                    return avg_cpu
            
            else:  # software firewall
                # Software: Parse system CPU from top -b -n 2 output
                cpu_values = []
                for sample in active_samples:
                    if 'Current System CPU' in sample:
                        # Look for the CPU line from top -b -n 2
                        cpu_line = re.search(r'CPU:.*?sirq', sample, re.DOTALL)
                        if cpu_line:
                            idle_match = re.search(r'([0-9.]+)%\s+idle', cpu_line.group(0))
                            if idle_match:
                                idle_pct = float(idle_match.group(1))
                                busy_pct = 100.0 - idle_pct
                                cpu_values.append(busy_pct)
                
                if cpu_values:
                    avg_cpu = sum(cpu_values) / len(cpu_values)
                    print(f"    🔍 {firewall_mode} CPU Analysis (CURRENT usage):")
                    print(f"       System CPU: {cpu_values} -> avg: {avg_cpu:.1f}% busy")
                    return avg_cpu
            
            print(f"    ❌ {firewall_mode} CPU: No valid samples found")
            return 0.0
        
        # Get CPU data from improved system metrics
        hw_system_data = results['hardware'].get('system_metrics', {})
        sw_system_data = results['software'].get('system_metrics', {})
        
        hw_cpu = parse_cpu_usage_current(hw_system_data)
        sw_cpu = parse_cpu_usage_current(sw_system_data)
        
        print(f"\n📊 FIREWALL PERFORMANCE COMPARISON:")
        print(f"{'='*60}")
        
        if hw_metrics and sw_metrics:
            # Get PPS data from client metrics (where the actual data is)
            hw_client_data = results['hardware'].get('client_metrics', {}).get('results', {})
            sw_client_data = results['software'].get('client_metrics', {}).get('results', {})
            
            # Get actual test duration first (needed for both HW and SW calculations)
            test_duration = 60  # Default test duration
            
            # Try to get actual test duration from various result locations
            if 'duration_seconds' in results:
                test_duration = results['duration_seconds']
            elif results.get('software', {}).get('firewall_metrics', {}).get('test_duration'):
                test_duration = results['software']['firewall_metrics']['test_duration']
            elif hasattr(results.get('software', {}), 'test_duration'):
                test_duration = results['software']['test_duration']
            
            # CORRECTED: Get PPS from Zybo-side metrics for fair comparison
            # Both hardware and software should measure packets actually processed by Zybo
            
            # Hardware firewall PPS from Zybo metrics - calculate from raw counters if needed
            hw_pps = hw_metrics.get('packets_per_second', 0)
            if hw_pps == 0.0:
                # Fallback: calculate from hardware counters and actual test duration
                hw_packets_processed = hw_metrics.get('hardware_counters', {}).get('hw_packets_processed', 0)
                if hw_packets_processed > 0:
                    hw_pps = hw_packets_processed / test_duration
            
            # Software firewall PPS from Zybo iptables metrics  
            sw_software_metrics = sw_metrics.get('software_metrics', {})
            sw_packets_processed = sw_software_metrics.get('packets_processed', 0)
                
            sw_pps = sw_packets_processed / test_duration if test_duration > 0 else 0
            
            print(f"📈 PACKET PROCESSING RATE (Zybo-side measurements):")
            print(f"  Hardware Firewall: {hw_pps:,.1f} PPS (from hw-firewall process)")
            print(f"  Software Firewall: {sw_pps:,.1f} PPS (from iptables counters)")
            print(f"  📝 Note: Both measurements taken from Zybo board, not Pi senders")
            
            if hw_pps > 0 and sw_pps > 0:
                performance_ratio = hw_pps / sw_pps
                print(f"  Performance Ratio: {performance_ratio:.2f}x faster (HW vs SW)")
                efficiency_gain = ((hw_pps - sw_pps) / sw_pps) * 100
                print(f"  Efficiency Gain: +{efficiency_gain:.1f}%")
            
            print(f"\n💻 CPU UTILIZATION:")
            print(f"  Hardware Firewall: {hw_cpu:.1f}% CPU")
            if hw_cpu == 0.0:
                print(f"    📝 Note: hw-firewall daemon runs continuously (68KB RAM) but FPGA handles packet processing")
            print(f"  Software Firewall: {sw_cpu:.1f}% CPU")
            
            if hw_cpu > 0 and sw_cpu > 0:
                cpu_efficiency = sw_cpu / hw_cpu
                print(f"  CPU Efficiency: {cpu_efficiency:.1f}x more efficient (HW vs SW)")
            
            # UIO Memory Usage Analysis
            print(f"\n💾 UIO MEMORY USAGE:")
            hw_uio_usage = self.parse_uio_memory_usage(hw_system_data)
            sw_uio_usage = self.parse_uio_memory_usage(sw_system_data)
            
            print(f"  Hardware Firewall:")
            print(f"    UIO Device Size: {hw_uio_usage.get('device_size', 'N/A')}")
            print(f"    UIO Memory Mapped: {hw_uio_usage.get('mapped_size', 'N/A')}")
            print(f"    Memory Range: {hw_uio_usage.get('mapping_range', 'N/A')}")
            
            print(f"  Software Firewall:")
            print(f"    UIO Device Size: {sw_uio_usage.get('device_size', 'N/A')}")
            print(f"    UIO Memory Mapped: {sw_uio_usage.get('mapped_size', 'N/A')}")
            print(f"    📝 Note: Software firewall does not use UIO interface")
            
            # Decision breakdown (if available)
            hw_allowed = hw_metrics.get('packets_allowed', 0)
            hw_blocked = hw_metrics.get('packets_blocked', 0)
            
            if hw_allowed > 0 or hw_blocked > 0:
                print(f"\n🔒 PACKET DECISION BREAKDOWN:")
                print(f"  Hardware - Allowed: {hw_allowed:,}, Blocked: {hw_blocked:,}")
                total_hw = hw_allowed + hw_blocked
                if total_hw > 0:
                    print(f"  Hardware - Allow Rate: {(hw_allowed/total_hw)*100:.1f}%")
        
        else:
            print("⚠️ Insufficient firewall metrics for comparison")
            if not hw_metrics:
                print("  Missing hardware firewall metrics")
            if not sw_metrics:
                print("  Missing software firewall metrics")
        
        print(f"{'='*60}")

    def parse_uio_memory_usage(self, system_metrics_data):
        """Parse UIO memory usage from system metrics data"""
        uio_info = {
            'device_size': 'N/A',
            'mapped_size': 'N/A', 
            'mapping_range': 'N/A'
        }
        
        if not system_metrics_data or not system_metrics_data.get('success'):
            return uio_info
        
        active_samples = system_metrics_data.get('active_samples', [])
        
        for sample in active_samples:
            if isinstance(sample, str):
                if 'uio_device_size:' in sample:
                    # Extract: "uio_device_size: 64 KB"
                    parts = sample.split('uio_device_size:')
                    if len(parts) > 1:
                        uio_info['device_size'] = parts[1].strip()
                
                elif 'uio_memory_mapped:' in sample:
                    # Extract: "uio_memory_mapped: 64 KB" or "uio_memory_mapped: 0 KB (software firewall)"
                    parts = sample.split('uio_memory_mapped:')
                    if len(parts) > 1:
                        uio_info['mapped_size'] = parts[1].strip()
                
                elif 'uio_mapping_range:' in sample:
                    # Extract: "uio_mapping_range: b6e25000-b6e35000"
                    parts = sample.split('uio_mapping_range:')
                    if len(parts) > 1:
                        uio_info['mapping_range'] = parts[1].strip()
        
        return uio_info

    def run_dual_firewall_test(self, duration=60, port=8080):
        """Test with both hardware and software firewalls active simultaneously"""
        print(f"\n{'='*80}")
        print(f"DUAL FIREWALL TEST - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"TESTING: Hardware + Software firewalls running simultaneously")
        print(f"{'='*80}")
        
        system_status = self.check_all_systems(port)
        
        if not system_status['zybo_online']:
            print("Error: Zybo not online. Cannot run dual firewall test.")
            return None
        
        if not system_status['online_pis']:
            print("Error: No Pis online. Cannot run dual firewall test.")
            return None
        
        print(f"\n--- SETTING UP DUAL FIREWALL MODE ---")
        
        # Step 1: Enable hardware firewall
        print("1. Enabling hardware firewall...")
        hw_result = self.control_zybo_firewall('enable_hw')
        if not hw_result.get('success'):
            print(f"✗ Failed to enable hardware firewall: {hw_result.get('error')}")
            return None
        
        time.sleep(3)
        
        # Step 2: Add software firewall WITHOUT killing hardware
        print("2. Adding software firewall (keeping hardware active)...")
        try:
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh.connect(
                self.zybo_config['ip'],
                username=self.zybo_config.get('user', 'root'),
                password=self.zybo_config.get('password', 'root'),
                timeout=10
            )
            
            # Enable iptables without killing hardware firewall
            command = '''echo "Adding software firewall to existing hardware..." && \
/sbin/modprobe iptable_filter 2>/dev/null && \
/sbin/modprobe ip_tables 2>/dev/null && \
/sbin/modprobe xt_tcpudp 2>/dev/null && \
/sbin/modprobe xt_conntrack 2>/dev/null && \
/usr/sbin/iptables -F && \
/usr/sbin/iptables -P INPUT DROP && \
/usr/sbin/iptables -P FORWARD DROP && \
/usr/sbin/iptables -P OUTPUT ACCEPT && \
/usr/sbin/iptables -A INPUT -i lo -j ACCEPT && \
/usr/sbin/iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT && \
/usr/sbin/iptables -A INPUT -p tcp --dport 22 -j ACCEPT && \
/usr/sbin/iptables -A INPUT -p icmp -j ACCEPT && \
echo "Software firewall added (hardware still running)"'''
            
            stdin, stdout, stderr = ssh.exec_command(command)
            output = stdout.read().decode().strip()
            error = stderr.read().decode().strip()
            ssh.close()
            
            print(f"✓ Software firewall added")
            if error:
                print(f"  Warnings: {error}")
                
        except Exception as e:
            print(f"✗ Failed to add software firewall: {e}")
            return None
        
        time.sleep(2)
        
        # Step 3: Verify dual mode
        print("3. Verifying dual firewall mode...")
        dual_status = self.verify_dual_firewall_mode()
        print(f"   {dual_status.get('message', 'Unknown status')}")
        
        if not dual_status.get('dual_active', False):
            print("✗ Dual firewall mode verification failed!")
            return None
        
        # Step 4: Run performance test
        print(f"\n--- DUAL FIREWALL PERFORMANCE TEST ---")
        test_start_time = datetime.now()
        print(f"✓ Starting dual firewall test at {test_start_time.strftime('%H:%M:%S')}")
        
        # Run test without firewall setup (since we manually set up dual mode)
        client_results = self.run_benchmark_test(duration, port, skip_firewall_setup=True)
        
        # Collect metrics
        print("📊 Collecting dual firewall metrics...")
        fw_metrics = self.collect_firewall_metrics(test_start_time, duration, 'dual')
        
        # Step 5: Restore hardware-only mode
        print(f"\n--- RESTORING HARDWARE-ONLY MODE ---")
        restore_result = self.control_zybo_firewall('enable_hw')
        if restore_result.get('success'):
            print("✓ Restored to hardware-only firewall mode")
        
        # Prepare results
        results = {
            'dual_firewall': {
                'client_metrics': client_results,
                'firewall_metrics': fw_metrics,
                'firewall_mode': 'dual',
                'test_start_time': test_start_time.isoformat(),
                'dual_status': dual_status
            }
        }
        
        # Analysis
        print(f"\n--- DUAL FIREWALL ANALYSIS ---")
        self.analyze_dual_firewall_results(results)
        
        # Generate report
        dual_report = {
            'test_type': 'dual_firewall_test',
            'timestamp': datetime.now().isoformat(),
            'duration_seconds': duration,
            'firewall_ip': system_status['firewall_ip'],
            'participating_pis': system_status['online_pis'],
            'results': results
        }
        
        return dual_report
    
    def verify_dual_firewall_mode(self):
        """Verify both hardware and software firewalls are active"""
        if not self.zybo_config:
            return {'error': 'No Zybo configuration'}
        
        try:
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh.connect(
                self.zybo_config['ip'],
                username=self.zybo_config.get('user', 'root'),
                password=self.zybo_config.get('password', 'root'),
                timeout=10
            )
            
            # Check hardware firewall
            stdin, stdout, stderr = ssh.exec_command("ps | grep 'hw-firewall.*daemon' | grep -v grep")
            hw_output = stdout.read().decode().strip()
            hw_running = len(hw_output) > 0
            hw_count = len(hw_output.split('\n')) if hw_output else 0
            
            # Check software firewall
            stdin, stdout, stderr = ssh.exec_command("/usr/sbin/iptables -L | grep DROP")
            sw_rules = stdout.read().decode().strip()
            sw_running = "DROP" in sw_rules and len(sw_rules) > 0
            
            ssh.close()
            
            status = {
                'hardware_running': hw_running,
                'hardware_processes': hw_count,
                'software_running': sw_running,
                'dual_active': hw_running and sw_running
            }
            
            if status['dual_active']:
                status['message'] = f"✓ DUAL MODE: Hardware firewall ({hw_count} process) + Software firewall (iptables DROP rules) both active"
            elif hw_running and not sw_running:
                status['message'] = f"⚠️ Hardware only: {hw_count} hw-firewall process, no iptables rules"
            elif sw_running and not hw_running:
                status['message'] = f"⚠️ Software only: iptables rules active, no hw-firewall process"
            else:
                status['message'] = f"✗ Neither firewall active"
            
            return status
            
        except Exception as e:
            return {'error': f'SSH verification failed: {str(e)}'}
    
    def analyze_dual_firewall_results(self, results):
        """Analyze dual firewall test results"""
        dual_data = results.get('dual_firewall', {})
        client_metrics = dual_data.get('client_metrics', {})
        dual_status = dual_data.get('dual_status', {})
        
        print(f"\n📊 DUAL FIREWALL PERFORMANCE ANALYSIS:")
        print(f"{'='*60}")
        
        if 'results' in client_metrics:
            total_pps = 0
            for pi_id, pi_result in client_metrics['results'].items():
                pps = pi_result.get('actual_pps', 0)
                total_pps += pps
                print(f"  {pi_id}: {pps:,.0f} PPS")
            
            print(f"\n🔥 DUAL FIREWALL TOTAL: {total_pps:,.0f} PPS")
            
            # Compare to typical single firewall performance
            print(f"\n📈 PERFORMANCE CONTEXT:")
            print(f"  Hardware-only typical: ~26,000 PPS")
            print(f"  Software-only typical: ~10,000 PPS")
            
            if total_pps > 26000:
                boost = total_pps / 26000
                print(f"  Dual mode boost: {boost:.2f}x vs hardware-only")
                print(f"  🚨 May indicate double processing/unfair advantage")
            elif total_pps < 10000:
                penalty = 10000 / total_pps
                print(f"  Dual mode penalty: {penalty:.2f}x slower than software-only")
                print(f"  🐌 Firewalls may be conflicting/interfering")
            else:
                print(f"  📊 Performance between single firewall modes")
        
        # Dual mode status
        print(f"\n🔧 DUAL MODE STATUS:")
        hw_processes = dual_status.get('hardware_processes', 0)
        sw_active = dual_status.get('software_running', False)
        print(f"  Hardware processes: {hw_processes}")
        print(f"  Software rules active: {sw_active}")
        
        print(f"{'='*60}")

    def generate_comparison_graphs(self, results, output_prefix="firewall_comparison"):
        """Generate matplotlib graphs for comparison test results"""
        try:
            import matplotlib.pyplot as plt
            import numpy as np
            from datetime import datetime
            import re
            
            # Color scheme (purple theme without yellow)
            PURPLE_DARK = '#663399'    # Main purple
            PURPLE_LIGHT = '#9966CC'   # Lighter purple  
            PURPLE_MEDIUM = '#7A4DB8'  # Medium purple for software
            PURPLE_ACCENT = "#C5B1EB"  # Light purple accent
            PURPLE_BG = '#F0F0F8'      # Even lighter purple background
            
            # Extract data
            hw_data = results.get('hardware', {})
            sw_data = results.get('software', {})
            
            hw_client = hw_data.get('client_metrics', {}).get('results', {})
            sw_client = sw_data.get('client_metrics', {}).get('results', {})
            
            hw_fw_metrics = hw_data.get('firewall_metrics', {}).get('metrics', {})
            sw_fw_metrics = sw_data.get('firewall_metrics', {}).get('metrics', {})
            
            # Extract system info for RAM/CPU data from improved metrics
            hw_system_data = hw_data.get('system_metrics', {})
            sw_system_data = sw_data.get('system_metrics', {})
            
            # Parse RAM and CPU data from improved system_data structure
            def parse_system_data_improved(system_data):
                ram_used = 0
                ram_total = 0
                cpu_usage = 0
                process_ram_rss = 0  # Process-specific memory
                process_ram_vsz = 0
                
                if system_data and system_data.get('success'):
                    # Get memory from memory_info field
                    memory_info = system_data.get('memory_info', '')
                    if memory_info:
                        mem_match = re.search(r'Mem:\s+(\d+)\s+(\d+)\s+\d+', memory_info)
                        if mem_match:
                            ram_total = int(mem_match.group(1)) / 1024  # Convert to MB
                            ram_used = int(mem_match.group(2)) / 1024
                    
                    # Get process-specific memory from active_samples
                    firewall_mode = system_data.get('firewall_mode', 'unknown')
                    active_samples = system_data.get('active_samples', [])
                    
                    if firewall_mode == 'hardware':
                        # Look for process memory info in samples (we'll add this to collection)
                        for sample in active_samples:
                            if 'process_memory_rss:' in sample:
                                rss_match = re.search(r'process_memory_rss:\s+([0-9.]+)', sample)
                                if rss_match:
                                    process_ram_rss = float(rss_match.group(1)) / 1024  # Convert KB to MB
                            if 'process_memory_vsz:' in sample:
                                vsz_match = re.search(r'process_memory_vsz:\s+([0-9.]+)', sample)
                                if vsz_match:
                                    process_ram_vsz = float(vsz_match.group(1)) / 1024  # Convert KB to MB
                    
                    # Get CPU from the improved CPU analysis (use the delta)
                    # This was already calculated in the analysis function
                    firewall_mode = system_data.get('firewall_mode', 'unknown')
                    baseline_cpu = system_data.get('baseline_cpu', '')
                    active_samples = system_data.get('active_samples', [])
                    
                    if baseline_cpu and active_samples:
                        # Parse baseline
                        baseline_idle = 100.0
                        idle_match = re.search(r'([0-9.]+)%\s+idle', baseline_cpu)
                        if idle_match:
                            baseline_idle = float(idle_match.group(1))
                        
                        # Parse active samples
                        active_usage_values = []
                        for sample in active_samples:
                            if 'CPU:' in sample:
                                cpu_line = re.search(r'CPU:.*?sirq', sample, re.DOTALL)
                                if cpu_line:
                                    idle_match = re.search(r'([0-9.]+)%\s+idle', cpu_line.group(0))
                                    if idle_match:
                                        active_idle = float(idle_match.group(1))
                                        active_usage = 100.0 - active_idle
                                        active_usage_values.append(active_usage)
                        
                        if active_usage_values:
                            avg_active_usage = sum(active_usage_values) / len(active_usage_values)
                            baseline_usage = 100.0 - baseline_idle
                            cpu_usage = max(0, avg_active_usage - baseline_usage)  # Delta
                
                return ram_used, ram_total, cpu_usage, process_ram_rss, process_ram_vsz
            
            # Use the SAME CPU calculation as the console output (duplicate function for graph)
            def parse_cpu_usage_current_graph(system_metrics_data):
                import re
                if not system_metrics_data or not system_metrics_data.get('success'):
                    return 0.0
                
                firewall_mode = system_metrics_data.get('firewall_mode', 'unknown')
                active_samples = system_metrics_data.get('active_samples', [])
                
                if firewall_mode == 'hardware':
                    # Hardware: Parse direct hw-firewall process CPU
                    cpu_values = []
                    for sample in active_samples:
                        if 'hw-firewall CPU:' in sample:
                            cpu_match = re.search(r'hw-firewall CPU:\s+([0-9.]+)%', sample)
                            if cpu_match:
                                cpu_values.append(float(cpu_match.group(1)))
                    return sum(cpu_values) / len(cpu_values) if cpu_values else 0.0
                
                else:  # software firewall
                    # Software: Parse system CPU from samples
                    cpu_values = []
                    for sample in active_samples:
                        if 'Current System CPU' in sample:
                            cpu_line = re.search(r'CPU:.*?sirq', sample, re.DOTALL)
                            if cpu_line:
                                idle_match = re.search(r'([0-9.]+)%\s+idle', cpu_line.group(0))
                                if idle_match:
                                    idle_pct = float(idle_match.group(1))
                                    cpu_values.append(100.0 - idle_pct)
                    return sum(cpu_values) / len(cpu_values) if cpu_values else 0.0
            
            hw_cpu_usage = parse_cpu_usage_current_graph(hw_system_data)
            sw_cpu_usage = parse_cpu_usage_current_graph(sw_system_data)
            
            # Parse RAM data separately (system and process-specific)
            hw_ram_used, hw_ram_total, _, hw_process_rss, hw_process_vsz = parse_system_data_improved(hw_system_data)  
            sw_ram_used, sw_ram_total, _, sw_process_rss, sw_process_vsz = parse_system_data_improved(sw_system_data)
            
            # Parse UIO memory data
            hw_uio_usage = self.parse_uio_memory_usage(hw_system_data)
            sw_uio_usage = self.parse_uio_memory_usage(sw_system_data)
            
            # Extract UIO sizes in MB
            hw_uio_size = 0
            sw_uio_size = 0
            
            if hw_uio_usage.get('mapped_size', 'N/A') != 'N/A':
                uio_text = hw_uio_usage['mapped_size']
                if 'KB' in uio_text:
                    # Extract number from "64 KB" format
                    import re
                    match = re.search(r'(\d+)', uio_text)
                    if match:
                        hw_uio_size = int(match.group(1)) / 1024  # Convert KB to MB
            
            if sw_uio_usage.get('mapped_size', 'N/A') != 'N/A':
                uio_text = sw_uio_usage['mapped_size']
                if 'KB' in uio_text and 'software firewall' not in uio_text:
                    import re
                    match = re.search(r'(\d+)', uio_text)
                    if match:
                        sw_uio_size = int(match.group(1)) / 1024  # Convert KB to MB
            
            # Performance comparison data
            hw_pps = 0
            sw_pps = 0
            
            for pi_result in hw_client.values():
                hw_pps += pi_result.get('actual_pps', 0)
            
            for pi_result in sw_client.values():
                sw_pps += pi_result.get('actual_pps', 0)
            
            if hw_pps == 0 or sw_pps == 0:
                print("⚠️  Insufficient data for graph generation")
                return
            
            # Only collect fresh latency metrics if we have zybo config (not for offline graph generation)
            latency_data = {}
            if hasattr(self, 'zybo_config') and self.zybo_config:
                print("📊 Collecting detailed latency metrics via SSH...")
                latency_data = self.collect_firewall_latency_metrics()
                print(f"🔍 Latency collection result: {latency_data}")
            else:
                # Use latency data from results if available
                print("📊 Using cached latency data from results file...")
                if 'hardware' in results and 'firewall_metrics' in results['hardware']:
                    hw_metrics = results['hardware']['firewall_metrics'].get('metrics', {})
                    
                    # Check for timing_metrics first (preferred)
                    if 'timing_metrics' in hw_metrics:
                        timing = hw_metrics['timing_metrics']
                        latency_data = {
                            'success': True,
                            'timing_metrics': timing
                        }
                        print(f"🔍 Found timing_metrics in cached data: {timing}")
                    # Fallback to individual latency fields
                    elif 'latency_ms' in hw_metrics:
                        latency_data = {
                            'min_latency': hw_metrics.get('min_latency_ms', 0),
                            'max_latency': hw_metrics.get('max_latency_ms', 0),
                            'avg_latency': hw_metrics.get('latency_ms', 0)
                        }
                        print(f"🔍 Found individual latency fields in cached data: {latency_data}")
                    else:
                        print("🔍 No latency data found in cached results")
                else:
                    print("🔍 No hardware metrics found in cached results")
            
            # Create figure with subplots (2x2 grid) - wider for better RAM chart readability
            fig, ((ax1, ax2), (ax3, ax4)) = plt.subplots(2, 2, figsize=(16, 9))
            fig.suptitle('Hardware vs Software Firewall Performance', fontsize=18, fontweight='bold', color=PURPLE_DARK)
            fig.patch.set_facecolor('white')
            
            # Add more spacing between subplots
            plt.subplots_adjust(left=0.08, bottom=0.08, right=0.95, top=0.92, wspace=0.25, hspace=0.35)
            
            # 1. Performance Bar Chart
            categories = ['Hardware\nFirewall', 'Software\nFirewall']
            pps_values = [hw_pps, sw_pps]
            colors = [PURPLE_DARK, PURPLE_MEDIUM]
            
            bars = ax1.bar(categories, pps_values, color=colors, alpha=0.8, edgecolor='black', linewidth=1.5)
            ax1.set_ylabel('Packets Per Second (PPS)', fontsize=12, fontweight='bold')
            ax1.set_title('Throughput Comparison', fontsize=14, fontweight='bold', color=PURPLE_DARK)
            ax1.grid(True, alpha=0.3)
            ax1.set_facecolor(PURPLE_BG)
            
            # Add value labels on bars
            for bar, value in zip(bars, pps_values):
                ax1.text(bar.get_x() + bar.get_width()/2, bar.get_height() + max(pps_values)*0.01,
                        f'{value:,.0f}', ha='center', va='bottom', fontweight='bold', fontsize=11)
            
            # Add performance ratio positioned over the hardware firewall bar
            ratio = hw_pps / sw_pps if sw_pps > 0 else 0
            # Position the text over the hardware firewall bar (first bar, index 0)
            hw_bar_center = bars[0].get_x() + bars[0].get_width()/2
            ax1.text(hw_bar_center, max(pps_values) * 0.8, f'{ratio:.2f}x faster', 
                    ha='center', fontsize=12, fontweight='bold',
                    bbox=dict(boxstyle="round,pad=0.3", facecolor=PURPLE_ACCENT, alpha=0.8))
            
            # Add buffer zone to prevent label clipping
            ax1.set_ylim(0, max(pps_values) * 1.15)
            
            # 2. Hardware Firewall Latency (Min, Max, Average) using SSH data
            if latency_data.get('success') and latency_data.get('timing_metrics'):
                timing = latency_data['timing_metrics']
                min_latency = timing.get('min_processing_time_us', 0)
                max_latency = timing.get('max_processing_time_us', 0)
                avg_latency = timing.get('avg_processing_time_us', 0)
                
                print(f"📊 Debug: Latency data - Min:{min_latency}, Avg:{avg_latency}, Max:{max_latency}")
                
                # Check if we have valid timing data (non-zero values)
                if min_latency > 0 or max_latency > 0 or avg_latency > 0:
                    timing_labels = ['Minimum', 'Average', 'Maximum']
                    timing_values = [min_latency, avg_latency, max_latency]
                    timing_colors = [PURPLE_LIGHT, PURPLE_DARK, '#4A0080']  # Purple gradient
                    
                    bars2 = ax2.bar(timing_labels, timing_values, color=timing_colors, alpha=0.8, edgecolor='black')
                    ax2.set_ylabel('Processing Time (μs)', fontsize=12, fontweight='bold')
                    ax2.set_title('Hardware Firewall Latency', fontsize=14, fontweight='bold', color=PURPLE_DARK)
                    ax2.grid(True, alpha=0.3)
                    ax2.set_facecolor(PURPLE_BG)
                    
                    # Add value labels
                    for bar, value in zip(bars2, timing_values):
                        if value > 0:
                            ax2.text(bar.get_x() + bar.get_width()/2, bar.get_height() + max(timing_values)*0.01,
                                    f'{value:.0f}μs', ha='center', va='bottom', fontweight='bold', fontsize=10)
                    
                    # Add buffer zone to prevent label clipping
                    ax2.set_ylim(0, max(timing_values) * 1.15)
                else:
                    # Show zero data message
                    ax2.text(0.5, 0.5, f'Hardware Timing Data\nAll Values Zero\nMin:{min_latency} Avg:{avg_latency} Max:{max_latency}\n(Timing counters not capturing μs-level processing)', 
                            transform=ax2.transAxes, ha='center', va='center', fontsize=10, color=PURPLE_DARK)
                    ax2.set_title('Hardware Firewall Latency (Zero Data)', fontsize=14, fontweight='bold', color=PURPLE_DARK)
                    ax2.set_facecolor(PURPLE_BG)
            else:
                error_msg = latency_data.get('error', 'Unknown error')
                raw_output = latency_data.get('raw_output', '')[:100]  # First 100 chars
                ax2.text(0.5, 0.5, f'Hardware Timing\nData Collection Failed\n{error_msg}\nRaw: {raw_output}...', 
                        transform=ax2.transAxes, ha='center', va='center', fontsize=9, color=PURPLE_DARK)
                ax2.set_title('Hardware Firewall Latency (Error)', fontsize=14, fontweight='bold', color=PURPLE_DARK)
                ax2.set_facecolor(PURPLE_BG)
            
            # 3. RAM Usage Comparison (System vs Process-Specific + UIO)
            if hw_ram_used > 0 or sw_ram_used > 0 or hw_process_rss > 0 or hw_uio_size > 0:
                ram_categories = []
                ram_used_values = []
                ram_colors = []
                
                if hw_ram_used > 0:
                    ram_categories.append('HW\nSystem')
                    ram_used_values.append(hw_ram_used)
                    ram_colors.append(PURPLE_DARK)
                
                if hw_process_rss > 0:
                    ram_categories.append('HW\nProcess')
                    ram_used_values.append(hw_process_rss)
                    ram_colors.append(PURPLE_LIGHT)
                
                # Add UIO memory for hardware firewall
                if hw_uio_size > 0:
                    ram_categories.append('HW\nUIO')
                    ram_used_values.append(hw_uio_size)
                    ram_colors.append('#FF9999')  # Light red for UIO
                
                if sw_ram_used > 0:
                    ram_categories.append('SW\nSystem')
                    ram_used_values.append(sw_ram_used)
                    ram_colors.append(PURPLE_MEDIUM)
                
                # Add UIO memory for software firewall (should be 0)
                ram_categories.append('SW\nUIO')
                ram_used_values.append(sw_uio_size)  # Should be 0
                ram_colors.append('#FFCCCC')  # Very light red for SW UIO (0)
                
                bars3 = ax3.bar(ram_categories, ram_used_values, color=ram_colors, alpha=0.8, edgecolor='black', width=0.6)
                ax3.set_ylabel('RAM Usage (MB)', fontsize=12, fontweight='bold')
                ax3.set_title('Memory Usage Comparison', fontsize=14, fontweight='bold', color=PURPLE_DARK)
                ax3.grid(True, alpha=0.3)
                ax3.set_facecolor(PURPLE_BG)
                
                # Improve x-axis label readability
                ax3.tick_params(axis='x', rotation=0, labelsize=9)
                ax3.set_ylim(0, max(ram_used_values) * 1.4)
                
                # Standardized labels on ALL bars with consistent formatting
                for i, (bar, value, category) in enumerate(zip(bars3, ram_used_values, ram_categories)):
                    height = bar.get_height()
                    
                    # Show all values consistently
                    if value >= 1.0:
                        # Large values: show in MB with 1 decimal
                        label_text = f'{value:.1f} MB'
                    elif value > 0:
                        # Small values: show with 3 decimals for precision
                        label_text = f'{value:.3f} MB'
                    else:
                        # Zero values: show as 0 MB
                        label_text = '0 MB'
                    
                    # Position label above bar with consistent spacing
                    label_y = height + max(ram_used_values) * 0.05
                    
                    # Use white background box for all labels for consistency
                    ax3.text(bar.get_x() + bar.get_width()/2., label_y,
                           label_text, ha='center', va='bottom', fontweight='bold', fontsize=8, 
                           bbox=dict(boxstyle="round,pad=0.15", facecolor='white', alpha=0.9, edgecolor='gray'))
                
                # Add buffer zone to prevent label clipping
                ax3.set_ylim(0, max(ram_used_values) * 1.4)
            else:
                ax3.text(0.5, 0.5, 'RAM Usage Data\nNot Available', 
                        transform=ax3.transAxes, ha='center', va='center', fontsize=12, color=PURPLE_DARK)
                ax3.set_title('Memory Usage Comparison', fontsize=14, fontweight='bold', color=PURPLE_DARK)
                ax3.set_facecolor(PURPLE_BG)
            
            # 4. CPU Usage Comparison (as percentage)
            if hw_cpu_usage >= 0 or sw_cpu_usage >= 0:  # Allow zero values
                cpu_categories = []
                cpu_percentages = []
                cpu_colors = []
                
                # CPU usage is already in percentage from top command
                if hw_cpu_usage >= 0:
                    cpu_categories.append('Hardware\nFirewall')
                    cpu_percentages.append(hw_cpu_usage)
                    cpu_colors.append(PURPLE_DARK)
                
                if sw_cpu_usage >= 0:
                    cpu_categories.append('Software\nFirewall')
                    cpu_percentages.append(sw_cpu_usage)
                    cpu_colors.append(PURPLE_MEDIUM)
                
                bars4 = ax4.bar(cpu_categories, cpu_percentages, color=cpu_colors, alpha=0.8, edgecolor='black')
                ax4.set_ylabel('CPU Utilization (%)', fontsize=12, fontweight='bold')
                ax4.set_title('CPU Usage Comparison', fontsize=14, fontweight='bold', color=PURPLE_DARK)
                ax4.grid(True, alpha=0.3)
                ax4.set_facecolor(PURPLE_BG)
                
                # Add value labels as percentages with improved positioning
                max_cpu = max(cpu_percentages) if cpu_percentages else 1
                for bar, value in zip(bars4, cpu_percentages):
                    # For very low values, position text with a minimum offset
                    # For higher values, use proportional spacing
                    if value < 1.0:
                        # Very low CPU: use fixed offset above the bar
                        text_y = max(value + 0.3, max_cpu * 0.1)
                    else:
                        # Normal CPU: proportional spacing
                        text_y = value + max_cpu * 0.02
                    
                    ax4.text(bar.get_x() + bar.get_width()/2, text_y,
                            f'{value:.1f}%', ha='center', va='bottom', fontweight='bold', fontsize=11)
                
                # Improved buffer zone calculation to accommodate text
                y_max = max_cpu * 1.3 if max_cpu > 0 else 5  # Ensure minimum height
                ax4.set_ylim(0, y_max)
            else:
                ax4.text(0.5, 0.5, 'CPU Usage Data\nNot Available', 
                        transform=ax4.transAxes, ha='center', va='center', fontsize=12, color=PURPLE_DARK)
                ax4.set_title('CPU Usage Comparison', fontsize=14, fontweight='bold', color=PURPLE_DARK)
                ax4.set_facecolor(PURPLE_BG)
            
            # Adjust layout normally
            plt.tight_layout()
            
            # Create output directory for images
            import os
            output_dir = "comparison_graphs"
            if not os.path.exists(output_dir):
                os.makedirs(output_dir)
                print(f"📁 Created output directory: {output_dir}")
            
            # Save only PNG (as requested)
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = os.path.join(output_dir, f"{output_prefix}_{timestamp}.png")
            plt.savefig(filename, dpi=300, bbox_inches='tight', facecolor='white')
            print(f"\n📊 Graph saved to: {filename}")
            
            plt.show()
            
            return filename
            
        except ImportError:
            print("⚠️  matplotlib not available. Install with: pip install matplotlib")
            return None
        except Exception as e:
            print(f"⚠️  Error generating graphs: {e}")
            return None

def cleanup_temporary_files():
    """Clean up temporary files created during testing"""
    import os
    import glob
    
    # List of temporary file patterns to clean up
    temp_patterns = [
        "*.json.tmp",
        "temp_*.json", 
        "*_temp.json",
        "firewall_*.tmp",
        "comparison_*.tmp",
        "test_output_*.tmp"
    ]
    
    cleanup_count = 0
    print("\n🧹 Cleaning up temporary files...")
    
    for pattern in temp_patterns:
        for filepath in glob.glob(pattern):
            try:
                os.remove(filepath)
                print(f"   Removed: {filepath}")
                cleanup_count += 1
            except OSError as e:
                print(f"   ⚠️  Could not remove {filepath}: {e}")
    
    # Clean up any matplotlib temp files
    mpl_temp_patterns = [
        "matplotlib-*",
        "tmp*.png",
        "temp_plot_*.png"
    ]
    
    for pattern in mpl_temp_patterns:
        for filepath in glob.glob(pattern):
            try:
                os.remove(filepath)
                print(f"   Removed matplotlib temp: {filepath}")
                cleanup_count += 1
            except OSError as e:
                print(f"   ⚠️  Could not remove {filepath}: {e}")
    
    if cleanup_count > 0:
        print(f"✅ Cleaned up {cleanup_count} temporary file(s)")
    else:
        print("✅ No temporary files found to clean up")

def main():
    parser = argparse.ArgumentParser(description='Firewall Test Coordinator')
    parser.add_argument('--config', help='JSON config file with Pi and Zybo IPs')
    parser.add_argument('--pi1', help='Pi1 IP address')
    parser.add_argument('--pi2', help='Pi2 IP address') 
    parser.add_argument('--pi3', help='Pi3 IP address')
    parser.add_argument('--pi4', help='Pi4 IP address')
    parser.add_argument('--zybo-ip', help='Zybo firewall IP address')
    parser.add_argument('--zybo-user', default='root', help='Zybo SSH username')
    parser.add_argument('--zybo-password', default='root', help='Zybo SSH password')
    parser.add_argument('--port', type=int, default=8080, help='Pi HTTP server port')
    parser.add_argument('--test', choices=['coordinated', 'benchmark', 'latency', 'throughput', 'stress', 'full', 'status', 'comparison', 'dual'],
                       default='status', help='Test to run')
    parser.add_argument('--duration', type=int, default=60, help='Test duration (seconds)')
    parser.add_argument('--output', help='Output JSON file')
    parser.add_argument('--graphs', action='store_true', help='Generate matplotlib graphs for comparison results')
    
    parser.add_argument('--zybo-action', choices=['start', 'stop', 'restart', 'status', 'enable_hw', 'enable_sw'], 
                       help='Zybo firewall control action')
    
    args = parser.parse_args()
    
    # Build Pi configuration
    pi_configs = {}
    zybo_config = None
    
    if args.config:
        with open(args.config, 'r') as f:
            config_data = json.load(f)
            # Separate Pi and Zybo configs
            for key, value in config_data.items():
                if key.startswith('pi'):
                    pi_configs[key] = value
                elif key == 'zybo' and isinstance(value, dict):
                    zybo_config = value
                elif key == 'zybo_ip':
                    zybo_config = {'ip': value}
    else:
        if args.pi1: pi_configs['pi1'] = args.pi1
        if args.pi2: pi_configs['pi2'] = args.pi2  
        if args.pi3: pi_configs['pi3'] = args.pi3
        if args.pi4: pi_configs['pi4'] = args.pi4
        
        if args.zybo_ip:
            zybo_config = {
                'ip': args.zybo_ip,
                'user': args.zybo_user,
                'password': args.zybo_password
            }
    
    if not pi_configs:
        print("Error: No Pi configurations provided!")
        print("Use --pi1, --pi2, --pi3, --pi4 options or --config file")
        return
    
    coordinator = TestCoordinator(pi_configs, zybo_config)
    
    # Handle Zybo control actions
    if args.zybo_action:
        if not zybo_config:
            print("Error: Zybo configuration required for firewall control")
            return
        
        print(f"Controlling Zybo firewall: {args.zybo_action}")
        result = coordinator.control_zybo_firewall(args.zybo_action)
        print(json.dumps(result, indent=2))
        return
    
    if args.test == 'status':
        coordinator.check_all_systems(args.port)
        return
    
    # Run the requested test
    if args.test == 'coordinated':
        results = coordinator.run_coordinated_test(args.duration, args.port)
    elif args.test == 'benchmark':
        results = coordinator.run_benchmark_test(args.duration, args.port)
    elif args.test == 'comparison':
        results = coordinator.run_comparison_test(args.duration, args.port)
        
        # Generate graphs if requested
        if args.graphs and results and 'results' in results:
            coordinator.generate_comparison_graphs(results['results'])
    elif args.test == 'dual':
        results = coordinator.run_dual_firewall_test(args.duration, args.port)
    elif args.test == 'throughput':
        # Use proper HTTP packet throughput testing via Go tester
        results = coordinator.run_individual_tests('throughput', {'duration': args.duration}, args.port)
    else:
        params = {}
        if args.test in ['stress', 'coordinated']:
            params['duration'] = args.duration
        results = coordinator.run_individual_tests(args.test, params, args.port)
    
    if results:
        print(f"\n{'='*60}")
        print("TEST SUMMARY")
        print(f"{'='*60}")
        print(json.dumps(results, indent=2))
        
        if args.output:
            with open(args.output, 'w') as f:
                json.dump(results, f, indent=2)
            print(f"\nResults saved to: {args.output}")
    
    # Clean up temporary files at the end
    cleanup_temporary_files()

if __name__ == "__main__":
    main()