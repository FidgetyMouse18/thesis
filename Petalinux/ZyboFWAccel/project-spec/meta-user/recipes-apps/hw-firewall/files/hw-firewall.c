#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <stdint.h>
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <netinet/tcp.h>
#include <linux/udp.h>
#include <linux/ip.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/stat.h>
#include <syslog.h>
#include <time.h>
#include <stdarg.h>
#include <sys/time.h>
#include <pthread.h>

#define UIO_DEVICE "/dev/uio0"
#define FW_BASE_SIZE 0x10000

#define CTRL_REG            0x0000
#define STATUS_REG          0x0004
#define PACKET_LEN_REG      0x0008
#define PACKETS_PROC_REG    0x000C
#define DROP_COUNT_REG      0x0010
#define PASS_COUNT_REG      0x0014

#define PACKET_BUFFER_BASE  0x0100
#define PACKET_BUFFER_SIZE  1522
#define ANALYSIS_BUFFER_SIZE 256

#define PARSED_DST_IP_REG   0x0200
#define PARSED_DST_PORT_REG 0x0204
#define PARSED_PROTOCOL_REG 0x0208
#define RULE_MATCHED_REG    0x020C
#define PARSE_STATE_REG     0x0210

#define RULE_BASE           0x1000

#define CTRL_ENABLE         (1 << 0)
#define CTRL_PROCESS        (1 << 1)
#define CTRL_CLEAR_STATS    (1 << 2)

#define STATUS_READY        (1 << 0)
#define STATUS_DECISION_VALID (1 << 1)
#define STATUS_DECISION     (1 << 2)
#define STATUS_PROCESSING   (1 << 3)

#define RULE_VALID          (1 << 16)
#define RULE_IP_WILD        (1 << 22)
#define RULE_MATCH_DST      (1 << 23)
#define RULE_ACTION         (1 << 24)

typedef struct {
    int uio_fd;
    void *uio_ptr;
} firewall_t;

typedef struct {
    uint64_t total_packets;
    uint64_t packets_passed;
    uint64_t packets_dropped;
    uint64_t total_bytes;
    uint64_t bytes_passed;
    uint64_t bytes_dropped;
    
    uint64_t total_processing_time_us;
    uint64_t min_processing_time_us;
    uint64_t max_processing_time_us;
    
    double packets_per_second;
    double mbps_throughput;
    double mbps_passed;
    double mbps_dropped;
    
    struct timeval start_time;
    struct timeval last_update;
    
    uint32_t hw_packets_processed;
    uint32_t hw_packets_passed;
    uint32_t hw_packets_dropped;
} performance_metrics_t;

volatile int server_running = 1;
firewall_t g_firewall;
performance_metrics_t g_metrics = {0};

typedef enum {
    HTTP_MODE_HARDWARE_FILTERED,
    HTTP_MODE_NETFILTER_ALL
} http_mode_t;

typedef struct {
    int server_fd;
    int port;
    bool running;
    pthread_t thread;
    http_mode_t mode;
    unsigned long requests_served;
    unsigned long bytes_served;
} http_server_t;
bool manual_step_mode = false;
bool verbose_mode = false;
bool daemon_mode = false;
bool stop_threads = false;
FILE *log_file = NULL;
const char *log_path = "/var/log/hw-firewall.log";

void fw_log(const char *level, const char *format, ...);
uint32_t fw_read_reg(firewall_t *fw, uint32_t offset);
void write_metrics_to_file(void);
void http_server_stop(http_server_t *server);
void *http_server_thread(void *arg);
void *hardware_packet_thread(void *arg);
void handle_http_request(int client_fd, http_server_t *server);
void notify_http_server_decision(http_server_t *server, uint32_t src_ip, uint16_t src_port, int allowed);

void init_performance_metrics() {
    memset(&g_metrics, 0, sizeof(performance_metrics_t));
    gettimeofday(&g_metrics.start_time, NULL);
    g_metrics.last_update = g_metrics.start_time;
    g_metrics.min_processing_time_us = UINT64_MAX;
    g_metrics.max_processing_time_us = 0;
    fw_log("INFO", "Performance metrics initialized");
}

uint64_t time_diff_us(struct timeval *start, struct timeval *end) {
    return (end->tv_sec - start->tv_sec) * 1000000ULL + (end->tv_usec - start->tv_usec);
}

void update_performance_metrics(bool packet_allowed, int packet_size, uint64_t processing_time_us) {
    struct timeval now;
    gettimeofday(&now, NULL);
    
    g_metrics.total_packets++;
    g_metrics.total_bytes += packet_size;
    g_metrics.total_processing_time_us += processing_time_us;
    
    if (packet_allowed) {
        g_metrics.packets_passed++;
        g_metrics.bytes_passed += packet_size;
    } else {
        g_metrics.packets_dropped++;
        g_metrics.bytes_dropped += packet_size;
    }
    
    if (processing_time_us < g_metrics.min_processing_time_us) {
        g_metrics.min_processing_time_us = processing_time_us;
    }
    if (processing_time_us > g_metrics.max_processing_time_us) {
        g_metrics.max_processing_time_us = processing_time_us;
    }
    
    uint64_t time_since_last_update = time_diff_us(&g_metrics.last_update, &now);
    if (time_since_last_update >= 1000000) {
        uint64_t total_time = time_diff_us(&g_metrics.start_time, &now);
        if (total_time > 0) {
            g_metrics.packets_per_second = (double)g_metrics.total_packets * 1000000.0 / total_time;
            g_metrics.mbps_throughput = ((double)g_metrics.total_bytes * 8.0 * 1000000.0) / (total_time * 1000000.0);
            g_metrics.mbps_passed = ((double)g_metrics.bytes_passed * 8.0 * 1000000.0) / (total_time * 1000000.0);
            g_metrics.mbps_dropped = ((double)g_metrics.bytes_dropped * 8.0 * 1000000.0) / (total_time * 1000000.0);
        }
        g_metrics.last_update = now;
    }
}

void read_hardware_metrics() {
    g_metrics.hw_packets_processed = fw_read_reg(&g_firewall, PACKETS_PROC_REG);
    g_metrics.hw_packets_passed = fw_read_reg(&g_firewall, PASS_COUNT_REG);
    g_metrics.hw_packets_dropped = fw_read_reg(&g_firewall, DROP_COUNT_REG);
}

void print_performance_stats() {
    read_hardware_metrics();
    
    struct timeval now;
    gettimeofday(&now, NULL);
    uint64_t total_time_us = time_diff_us(&g_metrics.start_time, &now);
    double total_time_sec = total_time_us / 1000000.0;
    
    printf("\n═══════════════════════════════════════════════════════════════\n");
    printf("🚀 HARDWARE FIREWALL PERFORMANCE METRICS\n");
    printf("═══════════════════════════════════════════════════════════════\n");
    
    printf("📊 Software-side Metrics (packet processing loop):\n");
    printf("   Total packets processed: %llu\n", g_metrics.total_packets);
    printf("   Packets passed:          %llu (%.1f%%)\n", 
           g_metrics.packets_passed, 
           g_metrics.total_packets > 0 ? (double)g_metrics.packets_passed * 100.0 / g_metrics.total_packets : 0.0);
    printf("   Packets dropped:         %llu (%.1f%%)\n", 
           g_metrics.packets_dropped,
           g_metrics.total_packets > 0 ? (double)g_metrics.packets_dropped * 100.0 / g_metrics.total_packets : 0.0);
    printf("   Total bytes processed:   %llu (%.2f MB)\n", g_metrics.total_bytes, g_metrics.total_bytes / 1048576.0);
    printf("   Bytes passed:            %llu (%.2f MB)\n", g_metrics.bytes_passed, g_metrics.bytes_passed / 1048576.0);
    printf("   Bytes dropped:           %llu (%.2f MB)\n", g_metrics.bytes_dropped, g_metrics.bytes_dropped / 1048576.0);
    
    printf("\n⏱️  Timing Performance:\n");
    printf("   Runtime:                 %.2f seconds\n", total_time_sec);
    if (g_metrics.total_packets > 0) {
        printf("   Avg processing time:     %.2f μs/packet\n", 
               (double)g_metrics.total_processing_time_us / g_metrics.total_packets);
        printf("   Min processing time:     %llu μs\n", 
               g_metrics.min_processing_time_us == UINT64_MAX ? 0 : g_metrics.min_processing_time_us);
        printf("   Max processing time:     %llu μs\n", g_metrics.max_processing_time_us);
    }
    
    printf("\n🌡️  Throughput Metrics:\n");
    printf("   Packet rate:             %.2f packets/sec\n", g_metrics.packets_per_second);
    printf("   Total throughput:        %.2f Mbps\n", g_metrics.mbps_throughput);
    printf("   Passed throughput:       %.2f Mbps\n", g_metrics.mbps_passed);
    printf("   Dropped throughput:      %.2f Mbps\n", g_metrics.mbps_dropped);
    
    printf("\n🔧 Hardware Register Counters:\n");
    printf("   HW packets processed:    %u\n", g_metrics.hw_packets_processed);
    printf("   HW packets passed:       %u\n", g_metrics.hw_packets_passed);
    printf("   HW packets dropped:      %u\n", g_metrics.hw_packets_dropped);
    
    printf("\n🔍 Software vs Hardware Comparison:\n");
    if (g_metrics.hw_packets_processed != g_metrics.total_packets) {
        printf("   ⚠️  Packet count mismatch: SW=%llu, HW=%u (diff=%lld)\n", 
               g_metrics.total_packets, g_metrics.hw_packets_processed,
               (long long)g_metrics.total_packets - g_metrics.hw_packets_processed);
    } else {
        printf("   ✅ Packet counts match: %llu packets\n", g_metrics.total_packets);
    }
    
    if (g_metrics.hw_packets_passed != g_metrics.packets_passed) {
        printf("   ⚠️  Passed count mismatch: SW=%llu, HW=%u (diff=%lld)\n", 
               g_metrics.packets_passed, g_metrics.hw_packets_passed,
               (long long)g_metrics.packets_passed - g_metrics.hw_packets_passed);
    } else {
        printf("   ✅ Passed counts match: %llu packets\n", g_metrics.packets_passed);
    }
    
    printf("═══════════════════════════════════════════════════════════════\n\n");
}

void export_metrics_json(char *buffer, size_t buffer_size) {
    read_hardware_metrics();
    
    struct timeval now;
    gettimeofday(&now, NULL);
    uint64_t total_time_us = time_diff_us(&g_metrics.start_time, &now);
    double total_time_sec = total_time_us / 1000000.0;
    
    snprintf(buffer, buffer_size,
        "{\n"
        "  \"firewall_type\": \"hardware\",\n"
        "  \"software_metrics\": {\n"
        "    \"total_packets\": %llu,\n"
        "    \"packets_passed\": %llu,\n"
        "    \"packets_dropped\": %llu,\n"
        "    \"total_bytes\": %llu,\n"
        "    \"bytes_passed\": %llu,\n"
        "    \"bytes_dropped\": %llu,\n"
        "    \"runtime_seconds\": %.2f,\n"
        "    \"packets_per_second\": %.2f,\n"
        "    \"mbps_throughput\": %.2f,\n"
        "    \"mbps_passed\": %.2f,\n"
        "    \"mbps_dropped\": %.2f\n"
        "  },\n"
        "  \"timing_metrics\": {\n"
        "    \"avg_processing_time_us\": %.2f,\n"
        "    \"min_processing_time_us\": %llu,\n"
        "    \"max_processing_time_us\": %llu,\n"
        "    \"total_processing_time_us\": %llu\n"
        "  },\n"
        "  \"hardware_counters\": {\n"
        "    \"hw_packets_processed\": %u,\n"
        "    \"hw_packets_passed\": %u,\n"
        "    \"hw_packets_dropped\": %u\n"
        "  },\n"
        "  \"validation\": {\n"
        "    \"sw_hw_packet_match\": %s,\n"
        "    \"sw_hw_passed_match\": %s\n"
        "  }\n"
        "}",
        g_metrics.total_packets,
        g_metrics.packets_passed,
        g_metrics.packets_dropped,
        g_metrics.total_bytes,
        g_metrics.bytes_passed,
        g_metrics.bytes_dropped,
        total_time_sec,
        g_metrics.packets_per_second,
        g_metrics.mbps_throughput,
        g_metrics.mbps_passed,
        g_metrics.mbps_dropped,
        g_metrics.total_packets > 0 ? (double)g_metrics.total_processing_time_us / g_metrics.total_packets : 0.0,
        g_metrics.min_processing_time_us == UINT64_MAX ? 0 : g_metrics.min_processing_time_us,
        g_metrics.max_processing_time_us,
        g_metrics.total_processing_time_us,
        g_metrics.hw_packets_processed,
        g_metrics.hw_packets_passed,
        g_metrics.hw_packets_dropped,
        (g_metrics.hw_packets_processed == g_metrics.total_packets) ? "true" : "false",
        (g_metrics.hw_packets_passed == g_metrics.packets_passed) ? "true" : "false"
    );
}

void fw_log(const char *level, const char *format, ...) {
    va_list args;
    time_t now;
    char timestamp[64];
    
    time(&now);
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", localtime(&now));
    
    if (daemon_mode && log_file) {
        fprintf(log_file, "[%s] %s: ", timestamp, level);
        va_start(args, format);
        vfprintf(log_file, format, args);
        va_end(args);
        fprintf(log_file, "\n");
        fflush(log_file);
    } else {
        printf("[%s] %s: ", timestamp, level);
        va_start(args, format);
        vprintf(format, args);
        va_end(args);
        printf("\n");
        fflush(stdout);
    }
}

void signal_handler(int sig) {
    server_running = 0;
    fw_log("INFO", "Received signal %d, shutting down firewall", sig);
    if (daemon_mode && log_file) {
        fclose(log_file);
        log_file = NULL;
    }
}

int daemonize() {
    pid_t pid, sid;
    
    pid = fork();
    if (pid < 0) {
        perror("fork failed");
        return -1;
    }
    
    if (pid > 0) {
        exit(0);
    }
    
    sid = setsid();
    if (sid < 0) {
        perror("setsid failed");
        return -1;
    }
    
    if (chdir("/") < 0) {
        perror("chdir failed");
        return -1;
    }
    
    close(STDIN_FILENO);
    close(STDOUT_FILENO);
    close(STDERR_FILENO);
    
    log_file = fopen(log_path, "a");
    if (!log_file) {
        syslog(LOG_ERR, "Failed to open log file %s", log_path);
        return -1;
    }
    
    daemon_mode = true;
    fw_log("INFO", "Hardware firewall daemon started");
    
    return 0;
}

int fw_init(firewall_t *fw) {
    fw_log("INFO", "Initializing AXI4-Lite hardware firewall interface");
    
    fw->uio_fd = open(UIO_DEVICE, O_RDWR);
    if (fw->uio_fd < 0) {
        fw_log("ERROR", "Failed to open UIO device %s: %s", UIO_DEVICE, strerror(errno));
        return -1;
    }
    
    fw->uio_ptr = mmap(NULL, FW_BASE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fw->uio_fd, 0);
    if (fw->uio_ptr == MAP_FAILED) {
        fw_log("ERROR", "Failed to mmap UIO device: %s", strerror(errno));
        close(fw->uio_fd);
        return -1;
    }
    
    fw_log("INFO", "Hardware firewall mapped successfully at %p", fw->uio_ptr);
    return 0;
}

uint32_t fw_read_reg(firewall_t *fw, uint32_t offset) {
    volatile uint32_t *reg = (volatile uint32_t *)((char *)fw->uio_ptr + offset);
    return *reg;
}

void fw_write_reg(firewall_t *fw, uint32_t offset, uint32_t value) {
    volatile uint32_t *reg = (volatile uint32_t *)((char *)fw->uio_ptr + offset);
    *reg = value;
}

void wait_for_user_input(const char* message) {
    if (manual_step_mode) {
        printf("\n🔹 %s", message);
        printf("Press ENTER to continue, 'q' to quit manual mode, 's' to show stats: ");
        fflush(stdout);
        
        char c = getchar();
        if (c == 'q' || c == 'Q') {
            manual_step_mode = false;
            printf("Manual step mode disabled.\n");
        } else if (c == 's' || c == 'S') {
            printf("\n=== Hardware State ===\n");
            uint32_t status = fw_read_reg(&g_firewall, STATUS_REG);
            uint32_t processed = fw_read_reg(&g_firewall, PACKETS_PROC_REG);
            uint32_t dropped = fw_read_reg(&g_firewall, DROP_COUNT_REG);
            uint32_t passed = fw_read_reg(&g_firewall, PASS_COUNT_REG);
            printf("Status: 0x%08x (ready=%d, decision_valid=%d, decision=%d, processing=%d)\n",
                   status, !!(status & STATUS_READY), !!(status & STATUS_DECISION_VALID),
                   !!(status & STATUS_DECISION), !!(status & STATUS_PROCESSING));
            printf("Packets: processed=%u, passed=%u, dropped=%u\n", processed, passed, dropped);
            printf("=====================\n");
            getchar();
        }
    }
}

void fw_add_rule(firewall_t *fw, int rule_idx, uint32_t ip_addr, uint16_t port, bool allow, bool match_dst) {
    if (rule_idx >= 8) return;
    
    uint32_t rule_ip_offset = RULE_BASE + (rule_idx * 8);
    uint32_t rule_misc_offset = RULE_BASE + (rule_idx * 8) + 4;
    
    fw_write_reg(fw, rule_ip_offset, ip_addr);
    
    uint32_t misc_val = RULE_VALID | port;
    if (ip_addr == 0) misc_val |= RULE_IP_WILD;
    if (allow) misc_val |= RULE_ACTION;
    if (match_dst) misc_val |= RULE_MATCH_DST;
    
    fw_write_reg(fw, rule_misc_offset, misc_val);
    
    printf("Rule %d: %s IP=%s Port=%d Action=%s\n", 
           rule_idx,
           match_dst ? "DST" : "SRC",
           ip_addr == 0 ? "any" : inet_ntoa(*(struct in_addr*)&ip_addr),
           port == 0 ? -1 : port,
           allow ? "ALLOW" : "DENY");
    
    usleep(1000);
}

void fw_add_rule_legacy(firewall_t *fw, int rule_idx, uint32_t ip_addr, uint16_t port, bool allow) {
    fw_add_rule(fw, rule_idx, ip_addr, port, allow, true);
}

void fw_remove_rule(firewall_t *fw, int rule_idx) {
    if (rule_idx >= 8) {
        printf("❌ Invalid rule index %d (max 7)\n", rule_idx);
        return;
    }
    
    uint32_t rule_ip_offset = RULE_BASE + (rule_idx * 8);
    uint32_t rule_misc_offset = RULE_BASE + (rule_idx * 8) + 4;
    
    fw_write_reg(fw, rule_ip_offset, 0);
    fw_write_reg(fw, rule_misc_offset, 0);
    
    printf("🗑️  Removed rule %d\n", rule_idx);
    usleep(1000);
}

typedef struct {
    int rule_idx;
    uint32_t ip_addr;
    uint16_t port;
    bool allow;
    bool active;
    bool match_dst;
} firewall_rule_t;

firewall_rule_t fw_get_rule(firewall_t *fw, int rule_idx) {
    firewall_rule_t rule = {0};
    
    if (rule_idx >= 8) return rule;
    
    uint32_t rule_ip_offset = RULE_BASE + (rule_idx * 8);
    uint32_t rule_misc_offset = RULE_BASE + (rule_idx * 8) + 4;
    
    rule.rule_idx = rule_idx;
    rule.ip_addr = fw_read_reg(fw, rule_ip_offset);
    
    uint32_t misc_value = fw_read_reg(fw, rule_misc_offset);
    rule.port = misc_value & 0xFFFF;
    rule.allow = (misc_value & RULE_ACTION) != 0;
    rule.active = (misc_value & RULE_VALID) != 0;
    rule.match_dst = (misc_value & RULE_MATCH_DST) != 0;
    
    return rule;
}

int fw_list_rules(firewall_t *fw) {
    int active_count = 0;
    
    printf("\n📋 Current Firewall Rules (from hardware registers):\n");
    printf("═══════════════════════════════════════════════════════════════════════\n");
    printf("Rule  Dir  IP Address      Port   Action   Status\n");
    printf("───────────────────────────────────────────────────────────────────────\n");
    
    for (int i = 0; i < 8; i++) {
        firewall_rule_t rule = fw_get_rule(fw, i);
        if (rule.active) {
            printf("%-4d  %-3s  %-13s  %-5d  %-7s  ACTIVE\n", 
                   i,
                   rule.match_dst ? "DST" : "SRC",
                   rule.ip_addr == 0 ? "ANY" : inet_ntoa(*(struct in_addr*)&rule.ip_addr),
                   rule.port == 0 ? -1 : rule.port,
                   rule.allow ? "ALLOW" : "DENY");
            active_count++;
        } else {
            printf("%-4d  %-3s  %-13s  %-5s  %-7s  EMPTY\n", i, "-", "-", "-", "-");
        }
    }
    
    printf("═══════════════════════════════════════════════════════════════════════\n");
    printf("Active rules: %d/8\n", active_count);
    printf("Legend: DST = match destination IP+port, SRC = match source IP+port\n\n");
    
    return active_count;
}

void fw_clear_all_rules(firewall_t *fw) {
    printf("🧹 Clearing all firewall rules...\n");
    for (int i = 0; i < 8; i++) {
        fw_remove_rule(fw, i);
    }
    printf("✅ All rules cleared\n");
}

int fw_find_free_slot(firewall_t *fw) {
    for (int i = 0; i < 8; i++) {
        firewall_rule_t rule = fw_get_rule(fw, i);
        if (!rule.active) {
            return i;
        }
    }
    return -1;
}

int fw_add_rule_auto(firewall_t *fw, uint32_t ip_addr, uint16_t port, bool allow) {
    int slot = fw_find_free_slot(fw);
    if (slot < 0) {
        printf("❌ Error: No free rule slots available (8/8 rules active)\n");
        return -1;
    }
    
    fw_add_rule_legacy(fw, slot, ip_addr, port, allow);
    return slot;
}

int fw_add_rule_auto_dir(firewall_t *fw, uint32_t ip_addr, uint16_t port, bool allow, bool match_dst) {
    int slot = fw_find_free_slot(fw);
    if (slot < 0) {
        printf("❌ Error: No free rule slots available (8/8 rules active)\n");
        return -1;
    }
    
    fw_add_rule(fw, slot, ip_addr, port, allow, match_dst);
    return slot;
}

void fw_configure_validated_rules(firewall_t *fw) {
    printf("Configuring validated firewall rules (matches working testbench)...\n");
    
    for (int i = 0; i < 8; i++) {
        fw_write_reg(fw, RULE_BASE + (i * 8), 0);
        fw_write_reg(fw, RULE_BASE + (i * 8) + 4, 0);
    }
    
    fw_write_reg(fw, CTRL_REG, CTRL_CLEAR_STATS);
    usleep(5000);
    
    fw_add_rule_legacy(fw, 0, 0, 22, true);
    
    fw_add_rule_legacy(fw, 1, 0, 80, true);
    
    fw_add_rule_legacy(fw, 2, 0, 443, true);
    
    fw_add_rule(fw, 3, 0, 22, true, false);
    
    fw_add_rule(fw, 4, 0, 80, true, false);
    
    fw_add_rule(fw, 5, 0, 443, true, false);
    
    printf("✅ Validated hardware rules configured (SSH+HTTP+HTTPS allowed, mixed src/dst directions, hardware defaults to DENY)\n");
    usleep(10000);
}

void debug_hardware_status(firewall_t *fw, uint32_t status) {
    printf("Hardware Status: 0x%08X\n", status);
    printf("  Ready: %s\n", (status & STATUS_READY) ? "YES" : "NO");
    printf("  Decision Valid: %s\n", (status & STATUS_DECISION_VALID) ? "YES" : "NO");
    printf("  Decision: %s\n", (status & STATUS_DECISION) ? "ALLOW" : "DENY");
    printf("  Processing: %s\n", (status & STATUS_PROCESSING) ? "YES" : "NO");
}

void reset_hardware(firewall_t *fw) {
    printf("🔄 Resetting hardware...\n");
    
    fw_write_reg(fw, CTRL_REG, 0x00);
    usleep(10000);
    
    fw_write_reg(fw, CTRL_REG, CTRL_CLEAR_STATS);
    usleep(5000);   
    

    fw_write_reg(fw, CTRL_REG, CTRL_ENABLE);
    usleep(5000);   
    

    uint32_t status = fw_read_reg(fw, STATUS_REG);
    if (status & STATUS_READY) {
        printf("✅ Hardware reset successful\n");
    } else {
        printf("❌ Hardware reset failed - status still: 0x%08X\n", status);
        debug_hardware_status(fw, status);
    }
}
void fw_enable(firewall_t *fw) {
    fw_write_reg(fw, CTRL_REG, CTRL_ENABLE);
    printf("Hardware firewall enabled\n");
    usleep(5000);  
}
bool __attribute__((hot, optimize("O3", "unroll-loops"))) fw_process_packet(firewall_t *fw, uint8_t *packet, int packet_len) {
    struct timeval start_time, end_time;
    gettimeofday(&start_time, NULL);
    

    int analysis_len = (packet_len > ANALYSIS_BUFFER_SIZE) ? ANALYSIS_BUFFER_SIZE : packet_len;
    if (packet_len > PACKET_BUFFER_SIZE) {
        analysis_len = ANALYSIS_BUFFER_SIZE;  
    }
    

    uint32_t status = fw_read_reg(fw, STATUS_REG);
    if (!(status & STATUS_READY)) {

        if (status & STATUS_PROCESSING) {
            fw_write_reg(fw, CTRL_REG, CTRL_ENABLE);  
            return false;  
        } else {
            return false;
        }
    }
    volatile uint32_t *buffer_base = (volatile uint32_t *)((char *)fw->uio_ptr + PACKET_BUFFER_BASE);
    int num_words = (analysis_len + 3) / 4;
    

    int i = 0;
    for (; i < (num_words & ~3); i += 4) {

        uint32_t word0 = 0, word1 = 0, word2 = 0, word3 = 0;
        

        if ((i*4 + 3) < analysis_len) {
            word0 = ((uint32_t)packet[i*4] << 24) | ((uint32_t)packet[i*4 + 1] << 16) |
                    ((uint32_t)packet[i*4 + 2] << 8) | ((uint32_t)packet[i*4 + 3]);
        }

        if (((i+1)*4 + 3) < analysis_len) {
            word1 = ((uint32_t)packet[(i+1)*4] << 24) | ((uint32_t)packet[(i+1)*4 + 1] << 16) |
                    ((uint32_t)packet[(i+1)*4 + 2] << 8) | ((uint32_t)packet[(i+1)*4 + 3]);
        }

        if (((i+2)*4 + 3) < analysis_len) {
            word2 = ((uint32_t)packet[(i+2)*4] << 24) | ((uint32_t)packet[(i+2)*4 + 1] << 16) |
                    ((uint32_t)packet[(i+2)*4 + 2] << 8) | ((uint32_t)packet[(i+2)*4 + 3]);
        }

        if (((i+3)*4 + 3) < analysis_len) {
            word3 = ((uint32_t)packet[(i+3)*4] << 24) | ((uint32_t)packet[(i+3)*4 + 1] << 16) |
                    ((uint32_t)packet[(i+3)*4 + 2] << 8) | ((uint32_t)packet[(i+3)*4 + 3]);
        }
        

        buffer_base[i] = word0;
        buffer_base[i+1] = word1;
        buffer_base[i+2] = word2;
        buffer_base[i+3] = word3;
    }
    

    for (; i < num_words; i++) {
        uint32_t word = 0;
        int remaining = analysis_len - (i * 4);
        if (remaining >= 4) {
            word = ((uint32_t)packet[i*4] << 24) | ((uint32_t)packet[i*4 + 1] << 16) |
                   ((uint32_t)packet[i*4 + 2] << 8) | ((uint32_t)packet[i*4 + 3]);
        } else {
            for (int j = 0; j < remaining; j++) {
                word |= (uint32_t)packet[i*4 + j] << ((3-j) * 8);
            }
        }
        buffer_base[i] = word;
    }
    

    __asm__ volatile("dmb" ::: "memory");
    
    fw_write_reg(fw, PACKET_LEN_REG, analysis_len);
    __asm__ volatile("" ::: "memory");  
    fw_write_reg(fw, CTRL_REG, CTRL_ENABLE | CTRL_PROCESS);
    

    int max_polls = 100000;  
    bool decision_valid = false;
    bool decision = false;

    

    for (register int i = 0; i < max_polls && !decision_valid; i++) {
        status = fw_read_reg(fw, STATUS_REG);
        if (status & STATUS_DECISION_VALID) {
            decision_valid = true;
            decision = !!(status & STATUS_DECISION);
            break;
        }

        if (!(status & STATUS_PROCESSING)) {

            for (register int j = 0; j < 50; j++) {
                status = fw_read_reg(fw, STATUS_REG);
                if (status & STATUS_DECISION_VALID) {
                    decision_valid = true;
                    decision = !!(status & STATUS_DECISION);
                    goto decision_found;
                }
            }

            decision = false;
            decision_valid = true;
            break;
        }
    }
    
decision_found:

    gettimeofday(&end_time, NULL);
    uint64_t processing_time_us = time_diff_us(&start_time, &end_time);
    update_performance_metrics(decision, packet_len, processing_time_us);
    
    if (!decision_valid) {
        return false;
    }
    
    return decision;
}
int run_hardware_firewall_bridge(firewall_t *fw) {
    int raw_fd;
    uint8_t packet_buffer[2048];
    struct sockaddr_ll saddr;
    socklen_t saddr_len = sizeof(saddr);
    
    fw_log("INFO", "Starting AXI4-Lite hardware firewall bridge with HTTP server");
    

    init_performance_metrics();
    

    http_server_t http_server = {0};
    http_server.port = 80;
    http_server.mode = HTTP_MODE_HARDWARE_FILTERED;
    
    if (pthread_create(&http_server.thread, NULL, http_server_thread, &http_server) != 0) {
        fw_log("WARNING", "Failed to start HTTP server thread");
    } else {
        fw_log("INFO", "HTTP test server started on port 80");
    }
    

    raw_fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (raw_fd < 0) {
        fw_log("ERROR", "Raw socket creation failed - run as root: %s", strerror(errno));
        return -1;
    }
    
    fw_log("INFO", "Raw socket created successfully, monitoring network traffic");
    

    time_t last_stats_print = time(NULL);
    
    while (server_running) {

        time_t current_time = time(NULL);
        if (current_time - last_stats_print >= 10) {
            if (verbose_mode) {
                print_performance_stats();
            } else {
                fw_log("INFO", "Performance: %lu packets, %.2f pps, %.2f Mbps", 
                       g_metrics.total_packets, g_metrics.packets_per_second, g_metrics.mbps_throughput);
            }
            

            write_metrics_to_file();
            
            last_stats_print = current_time;
        }
        

        int packet_len = recvfrom(raw_fd, packet_buffer, sizeof(packet_buffer), 0, 
                                 (struct sockaddr*)&saddr, &saddr_len);
        
        if (packet_len > 0) {
            bool allowed = fw_process_packet(fw, packet_buffer, packet_len);
            

            if (verbose_mode && packet_len >= 34) {
                struct ethhdr *eth_hdr = (struct ethhdr *)packet_buffer;
                uint16_t ethertype = ntohs(eth_hdr->h_proto);
                
                if (ethertype == ETH_P_IP) {
                struct iphdr *ip_hdr = (struct iphdr *)(packet_buffer + 14);
                char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &ip_hdr->saddr, src_ip, INET_ADDRSTRLEN);
                inet_ntop(AF_INET, &ip_hdr->daddr, dst_ip, INET_ADDRSTRLEN);
                
                if (ip_hdr->protocol == IPPROTO_TCP && packet_len >= 54) {
                    struct tcphdr *tcp_hdr = (struct tcphdr *)(packet_buffer + 14 + (ip_hdr->ihl * 4));
                    uint16_t src_port = ntohs(tcp_hdr->source);
                    uint16_t dst_port = ntohs(tcp_hdr->dest);
                    
                    fw_log("INFO", "%s: TCP %s:%d -> %s:%d", 
                           allowed ? "ALLOWED" : "BLOCKED",
                           src_ip, src_port, dst_ip, dst_port);
                           
                } else if (ip_hdr->protocol == IPPROTO_UDP && packet_len >= 42) {
                    struct udphdr *udp_hdr = (struct udphdr *)(packet_buffer + 14 + (ip_hdr->ihl * 4));
                    uint16_t src_port = ntohs(udp_hdr->source);
                    uint16_t dst_port = ntohs(udp_hdr->dest);
                    
                    fw_log("INFO", "%s: UDP %s:%d -> %s:%d",
                           allowed ? "ALLOWED" : "BLOCKED",
                           src_ip, src_port, dst_ip, dst_port);
                           
                } else {
                    fw_log("INFO", "%s: %s %s -> %s (proto %d)",
                           allowed ? "ALLOWED" : "BLOCKED",
                           ip_hdr->protocol == IPPROTO_ICMP ? "ICMP" : "OTHER",
                           src_ip, dst_ip, ip_hdr->protocol);
                }
                } else if (ethertype != ETH_P_ARP) {  
                    fw_log("DEBUG", "%s: Non-IP packet (ethertype=0x%04x)",
                           allowed ? "ALLOWED" : "BLOCKED",
                           ethertype);
                }
            }
        }
    }
    

    fw_log("INFO", "Final performance statistics:");
    print_performance_stats();
    

    http_server_stop(&http_server);
    
    fw_log("INFO", "Closing raw socket and stopping firewall bridge");
    close(raw_fd);
    return 0;
}

void fw_cleanup(firewall_t *fw) {
    if (fw->uio_ptr && fw->uio_ptr != MAP_FAILED) {
        munmap(fw->uio_ptr, FW_BASE_SIZE);
    }
    if (fw->uio_fd >= 0) {
        close(fw->uio_fd);
    }
}

void notify_http_server_decision(http_server_t *server, uint32_t src_ip, uint16_t src_port, int allowed) {

    (void)server; (void)src_ip; (void)src_port; (void)allowed;
}

void *hardware_packet_thread(void *arg) {
    firewall_t *fw = (firewall_t *)arg;
    fw_log("INFO", "Hardware packet monitoring thread started");
    
    while (!stop_threads) {
        usleep(1000); 
    }
    
    fw_log("INFO", "Hardware packet monitoring thread stopped");
    return NULL;
}
void handle_http_request(int client_fd, http_server_t *server) {
    char buffer[1024];
    char response[2048];
    

    int flag = 1;
    setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &flag, sizeof(int));
    

    ssize_t bytes_read = recv(client_fd, buffer, sizeof(buffer) - 1, 0);
    if (bytes_read <= 0) {
        close(client_fd);
        return;
    }
    buffer[bytes_read] = '\0';
    

    char method[16], path[256];
    if (sscanf(buffer, "%15s %255s", method, path) != 2) {
        close(client_fd);
        return;
    }
    

    int response_len = 0;
    const char *server_type = (server->mode == HTTP_MODE_HARDWARE_FILTERED) ?
                              "hardware-filtered" : "netfilter-all";
    
    if (strcmp(path, "/") == 0) {
        response_len = snprintf(response, sizeof(response),
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/html\r\n"
            "Content-Length: 2\r\n"
            "Connection: close\r\n"
            "\r\n"
            "OK");
    } else if (strcmp(path, "/api/ping") == 0) {
        response_len = snprintf(response, sizeof(response),
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: 17\r\n"
            "Connection: close\r\n"
            "\r\n"
            "{\"status\":\"ok\"}");
    } else if (strcmp(path, "/api/small") == 0) {
        response_len = snprintf(response, sizeof(response),
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: 1\r\n"
            "Connection: close\r\n"
            "\r\n"
            "1");
    } else if (strcmp(path, "/api/stats") == 0) {
        response_len = snprintf(response, sizeof(response),
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: 41\r\n"
            "Connection: close\r\n"
            "\r\n"
            "{\"requests\":%lu,\"bytes\":%lu,\"type\":\"%s\"}",
            server->requests_served, server->bytes_served, server_type);
    } else {
        response_len = snprintf(response, sizeof(response),
            "HTTP/1.1 404 Not Found\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: 9\r\n"
            "Connection: close\r\n"
            "\r\n"
            "Not Found");
    }
    

    send(client_fd, response, response_len, MSG_NOSIGNAL);
    

    server->requests_served++;
    server->bytes_served += response_len;
    

    close(client_fd);
}

void *http_server_thread(void *arg) {
    http_server_t *server = (http_server_t *)arg;
    struct sockaddr_in client_addr;
    socklen_t client_len = sizeof(client_addr);
    
    fw_log("INFO", "HTTP server thread started on port %d", server->port);
    

    server->server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server->server_fd < 0) {
        fw_log("ERROR", "Failed to create HTTP server socket");
        return NULL;
    }
    

    int opt = 1;
    setsockopt(server->server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    setsockopt(server->server_fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
    

    int bufsize = 262144; 
    setsockopt(server->server_fd, SOL_SOCKET, SO_RCVBUF, &bufsize, sizeof(bufsize));
    setsockopt(server->server_fd, SOL_SOCKET, SO_SNDBUF, &bufsize, sizeof(bufsize));
    

    int nodelay = 1;
    setsockopt(server->server_fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    
    struct sockaddr_in server_addr = {0};
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(server->port);
    
    if (bind(server->server_fd, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        fw_log("ERROR", "Failed to bind HTTP server to port %d", server->port);
        close(server->server_fd);
        return NULL;
    }
    

    if (listen(server->server_fd, 128) < 0) {
        fw_log("ERROR", "Failed to listen on HTTP server socket");
        close(server->server_fd);
        return NULL;
    }
    
    fw_log("INFO", "HTTP server listening on port %d", server->port);
    server->running = true;
    
    while (server->running && !stop_threads) {
        int client_fd = accept(server->server_fd, (struct sockaddr*)&client_addr, &client_len);
        if (client_fd < 0) {
            if (server->running && !stop_threads) {
                continue; 
            }
            break;
        }
        

        handle_http_request(client_fd, server);
    }
    
    close(server->server_fd);
    fw_log("INFO", "HTTP server thread stopped");
    return NULL;
}

void http_server_stop(http_server_t *server) {
    if (!server || !server->running) return;
    
    fw_log("INFO", "Stopping HTTP server...");
    server->running = false;
    
    if (server->server_fd >= 0) {
        close(server->server_fd);
    }
    
    if (server->thread) {
        pthread_join(server->thread, NULL);
    }
    
    fw_log("INFO", "HTTP server stopped. Served %lu requests, %lu bytes", 
           server->requests_served, server->bytes_served);
}

int main(int argc, char *argv[]) {
    printf("Hardware Firewall - AXI4-Lite Interface (No DMA)\n");
    

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--daemon") == 0 || strcmp(argv[i], "-d") == 0) {
            if (daemonize() != 0) {
                fprintf(stderr, "Failed to daemonize\n");
                return -1;
            }
            break;  
        } else if (strcmp(argv[i], "--verbose") == 0 || strcmp(argv[i], "-v") == 0) {
            verbose_mode = true;
        }
    }
    
    if (fw_init(&g_firewall) != 0) {
        fw_log("ERROR", "Failed to initialize hardware firewall");
        return -1;
    }
    
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    if (argc > 1 && (strcmp(argv[1], "server") == 0 || strcmp(argv[1], "--daemon") == 0 || strcmp(argv[1], "-d") == 0)) {
        fw_log("INFO", "Starting Hardware Firewall Bridge Mode");
        

        

        fw_enable(&g_firewall);
        

        if (fw_list_rules(&g_firewall) == 0) {
            fw_log("INFO", "No rules configured, loading default rules");
            fw_configure_validated_rules(&g_firewall);
        }
        

        run_hardware_firewall_bridge(&g_firewall);
        
    } else if (argc > 1 && strcmp(argv[1], "step") == 0) {
        if (argc >= 3 && strcmp(argv[2], "on") == 0) {
            manual_step_mode = true;
            printf("Manual step mode ENABLED\n");
            printf("Each packet will wait for user input before proceeding.\n");
        } else if (argc >= 3 && strcmp(argv[2], "off") == 0) {
            manual_step_mode = false;
            printf("Manual step mode DISABLED\n");
        } else {
            printf("Usage: %s step [on|off]\n", argv[0]);
            printf("Current mode: %s\n", manual_step_mode ? "ENABLED" : "DISABLED");
        }
        
    } else if (argc > 1 && strcmp(argv[1], "default") == 0) {
        fw_configure_validated_rules(&g_firewall);
        fw_enable(&g_firewall);
        
    } else if (argc > 1 && strcmp(argv[1], "stats") == 0) {
        read_hardware_metrics();
        write_metrics_to_file();  
        
        if (argc > 2 && strcmp(argv[2], "json") == 0) {

            char json_buffer[4096];
            export_metrics_json(json_buffer, sizeof(json_buffer));
            printf("%s\n", json_buffer);
        } else {

            uint32_t status = fw_read_reg(&g_firewall, STATUS_REG);
            uint32_t processed = fw_read_reg(&g_firewall, PACKETS_PROC_REG);
            uint32_t dropped = fw_read_reg(&g_firewall, DROP_COUNT_REG);
            uint32_t passed = fw_read_reg(&g_firewall, PASS_COUNT_REG);
            uint32_t parsed_ip = fw_read_reg(&g_firewall, PARSED_DST_IP_REG);
            uint32_t parsed_port = fw_read_reg(&g_firewall, PARSED_DST_PORT_REG) & 0xFFFF;
            
            printf("Hardware firewall statistics:\n");
            printf("  Status: 0x%08x (ready=%d, decision_valid=%d, decision=%d, processing=%d)\n",
                   status, !!(status & STATUS_READY), !!(status & STATUS_DECISION_VALID),
                   !!(status & STATUS_DECISION), !!(status & STATUS_PROCESSING));
            printf("  Packets processed: %u\n", processed);
            printf("  Packets dropped: %u\n", dropped);
            printf("  Packets passed: %u\n", passed);
            printf("  Last parsed IP: %d.%d.%d.%d\n",
                   (parsed_ip >> 24) & 0xFF, (parsed_ip >> 16) & 0xFF,
                   (parsed_ip >> 8) & 0xFF, parsed_ip & 0xFF);
            printf("  Last parsed port: %u\n", parsed_port);
            

            if (g_metrics.total_packets > 0) {
                printf("\n");
                print_performance_stats();
            }
        }
        
    } else if (argc > 1 && strcmp(argv[1], "rules") == 0) {
        fw_list_rules(&g_firewall);
        
    } else if (argc > 1 && strcmp(argv[1], "add") == 0) {

        if (argc < 5) {
            printf("Usage: %s add <ip|any> <port> <allow|deny> [src|dst]\n", argv[0]);
            printf("Examples:\n");
            printf("  %s add any 22 allow          - Allow SSH to any destination IP (default)\n", argv[0]);
            printf("  %s add any 80 allow          - Allow HTTP to any destination IP (default)\n", argv[0]);
            printf("  %s add any 80 allow dst      - Allow HTTP to any destination IP (explicit)\n", argv[0]);
            printf("  %s add 192.168.1.10 22 deny src - Block SSH from specific source IP\n", argv[0]);
            printf("  %s add any 443 allow dst     - Allow HTTPS to any destination IP\n", argv[0]);
            printf("\nDirection:\n");
            printf("  dst (default) - Match destination IP and port\n");
            printf("  src          - Match source IP and port\n");
            return -1;
        }
        
        uint32_t ip_addr = 0;
        if (strcmp(argv[2], "any") != 0) {
            struct in_addr addr;
            if (inet_aton(argv[2], &addr)) {
                ip_addr = addr.s_addr;
            } else {
                printf("❌ Invalid IP address: %s\n", argv[2]);
                return -1;
            }
        }
        
        uint16_t port = (uint16_t)atoi(argv[3]);
        bool allow = (strcmp(argv[4], "allow") == 0);
        

        bool match_dst = true;  
        if (argc >= 6) {
            if (strcmp(argv[5], "src") == 0) {
                match_dst = false;
            } else if (strcmp(argv[5], "dst") == 0) {
                match_dst = true;
            } else {
                printf("❌ Invalid direction: %s (use 'src' or 'dst')\n", argv[5]);
                return -1;
            }
        }
        
        int slot = fw_add_rule_auto_dir(&g_firewall, ip_addr, port, allow, match_dst);
        if (slot >= 0) {
            printf("✅ Rule added successfully in slot %d\n", slot);
        }
        
    } else if (argc > 1 && strcmp(argv[1], "remove") == 0) {
        if (argc < 3) {
            printf("Usage: %s remove <rule_index>\n", argv[0]);
            printf("Use '%s rules' to see rule indices\n", argv[0]);
            return -1;
        }
        
        int rule_idx = atoi(argv[2]);
        fw_remove_rule(&g_firewall, rule_idx);
        
    } else if (argc > 1 && strcmp(argv[1], "clear") == 0) {
        fw_clear_all_rules(&g_firewall);
        
        
    } else {
        printf("🔥 AXI4-Lite Hardware Firewall Commands:\n\n");
        printf("📦 Core Operations:\n");
        printf("  %s server               - Start hardware firewall packet processing\n", argv[0]);
        printf("  %s --daemon|-d          - Start as background daemon with logging\n", argv[0]);
        printf("  %s stats                - Show hardware firewall statistics\n", argv[0]);
        printf("  %s stats json           - Show hardware statistics in JSON format\n", argv[0]);

        printf("  %s step [on|off]        - Enable/disable manual step-by-step mode\n", argv[0]);
        
        printf("\n🔧 Rule Management (stored in hardware registers):\n");
        printf("  %s rules                - List all current firewall rules\n", argv[0]);
        printf("  %s add <ip> <port> <action> [src|dst] - Add new rule with direction\n", argv[0]);
        printf("  %s remove <rule_id>     - Remove rule by ID\n", argv[0]);
        printf("  %s clear                - Clear all rules\n", argv[0]);
        printf("  %s default              - Load default rules (SSH+HTTP+HTTPS ALLOW both src+dst)\n", argv[0]);
        
        printf("\n🚀 Daemon Mode:\n");
        printf("  %s --daemon             - Run in background with logging to %s\n", argv[0], log_path);
        printf("  %s --daemon             - Run as background daemon\n", argv[0]);
        printf("  systemctl start hw-firewall   - Start as systemd service\n");
        printf("  systemctl stop hw-firewall    - Stop systemd service\n");
        printf("  tail -f %s            - Monitor daemon logs\n", log_path);
        
        printf("\n🌐 HTTP API:\n");
        printf("  %s server               - Metrics written to /tmp/hw-firewall-*.json\n", argv[0]);
        printf("  curl http://localhost:8080/metrics - Get JSON metrics\n");
        printf("  curl http://localhost:8080/status  - Get status\n");
        printf("  • /status   - Basic firewall status\n");
        printf("  • /metrics  - Complete performance metrics in JSON format\n");
        printf("  • /         - Simple web interface\n");
        
        printf("\n📝 Rule Examples:\n");
        printf("🔹 Destination Rules (protect server - DEFAULT):\n");
        printf("  %s add any 22 allow           - Allow SSH to any destination IP (default)\n", argv[0]);
        printf("  %s add any 80 allow           - Allow HTTP to any destination IP (default)\n", argv[0]);
        printf("  %s add any 443 allow dst      - Allow HTTPS to any destination IP\n", argv[0]);
        printf("  %s add 10.0.0.1 22 deny dst   - Block SSH to specific destination IP\n", argv[0]);
        printf("🔸 Source Rules (filter by source):\n");
        printf("  %s add 192.168.1.10 any deny src - Block all traffic from specific source IP\n", argv[0]);
        printf("  %s add any 22 deny src         - Block SSH from any source IP\n", argv[0]);
        printf("  %s add 172.16.0.0 80 allow src - Allow HTTP from specific source IP\n", argv[0]);
        printf("🔹 Mixed Rules (each rule has consistent direction):\n");
        printf("  %s add any 80 allow dst        - Rule 0: Allow HTTP to destination\n", argv[0]);
        printf("  %s add 192.168.1.0 any deny src - Rule 1: Block all from source subnet\n", argv[0]);
        printf("  # Hardware automatically denies unmatched traffic (no explicit rule needed)\n");
        
        printf("\n🎯 Direction Control:\n");
        printf("  dst (default) - Match DESTINATION IP + PORT (typical firewall)\n");
        printf("  src          - Match SOURCE IP + PORT (traffic filtering)\n");
        printf("  ⚠️  Each rule matches EITHER src+src OR dst+dst (not mixed)\n");
        printf("  ✅ Hardware defaults to DENY - no explicit block-all rule required\n");
        
        printf("\n🚀 Quick Start Workflow:\n");
        printf("  1. %s default           - Load default rules (6 rules: SSH+HTTP+HTTPS both src+dst)\n", argv[0]);
        printf("  2. %s rules             - Verify your rules\n", argv[0]);
        printf("  3. %s --daemon          - Start as background daemon\n", argv[0]);
        printf("  4. Test from host: telnet <board_ip> 80   (should match your rules)\n");
        printf("  5. tail -f %s         - Monitor activity\n", log_path);
        
        printf("\n✅ AXI4-Lite Advantages:\n");
        printf("  • Rules stored directly in hardware registers (no file I/O)\n");
        printf("  • No DMA complexity or race conditions\n");
        printf("  • Immediate response with complete timing control\n");
        printf("  • Easy debugging with step-by-step mode\n");
        printf("  • Daemon mode with comprehensive logging\n");
    }
    
    fw_cleanup(&g_firewall);
    return 0;
}
void write_metrics_to_file() {
    FILE *fp;
    char json_buffer[4096];
    

    fp = fopen("/tmp/hw-firewall-metrics.json", "w");
    if (fp) {
        export_metrics_json(json_buffer, sizeof(json_buffer));
        fprintf(fp, "%s\n", json_buffer);
        fclose(fp);
    }
    

    fp = fopen("/tmp/hw-firewall-status.json", "w");
    if (fp) {
        fprintf(fp, "{\n"
                    "  \"status\": \"running\",\n"
                    "  \"firewall_type\": \"hardware\",\n"
                    "  \"measurement_method\": \"axi4_lite_registers\",\n"
                    "  \"total_packets\": %llu,\n"
                    "  \"timestamp\": %ld\n"
                    "}\n",
                    g_metrics.total_packets,
                    time(NULL));
        fclose(fp);
    }
}