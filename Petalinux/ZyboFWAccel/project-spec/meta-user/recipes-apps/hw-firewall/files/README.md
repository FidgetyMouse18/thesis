# Hardware Firewall

## Overview
AXI4-Lite hardware firewall with dynamic rule management. Features direct register-based packet processing and complete command-line rule configuration.

## Key Features
- **Dynamic Rule Management**: Add, remove, and list rules at runtime
- **Hardware Register Storage**: Rules stored directly in hardware (no files)
- **No DMA Complexity**: Direct register-based packet processing
- **Real-time Updates**: Rule changes take effect immediately
- **Easy Command-Line Interface**: Simple commands for all operations
- **Step-by-step Debugging**: Manual packet processing for analysis

## Quick Start

### 1. Configure Rules
```bash
# Load default rules (HTTP/HTTPS allow, others deny)
hw-firewall default

# Or configure custom rules
hw-firewall add any 80 allow      # Allow HTTP from any IP
hw-firewall add any 443 allow     # Allow HTTPS from any IP
hw-firewall add any 0 deny        # Deny all other traffic

# List current rules
hw-firewall rules
```

### 2. Start Packet Processing
```bash
hw-firewall server
```

### 3. Test from Another Host
```bash
# Should be ALLOWED
telnet <board_ip> 80

# Should be DENIED  
telnet <board_ip> 22
```

## Commands

### Basic Operations
- `hw-firewall default` - Configure validated rules
- `hw-firewall server` - Start packet processing bridge
- `hw-firewall stats` - Show hardware statistics

### Debugging
- `hw-firewall step on` - Enable step-by-step mode
- `hw-firewall step off` - Disable step-by-step mode

## Step-by-Step Debugging

When step mode is enabled, each packet processing step waits for user input:

```bash
hw-firewall step on
hw-firewall server
```

This provides detailed visibility into:
1. Packet data writing to hardware buffer
2. Hardware parsing progression
3. Rule matching decisions
4. Final allow/deny results

## Register Map

### Control/Status (0x0000-0x001F)
- `0x0000`: Control Register [0]=enable, [1]=process_packet, [2]=clear_stats
- `0x0004`: Status Register [0]=ready, [1]=decision_valid, [2]=decision, [3]=processing
- `0x0008`: Packet Length (max 256 bytes)
- `0x000C`: Packets Processed Counter
- `0x0010`: Packets Dropped Counter  
- `0x0014`: Packets Passed Counter

### Packet Buffer (0x0100-0x01FF)
- `0x0100-0x01FC`: 256-byte packet data buffer

### Debug Information (0x0200-0x021F)  
- `0x0200`: Parsed Destination IP
- `0x0204`: Parsed Destination Port
- `0x0208`: Parsed Protocol (6=TCP, 17=UDP)
- `0x020C`: Rule Matched (which rule triggered decision)
- `0x0210`: Parse State Debug

### Rule Configuration (0x1000+)
- `0x1000 + i*8`: Rule IP(i) - IP address to match (0=wildcard)
- `0x1004 + i*8`: Rule MISC(i) - Configuration bits:
  - [24]: ACTION (1=ALLOW, 0=DENY)
  - [23]: MATCH_DST (1=match destination, 0=match source)  
  - [22]: IP_WILD (1=wildcard IP matching)
  - [16]: VALID (1=rule enabled)
  - [15:0]: PORT (port to match, 0=wildcard)

## Packet Processing Flow

1. **Software writes packet data** to hardware buffer (0x0100+)
2. **Software sets packet length** (0x0008)
3. **Software triggers processing** by setting control bit [1]
4. **Hardware parses packet** byte-by-byte using proven state machine
5. **Hardware applies rules** with first-match-wins priority
6. **Hardware sets decision** and updates status register
7. **Software reads result** from status register [2]

## Differences from DMA Version

| Aspect | DMA Version | AXI4-Lite Version |
|--------|-------------|-------------------|
| Interface | AXI4-Stream DMA | Direct registers |
| Timing | Asynchronous | Synchronous |
| Complexity | High (buffers, interrupts) | Low (direct access) |
| Race Conditions | Possible | Eliminated |
| Debugging | Limited | Step-by-step mode |
| Determinism | Variable | Guaranteed |

## Troubleshooting

### Hardware Not Ready
```bash
hw-firewall stats
# Check Status register bit [0] = ready
```

### No Decision Received
- Verify packet length is correct
- Check parse state debug (0x0210)
- Enable step mode to see parsing progression

### Unexpected Results
- Compare parsed fields with expected packet content
- Verify rule configuration matches intended policy
- Check rule matching order (first-match-wins)

## Performance

- **Packet Processing**: Synchronous, deterministic timing
- **Maximum Packet Size**: 256 bytes
- **Processing Time**: Depends on packet length and clock frequency
- **Throughput**: One packet at a time, no parallel processing

This design prioritizes correctness and debugging capability over maximum throughput.