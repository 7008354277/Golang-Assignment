# eBPF TCP Port Blocker

A lightweight eBPF-based solution to block TCP traffic on specific ports using XDP (eXpress Data Path). The port number is configurable from userspace, making it flexible for different use cases.

## Features

- 🚫 Block TCP packets on configurable ports
- ⚡ High-performance XDP-based packet filtering
- 🔧 Userspace-configurable port number
- 🔄 Bidirectional blocking (both source and destination ports)
- 🐧 Linux kernel integration

## Prerequisites

- Linux kernel 4.18+ (with BPF Type Format support)
- clang/LLVM (with BPF target support)
- libbpf development libraries
- bpftool
- make

### Install Dependencies (Ubuntu/Debian)

```bash
sudo apt update
sudo apt install clang llvm libbpf-dev bpftool make gcc
```

## Project Structure

```
.
├── drop_tcp.c      # eBPF XDP program
├── loader.c        # Userspace loader and configuration
├── Makefile        # Build configuration
└── README.md       # This file
```

## Build

Compile both eBPF program and userspace loader:

```bash
make
```

## Usage

### 1. Start a Test Server

```bash
# Start a simple HTTP server on port 8080
python3 -m http.server 8080
```

### 2. Test Initial Connectivity

```bash
# Verify the port is accessible
curl http://localhost:8080
curl http://$(hostname -I | awk '{print $1}'):8080
```

### 3. Block a TCP Port

```bash
# Block port 8080 on wireless interface
sudo ./loader -i wlp2s0 -p 8080

# For localhost testing, use loopback interface
sudo ./loader -i lo -p 8080
```

### 4. Verify Blocking

```bash
# Test that connections are now blocked
curl http://192.168.68.114:8080  # Should timeout/fail
nc -zv 192.168.68.114 8080       # Should fail
```

### 5. Unblock the Port

```bash
# Press Ctrl+C in the loader terminal
# OR manually remove XDP program
sudo ip link set dev wlp2s0 xdp off
```

## Command Line Options

```bash
Usage: ./loader [options]

Options:
  -i, --interface <ifname>   Network interface name (required)
  -p, --port <port>          TCP port to block (default: 4040)
  -h, --help                 Display this help message

Example: sudo ./loader -i wlp2s0 -p 8080
```

## How It Works

### eBPF Program (drop_tcp.c)

- Attaches to XDP hook for early packet processing
- Parses Ethernet, IP, and TCP headers
- Checks if packet matches the configured port
- Returns XDP_DROP for matching packets, XDP_PASS for others

### Userspace Loader (loader.c)

- Loads eBPF bytecode into the kernel
- Configures port number via BPF map
- Attaches XDP program to network interface
- Provides clean cleanup on exit

## Verification Commands

Check if eBPF program is loaded:

```bash
sudo bpftool prog list | grep drop_tcp_port
```

Check configured port in BPF map:

```bash
sudo bpftool map dump name port_map
```

Check interface XDP status:

```bash
ip link show wlp2s0
```

## Testing Methodology

**Local Testing:** Use `lo` interface and localhost

**Network Testing:** Use actual interface and IP address

**Verification:**
- Port shows as "LISTEN" but connections fail
- Use curl, nc, or telnet to test connectivity
- Test from other machines on the network

## Common Network Interfaces

- `lo` - Loopback (localhost)
- `wlp2s0` - Wireless interface
- `eth0` - Ethernet interface

Find your interfaces:

```bash
ip link show
```

## Troubleshooting

### Port Still Accessible?

- Ensure you're using the correct interface
- Test from another machine on the network
- Check that XDP program is attached: `ip link show wlp2s0`

### Compilation Errors

```bash
# Ensure dependencies are installed
sudo apt install clang llvm libbpf-dev bpftool

# Clean and rebuild
make clean
make
```

### Permission Issues

- All loader operations require sudo
- eBPF programs need root privileges

## Cleaning Up

```bash
# Remove XDP programs from interfaces
sudo ip link set dev wlp2s0 xdp off
sudo ip link set dev lo xdp off

# Clean build artifacts
make clean
```