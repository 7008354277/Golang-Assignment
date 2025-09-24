#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/sched.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u16);
    __uint(map_flags, 0);
} port_config SEC(".maps");

SEC("cgroup/skb")
int process_port_filter(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    
    // Get process ID
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    
    // Check if this process has port restrictions
    __u16 *allowed_port = bpf_map_lookup_elem(&port_config, &pid);
    if (!allowed_port) {
        return 1; // Allow traffic from non-monitored processes
    }
    
    // Parse Ethernet header
    struct ethhdr *eth = data;
    if ((void *)eth + sizeof(*eth) > data_end) {
        return 0; // Drop malformed packets
    }
    
    // Only handle IP packets
    if (eth->h_proto != bpf_htons(0x0800)) { // ETH_P_IP
        return 1; // Allow non-IP packets
    }
    
    // Parse IP header
    struct iphdr *ip = data + sizeof(*eth);
    if ((void *)ip + sizeof(*ip) > data_end) {
        return 0; // Drop malformed packets
    }
    
    // Only handle TCP packets
    if (ip->protocol != 6) { // IPPROTO_TCP
        return 1; // Allow non-TCP packets
    }
    
    // Parse TCP header
    struct tcphdr *tcp = (void *)ip + sizeof(*ip);
    if ((void *)tcp + sizeof(*tcp) > data_end) {
        return 0; // Drop malformed packets
    }
    
    __u16 dest_port = bpf_ntohs(tcp->dest);
    __u16 src_port = bpf_ntohs(tcp->source);
    
    // Allow traffic only on the permitted port
    if (dest_port == *allowed_port || src_port == *allowed_port) {
        return 1; // Allow traffic on the permitted port
    }
    
    // Drop all other TCP traffic for this process
    return 0;
}

char _license[] SEC("license") = "GPL";