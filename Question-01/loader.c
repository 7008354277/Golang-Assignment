#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <getopt.h>
#include <unistd.h>  // Added for sleep()
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <net/if.h>
#include <linux/if_link.h>

static int ifindex = -1;
static __u32 xdp_flags = XDP_FLAGS_UPDATE_IF_NOEXIST;

static void usage(const char *prog_name) {
    printf("Usage: %s [options]\n\n", prog_name);
    printf("Options:\n");
    printf("  -i, --interface <ifname>   Network interface name (required)\n");
    printf("  -p, --port <port>          TCP port to block (default: 4040)\n");
    printf("  -h, --help                 Display this help message\n");
    printf("\nExample: %s -i eth0 -p 8080\n", prog_name);
}

int main(int argc, char **argv) {
    struct bpf_object *obj = NULL;
    struct bpf_program *prog = NULL;
    struct bpf_map *map = NULL;
    int prog_fd = -1;
    int map_fd = -1;
    int err = 0;
    
    const char *ifname = NULL;
    __u16 block_port = 4040; // default port
    
    static const struct option long_options[] = {
        {"interface", required_argument, NULL, 'i'},
        {"port", required_argument, NULL, 'p'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0}
    };
    
    int opt;
    while ((opt = getopt_long(argc, argv, "i:p:h", long_options, NULL)) != -1) {
        switch (opt) {
            case 'i':
                ifname = optarg;
                break;
            case 'p':
                block_port = (__u16)atoi(optarg);
                break;
            case 'h':
                usage(argv[0]);
                return 0;
            default:
                usage(argv[0]);
                return 1;
        }
    }
    
    if (!ifname) {
        fprintf(stderr, "Error: Interface name is required\n");
        usage(argv[0]);
        return 1;
    }
    
    ifindex = if_nametoindex(ifname);
    if (!ifindex) {
        fprintf(stderr, "Error: Failed to get interface index for %s: %s\n", 
                ifname, strerror(errno));
        return 1;
    }
    
    printf("Loading eBPF program to block TCP port %d on interface %s\n", 
           block_port, ifname);
    
    // Load the eBPF object file
    obj = bpf_object__open_file("drop_tcp.o", NULL);
    if (libbpf_get_error(obj)) {
        fprintf(stderr, "Error: Failed to open eBPF object file\n");
        return 1;
    }
    
    // Load the eBPF program into kernel
    err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "Error: Failed to load eBPF program: %d\n", err);
        goto cleanup;
    }
    
    // Get the program and map
    prog = bpf_object__find_program_by_name(obj, "drop_tcp_port");
    if (!prog) {
        fprintf(stderr, "Error: Failed to find eBPF program\n");
        err = -1;
        goto cleanup;
    }
    
    prog_fd = bpf_program__fd(prog);
    map = bpf_object__find_map_by_name(obj, "port_map");
    if (!map) {
        fprintf(stderr, "Error: Failed to find eBPF map\n");
        err = -1;
        goto cleanup;
    }
    
    map_fd = bpf_map__fd(map);
    
    // Update the map with the port to block
    __u32 key = 0;
    err = bpf_map_update_elem(map_fd, &key, &block_port, BPF_ANY);
    if (err) {
        fprintf(stderr, "Error: Failed to update eBPF map: %d\n", err);
        goto cleanup;
    }
    
    // Attach the XDP program to the interface
    err = bpf_xdp_attach(ifindex, prog_fd, xdp_flags, NULL);
    if (err) {
        fprintf(stderr, "Error: Failed to attach XDP program: %d\n", err);
        goto cleanup;
    }
    
    printf("Successfully attached eBPF program. Blocking TCP port %d on %s\n", 
           block_port, ifname);
    printf("Press Ctrl+C to detach and exit\n");
    
    // Wait for interrupt to cleanup
    while (1) {
        sleep(1);
    }
    
cleanup:
    if (prog_fd >= 0 && ifindex > 0) {
        bpf_xdp_detach(ifindex, xdp_flags, NULL);
    }
    if (obj) {
        bpf_object__close(obj);
    }
    return err;
}