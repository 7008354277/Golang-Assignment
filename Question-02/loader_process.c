#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <getopt.h>
#include <unistd.h>
#include <fcntl.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#define MAX_PROCESS_NAME 16

static void usage(const char *prog_name) {
    printf("Usage: %s [options]\n\n", prog_name);
    printf("Options:\n");
    printf("  -p, --port <port>          TCP port to allow (required)\n");
    printf("  -n, --name <process_name>  Process name to monitor (required)\n");
    printf("  -i, --pid <process_id>     Process ID to monitor (optional)\n");
    printf("  -h, --help                 Display this help message\n");
    printf("\nExamples:\n");
    printf("  %s -p 8080 -n testprocess\n", prog_name);
    printf("  %s -p 8080 -i 1234\n", prog_name);
}

int main(int argc, char **argv) {
    struct bpf_object *obj = NULL;
    int err = 0;
    
    const char *process_name = NULL;
    __u32 target_pid = 0;
    __u16 allowed_port = 0;
    
    static const struct option long_options[] = {
        {"port", required_argument, NULL, 'p'},
        {"name", required_argument, NULL, 'n'},
        {"pid", required_argument, NULL, 'i'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0}
    };
    
    int opt;
    while ((opt = getopt_long(argc, argv, "p:n:i:h", long_options, NULL)) != -1) {
        switch (opt) {
            case 'p':
                allowed_port = (__u16)atoi(optarg);
                break;
            case 'n':
                process_name = optarg;
                break;
            case 'i':
                target_pid = (__u32)atoi(optarg);
                break;
            case 'h':
                usage(argv[0]);
                return 0;
            default:
                usage(argv[0]);
                return 1;
        }
    }
    
    if (allowed_port == 0 || (!process_name && !target_pid)) {
        fprintf(stderr, "Error: Port and either process name or PID are required\n");
        usage(argv[0]);
        return 1;
    }
    
    printf("Loading eBPF program to allow port %d for ", allowed_port);
    if (process_name) {
        printf("process '%s'\n", process_name);
    } else {
        printf("PID %d\n", target_pid);
    }
    
    // Load the eBPF object file
    obj = bpf_object__open_file("process_port_filter.o", NULL);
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
    
    // Get maps
    struct bpf_map *process_map = bpf_object__find_map_by_name(obj, "process_config");
    struct bpf_map *port_map = bpf_object__find_map_by_name(obj, "port_config");
    
    if (!process_map || !port_map) {
        fprintf(stderr, "Error: Failed to find eBPF maps\n");
        err = -1;
        goto cleanup;
    }
    
    int process_map_fd = bpf_map__fd(process_map);
    int port_map_fd = bpf_map__fd(port_map);
    
    // If PID provided, configure it
    if (target_pid != 0) {
        // Add process to monitoring (we use the PID as both key and "name")
        char pid_str[MAX_PROCESS_NAME];
        snprintf(pid_str, MAX_PROCESS_NAME, "%d", target_pid);
        
        err = bpf_map_update_elem(process_map_fd, &target_pid, pid_str, BPF_ANY);
        if (err) {
            fprintf(stderr, "Error: Failed to add process to monitor: %d\n", err);
            goto cleanup;
        }
        
        // Configure allowed port for this PID
        err = bpf_map_update_elem(port_map_fd, &target_pid, &allowed_port, BPF_ANY);
        if (err) {
            fprintf(stderr, "Error: Failed to configure port: %d\n", err);
            goto cleanup;
        }
        
        printf("Configured PID %d to only use port %d\n", target_pid, allowed_port);
    } else if (process_name) {
        printf("Process name provided: '%s'\n", process_name);
        printf("Please start the process and then use its PID with the -i option\n");
        printf("Or use bpftool to manually add the process after it starts:\n");
        printf("  sudo bpftool map update name process_config key <PID> value '%s'\n", process_name);
        printf("  sudo bpftool map update name port_config key <PID> value %d\n", allowed_port);
    }
    
    // Attach to cgroup
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "process_port_filter");
    if (!prog) {
        fprintf(stderr, "Error: Failed to find eBPF program\n");
        err = -1;
        goto cleanup;
    }
    
    int prog_fd = bpf_program__fd(prog);
    
    // Attach to root cgroup
    int cgroup_fd = open("/sys/fs/cgroup", O_RDONLY);
    if (cgroup_fd < 0) {
        fprintf(stderr, "Error: Failed to open cgroup: %s\n", strerror(errno));
        err = -1;
        goto cleanup;
    }
    
    err = bpf_prog_attach(prog_fd, cgroup_fd, BPF_CGROUP_INET_EGRESS, 0);
    if (err) {
        fprintf(stderr, "Error: Failed to attach eBPF program: %d\n", err);
        close(cgroup_fd);
        goto cleanup;
    }
    
    printf("Successfully attached eBPF program.\n");
    printf("You can add processes using:\n");
    printf("  sudo bpftool map update name process_config key <PID> value '<NAME>'\n");
    printf("  sudo bpftool map update name port_config key <PID> value <PORT>\n");
    printf("Press Ctrl+C to detach and exit\n");
    
    // Wait for interrupt
    while (1) {
        sleep(1);
    }
    
cleanup:
    if (obj) {
        bpf_object__close(obj);
    }
    return err;
}