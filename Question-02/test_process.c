#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>

int main() {
    printf("Test process started (PID: %d)\n", getpid());
    printf("Process name: testprocess\n");
    
    // Keep the process running
    while (1) {
        sleep(5);
        printf("Test process still running...\n");
    }
    
    return 0;
}