#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <signal.h>
#include <errno.h>
#include <fcntl.h>

#ifdef __linux__
#include <sys/prctl.h>
#define HAVE_PRCTL 1
#else
#define HAVE_PRCTL 0
#endif

#define PORT 19999
#define MAGIC_PROCESS_NAME "kworker/u2:0"

static int child_pid = 0;
static int server_fd = -1;

void signal_handler(int sig) {
    printf("\nReceived signal %d, cleaning up...\n", sig);
    
    if (server_fd >= 0) {
        close(server_fd);
    }
    
    if (child_pid > 0) {
        printf("Killing child process (PID: %d)...\n", child_pid);
        kill(child_pid, SIGTERM);
        waitpid(child_pid, NULL, 0);
    }
    
    exit(0);
}

int create_server_socket(int port) {
    int fd;
    struct sockaddr_in addr;
    int opt = 1;
    
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }
    
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
        perror("setsockopt");
        close(fd);
        return -1;
    }
    
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port);
    
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }
    
    if (listen(fd, 5) < 0) {
        perror("listen");
        close(fd);
        return -1;
    }
    
    return fd;
}

void child_process_func(void) {
    printf("Child process started, PID: %d\n", getpid());
    
#if HAVE_PRCTL
    printf("Original process name: %s\n", program_invocation_short_name);
    
    if (prctl(PR_SET_NAME, MAGIC_PROCESS_NAME, 0, 0, 0) < 0) {
        perror("prctl(PR_SET_NAME)");
        printf("Note: Cannot change process name. The process will still be detected.\n");
    } else {
        printf("Changed process name to: %s\n", MAGIC_PROCESS_NAME);
    }
#else
    printf("Note: Running on non-Linux system, prctl not available.\n");
    printf("Process name cannot be changed programmatically.\n");
#endif
    
    server_fd = create_server_socket(PORT);
    if (server_fd < 0) {
        fprintf(stderr, "Failed to create server socket\n");
        exit(1);
    }
    
    printf("Listening on port %d\n", PORT);
    printf("\n");
    printf("=======================================\n");
    printf("TEST SCENARIO:\n");
    printf("=======================================\n");
    printf("1. This process (PID: %d) is now running\n", getpid());
    printf("2. It's listening on port %d\n", PORT);
#if HAVE_PRCTL
    printf("3. It has changed its name to '%s' to mimic a kernel thread\n", MAGIC_PROCESS_NAME);
#else
    printf("3. (On Linux, it would change its name to '%s' to mimic a kernel thread)\n", MAGIC_PROCESS_NAME);
#endif
    printf("\n");
    printf("HOW IT WILL BE DETECTED:\n");
    printf("- /proc traversal: WILL detect it (PID: %d exists in /proc)\n", getpid());
    printf("- /proc/[pid]/task traversal: WILL detect it\n");
    printf("- Port correlation: WILL detect it (uses port %d)\n", PORT);
    printf("\n");
    printf("Now run the detection tool in another terminal:\n");
    printf("  ./detect_hidden_proc -m all -t 2\n");
    printf("\n");
    printf("To test a 'hidden' scenario, you can:\n");
    printf("1. Use the kernel module (if it compiles and loads on Linux)\n");
    printf("2. Or manually observe how the detection tool works\n");
    printf("\n");
    printf("Press Ctrl+C to exit and clean up...\n");
    printf("=======================================\n");
    
    signal(SIGTERM, signal_handler);
    signal(SIGINT, signal_handler);
    
    while (1) {
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);
        int client_fd;
        
        fd_set readfds;
        struct timeval timeout;
        
        FD_ZERO(&readfds);
        FD_SET(server_fd, &readfds);
        timeout.tv_sec = 5;
        timeout.tv_usec = 0;
        
        int select_ret = select(server_fd + 1, &readfds, NULL, NULL, &timeout);
        if (select_ret < 0) {
            if (errno == EINTR) continue;
            perror("select");
            break;
        }
        
        if (select_ret == 0) {
            continue;
        }
        
        client_fd = accept(server_fd, (struct sockaddr *)&client_addr, &client_len);
        if (client_fd < 0) {
            perror("accept");
            continue;
        }
        
        printf("Accepted connection from %s:%d\n", 
               inet_ntoa(client_addr.sin_addr), ntohs(client_addr.sin_port));
        
        close(client_fd);
    }
    
    close(server_fd);
    printf("Child process exiting\n");
    exit(0);
}

int main(int argc, char *argv[]) {
    printf("=======================================\n");
    printf("Hidden Process Test Program\n");
    printf("=======================================\n");
    printf("\n");
    
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    child_pid = fork();
    if (child_pid < 0) {
        perror("fork");
        return 1;
    }
    
    if (child_pid == 0) {
        child_process_func();
    } else {
        printf("Parent process, PID: %d\n", getpid());
        printf("Child process created, PID: %d\n", child_pid);
        printf("\n");
        printf("Waiting for child process... Press Ctrl+C to exit.\n");
        
        while (1) {
            int status;
            pid_t ret = waitpid(child_pid, &status, WNOHANG);
            if (ret > 0) {
                if (WIFEXITED(status)) {
                    printf("Child process exited with status %d\n", WEXITSTATUS(status));
                } else if (WIFSIGNALED(status)) {
                    printf("Child process killed by signal %d\n", WTERMSIG(status));
                }
                break;
            }
            sleep(1);
        }
        
        printf("Parent process exiting\n");
    }
    
    return 0;
}
