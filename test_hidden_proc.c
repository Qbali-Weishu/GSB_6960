#if !defined(__linux__) && !defined(__APPLE__) && !defined(__MACH__)
#error "This program only supports Linux and macOS"
#endif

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

static volatile sig_atomic_t child_pid = 0;
static volatile sig_atomic_t server_fd = -1;
static volatile sig_atomic_t running = 1;

void cleanup(void) {
    printf("\n[CLEANUP] Starting cleanup process...\n");
    
    if (server_fd >= 0) {
        printf("[CLEANUP] Closing server socket (fd=%d)...\n", server_fd);
        close((int)server_fd);
        server_fd = -1;
    }
    
    if (child_pid > 0) {
        printf("[CLEANUP] Killing child process (PID=%d)...\n", (int)child_pid);
        
        if (kill((pid_t)child_pid, SIGTERM) < 0) {
            perror("[CLEANUP] kill(SIGTERM) failed");
            printf("[CLEANUP] Trying SIGKILL...\n");
            kill((pid_t)child_pid, SIGKILL);
        }
        
        int status;
        pid_t waited = waitpid((pid_t)child_pid, &status, 0);
        if (waited > 0) {
            if (WIFEXITED(status)) {
                printf("[CLEANUP] Child process %d exited normally with status %d\n", 
                       waited, WEXITSTATUS(status));
            } else if (WIFSIGNALED(status)) {
                printf("[CLEANUP] Child process %d killed by signal %d\n", 
                       waited, WTERMSIG(status));
            }
        } else {
            perror("[CLEANUP] waitpid failed");
        }
        
        child_pid = 0;
    }
    
    printf("[CLEANUP] Cleanup completed successfully.\n");
}

void signal_handler(int sig) {
    printf("\n[INFO] Received signal %d\n", sig);
    running = 0;
    cleanup();
    _exit(0);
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
    printf("[CHILD] Child process started, PID: %d, PPID: %d\n", getpid(), getppid());
    
#if HAVE_PRCTL
    printf("[CHILD] Original process name: %s\n", program_invocation_short_name);
    
    if (prctl(PR_SET_NAME, MAGIC_PROCESS_NAME, 0, 0, 0) < 0) {
        perror("[CHILD] prctl(PR_SET_NAME)");
        printf("[CHILD] Note: Cannot change process name. The process will still be detected.\n");
    } else {
        printf("[CHILD] Changed process name to: %s\n", MAGIC_PROCESS_NAME);
    }
    
    if (prctl(PR_SET_PDEATHSIG, SIGTERM) < 0) {
        perror("[CHILD] prctl(PR_SET_PDEATHSIG)");
    } else {
        printf("[CHILD] Set to receive SIGTERM if parent dies\n");
    }
#else
    printf("[CHILD] Running on non-Linux system, prctl not available.\n");
    printf("[CHILD] Process name cannot be changed programmatically.\n");
#endif
    
    server_fd = create_server_socket(PORT);
    if (server_fd < 0) {
        fprintf(stderr, "[CHILD] ERROR: Failed to create server socket\n");
        _exit(1);
    }
    
    printf("[CHILD] Listening on port %d\n", PORT);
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
    printf("To test a REAL hidden scenario (Linux only):\n");
    printf("1. Compile and load the kernel module\n");
    printf("2. The module will create a hidden kernel thread\n");
    printf("3. Run detection tool to see if it finds the hidden thread\n");
    printf("\n");
    printf("Press Ctrl+C to exit and clean up...\n");
    printf("=======================================\n");
    fflush(stdout);
    
    signal(SIGTERM, signal_handler);
    signal(SIGINT, signal_handler);
    signal(SIGHUP, signal_handler);
    signal(SIGQUIT, signal_handler);
    
    while (running) {
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);
        int client_fd;
        
        fd_set readfds;
        struct timeval timeout;
        
        FD_ZERO(&readfds);
        FD_SET((int)server_fd, &readfds);
        timeout.tv_sec = 5;
        timeout.tv_usec = 0;
        
        int select_ret = select((int)server_fd + 1, &readfds, NULL, NULL, &timeout);
        if (select_ret < 0) {
            if (errno == EINTR) continue;
            perror("[CHILD] select");
            break;
        }
        
        if (select_ret == 0) {
            continue;
        }
        
        client_fd = accept((int)server_fd, (struct sockaddr *)&client_addr, &client_len);
        if (client_fd < 0) {
            perror("[CHILD] accept");
            continue;
        }
        
        printf("[CHILD] Accepted connection from %s:%d\n", 
               inet_ntoa(client_addr.sin_addr), ntohs(client_addr.sin_port));
        
        close(client_fd);
    }
    
    if (server_fd >= 0) {
        close((int)server_fd);
        server_fd = -1;
    }
    
    printf("[CHILD] Child process exiting\n");
    _exit(0);
}

int main(int argc, char *argv[]) {
    (void)argc;
    (void)argv;
    
    printf("=======================================\n");
    printf("Hidden Process Test Program\n");
    printf("=======================================\n");
    printf("Platform: ");
#if defined(__linux__)
    printf("Linux");
#elif defined(__APPLE__) || defined(__MACH__)
    printf("macOS");
#endif
    printf("\n");
    printf("Parent PID: %d\n", getpid());
    printf("\n");
    
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    signal(SIGHUP, signal_handler);
    signal(SIGQUIT, signal_handler);
    atexit(cleanup);
    
    child_pid = fork();
    if (child_pid < 0) {
        perror("fork");
        return 1;
    }
    
    if (child_pid == 0) {
        child_process_func();
        _exit(0);
    } else {
        printf("[PARENT] Parent process, PID: %d\n", getpid());
        printf("[PARENT] Child process created, PID: %d\n", (int)child_pid);
        printf("\n");
        printf("[PARENT] Waiting for child process... Press Ctrl+C to exit.\n");
        fflush(stdout);
        
        while (running) {
            int status;
            pid_t ret = waitpid((pid_t)child_pid, &status, WNOHANG);
            if (ret > 0) {
                printf("[PARENT] Child process %d terminated\n", ret);
                if (WIFEXITED(status)) {
                    printf("[PARENT] Child exited with status %d\n", WEXITSTATUS(status));
                } else if (WIFSIGNALED(status)) {
                    printf("[PARENT] Child killed by signal %d\n", WTERMSIG(status));
                }
                child_pid = 0;
                break;
            } else if (ret < 0 && errno != EINTR) {
                perror("[PARENT] waitpid");
                break;
            }
            sleep(1);
        }
        
        printf("[PARENT] Parent process exiting\n");
        cleanup();
    }
    
    return 0;
}
