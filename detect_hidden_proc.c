#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <ctype.h>
#include <signal.h>
#include <errno.h>
#include <stdarg.h>
#include <time.h>

#define MAX_PROCS 10000
#define MAX_PATH 512
#define MAX_CMDLINE 256
#define MAX_INODE_MAP 65536

#define DETECT_METHOD_PROC 0x01
#define DETECT_METHOD_TASK 0x02
#define DETECT_METHOD_PORT 0x04
#define DETECT_METHOD_ALL (DETECT_METHOD_PROC | DETECT_METHOD_TASK | DETECT_METHOD_PORT)

typedef struct {
    pid_t pid;
    pid_t tgid;
    char comm[MAX_CMDLINE];
    char cmdline[MAX_CMDLINE * 4];
    int detected_by;
    int is_thread;
    int tgid_valid;
} process_info_t;

typedef struct {
    process_info_t procs[MAX_PROCS];
    int count;
} process_list_t;

typedef struct {
    unsigned long inode;
    pid_t pid;
} inode_map_entry_t;

typedef struct {
    inode_map_entry_t entries[MAX_INODE_MAP];
    int count;
} inode_map_t;

typedef struct {
    int methods;
    int threshold;
    char log_file[MAX_PATH];
    int verbose;
} config_t;

static FILE *log_fp = NULL;

void log_message(const char *format, ...) {
    va_list args1, args2;
    va_start(args1, format);
    va_copy(args2, args1);
    
    if (log_fp) {
        vfprintf(log_fp, format, args1);
        fprintf(log_fp, "\n");
        fflush(log_fp);
    }
    vprintf(format, args2);
    printf("\n");
    
    va_end(args1);
    va_end(args2);
}

int is_numeric(const char *str) {
    if (*str == '\0') return 0;
    while (*str) {
        if (!isdigit(*str)) return 0;
        str++;
    }
    return 1;
}

void trim_string(char *str) {
    char *end;
    while (isspace((unsigned char)*str)) str++;
    if (*str == '\0') return;
    end = str + strlen(str) - 1;
    while (end > str && isspace((unsigned char)*end)) end--;
    end[1] = '\0';
}

int read_proc_cmdline(pid_t pid, char *buffer, size_t size) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    
    ssize_t n = read(fd, buffer, size - 1);
    close(fd);
    
    if (n < 0) return -1;
    buffer[n] = '\0';
    
    for (int i = 0; i < n - 1; i++) {
        if (buffer[i] == '\0') buffer[i] = ' ';
    }
    
    return 0;
}

int read_proc_comm(pid_t pid, char *buffer, size_t size) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "/proc/%d/comm", pid);
    
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;
    
    if (fgets(buffer, size, fp) == NULL) {
        fclose(fp);
        return -1;
    }
    
    fclose(fp);
    trim_string(buffer);
    return 0;
}

int read_proc_tgid(pid_t pid, pid_t *tgid) {
    char path[MAX_PATH];
    char line[256];
    
    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;
    
    *tgid = pid;
    
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strncmp(line, "Tgid:", 5) == 0) {
            char *ptr = line + 5;
            while (*ptr && isspace((unsigned char)*ptr)) ptr++;
            *tgid = atoi(ptr);
            fclose(fp);
            return 0;
        }
    }
    
    fclose(fp);
    return -1;
}

int add_to_process_list(process_list_t *list, pid_t pid, int method) {
    if (list->count >= MAX_PROCS) {
        return -1;
    }
    
    for (int i = 0; i < list->count; i++) {
        if (list->procs[i].pid == pid) {
            list->procs[i].detected_by |= method;
            return 0;
        }
    }
    
    process_info_t *proc = &list->procs[list->count];
    proc->pid = pid;
    proc->detected_by = method;
    proc->tgid_valid = 0;
    
    pid_t tgid;
    if (read_proc_tgid(pid, &tgid) == 0) {
        proc->tgid = tgid;
        proc->tgid_valid = 1;
        proc->is_thread = (pid != tgid);
    } else {
        proc->tgid = -1;
        proc->is_thread = 0;
    }
    
    if (read_proc_comm(pid, proc->comm, sizeof(proc->comm)) < 0) {
        strcpy(proc->comm, "unknown");
    }
    
    if (read_proc_cmdline(pid, proc->cmdline, sizeof(proc->cmdline)) < 0) {
        strcpy(proc->cmdline, "");
    }
    
    list->count++;
    return 0;
}

int detect_from_proc(process_list_t *list) {
    DIR *dir;
    struct dirent *entry;
    
    dir = opendir("/proc");
    if (!dir) {
        log_message("ERROR: Cannot open /proc directory");
        return -1;
    }
    
    list->count = 0;
    while ((entry = readdir(dir)) != NULL && list->count < MAX_PROCS) {
        if (!is_numeric(entry->d_name)) continue;
        
        pid_t pid = atoi(entry->d_name);
        
        add_to_process_list(list, pid, DETECT_METHOD_PROC);
    }
    
    closedir(dir);
    log_message("INFO: Found %d processes via /proc traversal", list->count);
    return 0;
}

int detect_from_task_list(process_list_t *list, process_list_t *proc_list) {
    list->count = 0;
    
    DIR *dir;
    struct dirent *entry;
    
    dir = opendir("/proc");
    if (!dir) {
        log_message("ERROR: Cannot open /proc for task list detection");
        return -1;
    }
    
    char path[MAX_PATH];
    DIR *task_dir;
    struct dirent *task_entry;
    int scanned = 0;
    
    while ((entry = readdir(dir)) != NULL && list->count < MAX_PROCS) {
        if (!is_numeric(entry->d_name)) continue;
        
        pid_t pid = atoi(entry->d_name);
        scanned++;
        
        snprintf(path, sizeof(path), "/proc/%d/task", pid);
        task_dir = opendir(path);
        if (!task_dir) continue;
        
        while ((task_entry = readdir(task_dir)) != NULL && list->count < MAX_PROCS) {
            if (!is_numeric(task_entry->d_name)) continue;
            
            pid_t tid = atoi(task_entry->d_name);
            
            add_to_process_list(list, tid, DETECT_METHOD_TASK);
        }
        
        closedir(task_dir);
    }
    
    closedir(dir);
    
    if (proc_list != NULL && proc_list->count > 0) {
        log_message("INFO: Found %d processes via task scanning (from %d /proc entries)", 
                   list->count, scanned);
    } else {
        log_message("INFO: Found %d processes via task scanning", list->count);
    }
    
    return 0;
}

int build_inode_map(inode_map_t *map) {
    map->count = 0;
    
    DIR *proc_dir = opendir("/proc");
    if (!proc_dir) {
        log_message("ERROR: Cannot open /proc for inode map building");
        return -1;
    }
    
    struct dirent *entry;
    while ((entry = readdir(proc_dir)) != NULL && map->count < MAX_INODE_MAP) {
        if (!is_numeric(entry->d_name)) continue;
        
        pid_t pid = atoi(entry->d_name);
        
        char fd_path[MAX_PATH];
        snprintf(fd_path, sizeof(fd_path), "/proc/%d/fd", pid);
        
        DIR *fd_dir = opendir(fd_path);
        if (!fd_dir) continue;
        
        struct dirent *fd_entry;
        while ((fd_entry = readdir(fd_dir)) != NULL && map->count < MAX_INODE_MAP) {
            if (!is_numeric(fd_entry->d_name)) continue;
            
            char link_path[MAX_PATH];
            char link_target[MAX_PATH];
            
            snprintf(link_path, sizeof(link_path), "/proc/%d/fd/%s", pid, fd_entry->d_name);
            
            ssize_t len = readlink(link_path, link_target, sizeof(link_target) - 1);
            if (len < 0) continue;
            link_target[len] = '\0';
            
            unsigned long inode;
            if (sscanf(link_target, "socket:[%lu]", &inode) == 1) {
                int found = 0;
                for (int i = 0; i < map->count; i++) {
                    if (map->entries[i].inode == inode) {
                        found = 1;
                        break;
                    }
                }
                
                if (!found && map->count < MAX_INODE_MAP) {
                    map->entries[map->count].inode = inode;
                    map->entries[map->count].pid = pid;
                    map->count++;
                }
            }
        }
        
        closedir(fd_dir);
    }
    
    closedir(proc_dir);
    log_message("INFO: Built inode map with %d entries", map->count);
    return 0;
}

pid_t find_pid_by_inode(inode_map_t *map, unsigned long inode) {
    for (int i = 0; i < map->count; i++) {
        if (map->entries[i].inode == inode) {
            return map->entries[i].pid;
        }
    }
    return -1;
}

int detect_from_ports(process_list_t *list, inode_map_t *inode_map) {
    list->count = 0;
    
    if (inode_map->count == 0) {
        log_message("INFO: Inode map is empty, no processes with open sockets");
        return 0;
    }
    
    FILE *fp;
    char line[512];
    
    const char *tcp_files[] = {
        "/proc/net/tcp",
        "/proc/net/tcp6",
        "/proc/net/udp",
        "/proc/net/udp6",
        NULL
    };
    
    for (int f = 0; tcp_files[f] != NULL; f++) {
        fp = fopen(tcp_files[f], "r");
        if (!fp) continue;
        
        if (fgets(line, sizeof(line), fp) == NULL) {
            fclose(fp);
            continue;
        }
        
        while (fgets(line, sizeof(line), fp) != NULL) {
            unsigned int local_port, rem_port;
            int state;
            unsigned long txq, rxq, uid, timeout, inode;
            
            if (sscanf(line, "%*d: %*[^:]:%x %*[^:]:%x %x %lx:%lx %*x:%*x %*x %lu %lu %*u %lu",
                       &local_port, &rem_port, &state, &txq, &rxq, &uid, &timeout, &inode) != 8) {
                continue;
            }
            
            if (inode == 0) continue;
            
            pid_t pid = find_pid_by_inode(inode_map, inode);
            if (pid > 0) {
                add_to_process_list(list, pid, DETECT_METHOD_PORT);
            }
        }
        
        fclose(fp);
    }
    
    log_message("INFO: Found %d processes via port/socket correlation", list->count);
    return 0;
}

int compare_pids(const void *a, const void *b) {
    const process_info_t *pa = (const process_info_t *)a;
    const process_info_t *pb = (const process_info_t *)b;
    return pa->pid - pb->pid;
}

void merge_process_lists(process_list_t *result, process_list_t *lists[], int num_lists) {
    result->count = 0;
    
    for (int i = 0; i < num_lists; i++) {
        for (int j = 0; j < lists[i]->count; j++) {
            pid_t pid = lists[i]->procs[j].pid;
            int found = 0;
            
            for (int k = 0; k < result->count; k++) {
                if (result->procs[k].pid == pid) {
                    result->procs[k].detected_by |= lists[i]->procs[j].detected_by;
                    if (!result->procs[k].tgid_valid && lists[i]->procs[j].tgid_valid) {
                        result->procs[k].tgid = lists[i]->procs[j].tgid;
                        result->procs[k].tgid_valid = 1;
                        result->procs[k].is_thread = lists[i]->procs[j].is_thread;
                    }
                    if (strcmp(result->procs[k].comm, "unknown") == 0 && 
                        strcmp(lists[i]->procs[j].comm, "unknown") != 0) {
                        strncpy(result->procs[k].comm, lists[i]->procs[j].comm, MAX_CMDLINE - 1);
                    }
                    if (strlen(result->procs[k].cmdline) == 0 && 
                        strlen(lists[i]->procs[j].cmdline) > 0) {
                        strncpy(result->procs[k].cmdline, lists[i]->procs[j].cmdline, sizeof(result->procs[k].cmdline) - 1);
                    }
                    found = 1;
                    break;
                }
            }
            
            if (!found && result->count < MAX_PROCS) {
                result->procs[result->count] = lists[i]->procs[j];
                result->count++;
            }
        }
    }
    
    qsort(result->procs, result->count, sizeof(process_info_t), compare_pids);
}

void detect_anomalies(process_list_t *all_procs, config_t *config) {
    int total_methods = 0;
    if (config->methods & DETECT_METHOD_PROC) total_methods++;
    if (config->methods & DETECT_METHOD_TASK) total_methods++;
    if (config->methods & DETECT_METHOD_PORT) total_methods++;
    
    log_message("");
    log_message("========================================");
    log_message("ANALYSIS RESULTS");
    log_message("========================================");
    log_message("Total processes analyzed: %d", all_procs->count);
    log_message("Detection methods enabled: %d", total_methods);
    log_message("Alert threshold: %d methods", config->threshold);
    log_message("");
    
    int suspicious_count = 0;
    int hidden_count = 0;
    int skipped_threads = 0;
    int skipped_unknown = 0;
    
    for (int i = 0; i < all_procs->count; i++) {
        process_info_t *proc = &all_procs->procs[i];
        
        if (!proc->tgid_valid) {
            if (config->verbose) {
                log_message("INFO: Skipping process PID=%d (TGID unknown, may have exited)", 
                           proc->pid);
            }
            skipped_unknown++;
            continue;
        }
        
        if (proc->is_thread) {
            if (config->verbose) {
                log_message("INFO: Skipping thread TID=%d (TGID=%d, comm=%s)", 
                           proc->pid, proc->tgid, proc->comm);
            }
            skipped_threads++;
            continue;
        }
        
        int detected_count = 0;
        
        if (proc->detected_by & DETECT_METHOD_PROC) detected_count++;
        if (proc->detected_by & DETECT_METHOD_TASK) detected_count++;
        if (proc->detected_by & DETECT_METHOD_PORT) detected_count++;
        
        if (detected_count < total_methods && detected_count > 0) {
            char methods_str[64] = "";
            if (proc->detected_by & DETECT_METHOD_PROC) strcat(methods_str, "PROC,");
            if (proc->detected_by & DETECT_METHOD_TASK) strcat(methods_str, "TASK,");
            if (proc->detected_by & DETECT_METHOD_PORT) strcat(methods_str, "PORT,");
            
            if (strlen(methods_str) > 0) {
                methods_str[strlen(methods_str) - 1] = '\0';
            }
            
            if (detected_count < config->threshold) {
                log_message("[ALERT] SUSPICIOUS PROCESS DETECTED!");
                log_message("  PID: %d", proc->pid);
                log_message("  Command: %s", proc->comm);
                log_message("  Cmdline: %s", strlen(proc->cmdline) > 0 ? proc->cmdline : "(empty)");
                log_message("  Detected by: %s (%d/%d methods)", methods_str, detected_count, total_methods);
                log_message("");
                suspicious_count++;
            }
            
            if (!(proc->detected_by & DETECT_METHOD_PROC)) {
                log_message("[HIDDEN] Process NOT visible in /proc (hidden from ps)!");
                log_message("  PID: %d", proc->pid);
                log_message("  Command: %s", proc->comm);
                log_message("  Cmdline: %s", strlen(proc->cmdline) > 0 ? proc->cmdline : "(empty)");
                log_message("  Detected by: %s", methods_str);
                log_message("");
                hidden_count++;
            }
        }
    }
    
    log_message("========================================");
    log_message("SUMMARY");
    log_message("========================================");
    log_message("Skipped threads: %d", skipped_threads);
    log_message("Skipped processes (TGID unknown): %d", skipped_unknown);
    log_message("Suspicious processes (below threshold): %d", suspicious_count);
    log_message("Hidden processes (not in /proc): %d", hidden_count);
    log_message("");
    
    if (hidden_count > 0) {
        log_message("WARNING: %d hidden processes detected! System may be compromised.", hidden_count);
    } else if (suspicious_count > 0) {
        log_message("WARNING: %d suspicious processes detected. Further investigation recommended.", suspicious_count);
    } else {
        log_message("OK: No hidden or suspicious processes detected.");
    }
}

void print_usage(const char *prog_name) {
    printf("Usage: %s [OPTIONS]\n", prog_name);
    printf("\nOptions:\n");
    printf("  -m METHODS  Detection methods (comma-separated):\n");
    printf("                proc  - Traverse /proc filesystem (ps visibility check)\n");
    printf("                task  - Check /proc/[pid]/task for each visible PID\n");
    printf("                port  - Correlate network ports with processes\n");
    printf("                all   - Use all methods (default)\n");
    printf("  -t THRESHOLD Alert threshold (1-3). Alert if detected by fewer methods.\n");
    printf("                Default: 2 (alert if detected by < 2 methods)\n");
    printf("  -l LOGFILE   Log output to file (default: stdout only)\n");
    printf("  -v           Verbose output (show skipped threads)\n");
    printf("  -h           Show this help message\n");
    printf("\nExamples:\n");
    printf("  %s -m all -t 2\n", prog_name);
    printf("  %s -m proc,task -t 1 -l /var/log/hidden_proc_detect.log\n", prog_name);
    printf("  %s -v\n", prog_name);
}

int main(int argc, char *argv[]) {
    config_t config = {
        .methods = DETECT_METHOD_ALL,
        .threshold = 2,
        .log_file = "",
        .verbose = 0
    };
    
    int opt;
    while ((opt = getopt(argc, argv, "m:t:l:vh")) != -1) {
        switch (opt) {
            case 'm':
                config.methods = 0;
                char *token = strtok(optarg, ",");
                while (token != NULL) {
                    trim_string(token);
                    if (strcasecmp(token, "proc") == 0) {
                        config.methods |= DETECT_METHOD_PROC;
                    } else if (strcasecmp(token, "task") == 0) {
                        config.methods |= DETECT_METHOD_TASK;
                    } else if (strcasecmp(token, "port") == 0) {
                        config.methods |= DETECT_METHOD_PORT;
                    } else if (strcasecmp(token, "all") == 0) {
                        config.methods = DETECT_METHOD_ALL;
                    } else {
                        fprintf(stderr, "Unknown detection method: %s\n", token);
                        print_usage(argv[0]);
                        return 1;
                    }
                    token = strtok(NULL, ",");
                }
                break;
                
            case 't':
                config.threshold = atoi(optarg);
                if (config.threshold < 1 || config.threshold > 3) {
                    fprintf(stderr, "Threshold must be between 1 and 3\n");
                    print_usage(argv[0]);
                    return 1;
                }
                break;
                
            case 'l':
                strncpy(config.log_file, optarg, sizeof(config.log_file) - 1);
                break;
                
            case 'v':
                config.verbose = 1;
                break;
                
            case 'h':
                print_usage(argv[0]);
                return 0;
                
            default:
                print_usage(argv[0]);
                return 1;
        }
    }
    
    if (strlen(config.log_file) > 0) {
        log_fp = fopen(config.log_file, "a");
        if (!log_fp) {
            fprintf(stderr, "Warning: Cannot open log file %s: %s\n", 
                    config.log_file, strerror(errno));
        }
    }
    
    time_t now = time(NULL);
    log_message("========================================");
    log_message("Hidden Process Detection Tool");
    log_message("Scan started: %s", ctime(&now));
    log_message("========================================");
    
    process_list_t proc_list = {0};
    process_list_t task_list = {0};
    process_list_t port_list = {0};
    inode_map_t inode_map = {0};
    process_list_t *lists[3];
    int num_lists = 0;
    
    if (config.methods & DETECT_METHOD_PROC) {
        log_message("\n[1/3] Running /proc filesystem traversal...");
        if (detect_from_proc(&proc_list) < 0) {
            log_message("ERROR: Failed to detect from /proc");
        }
        lists[num_lists++] = &proc_list;
    }
    
    if (config.methods & DETECT_METHOD_TASK) {
        log_message("\n[2/3] Running task directory scanning...");
        if (detect_from_task_list(&task_list, &proc_list) < 0) {
            log_message("ERROR: Failed to detect from task list");
        }
        lists[num_lists++] = &task_list;
    }
    
    if (config.methods & DETECT_METHOD_PORT) {
        log_message("\n[3/3] Running port/socket correlation...");
        
        if (inode_map.count == 0) {
            log_message("INFO: Building inode map (once)...");
            if (build_inode_map(&inode_map) < 0) {
                log_message("ERROR: Failed to build inode map");
            }
        }
        
        if (detect_from_ports(&port_list, &inode_map) < 0) {
            log_message("ERROR: Failed to detect from ports");
        }
        lists[num_lists++] = &port_list;
    }
    
    process_list_t all_procs = {0};
    merge_process_lists(&all_procs, lists, num_lists);
    
    detect_anomalies(&all_procs, &config);
    
    if (log_fp) {
        fclose(log_fp);
    }
    
    return 0;
}
