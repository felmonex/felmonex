#include "felmonex/core.h"
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

uint64_t fmx_now_ms(void) {
struct timespec ts;
clock_gettime(CLOCK_MONOTONIC, &ts);
return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static bool is_safe_rel_path(const char *rel_path) {
if (!rel_path || *rel_path == '\0' || *rel_path == '/') return false;
const char *p = rel_path;
while (*p) {
    if (*p == '.' && *(p + 1) == '.' && (*(p + 2) == '/' || *(p + 2) == '\0')) return false;
    const char *slash = strchr(p, '/');
    if (!slash) break;
    p = slash + 1;
}
return true;
}

static void ensure_dir_0700(const char *path) {
struct stat st;
if (stat(path, &st) != 0) {
    (void)mkdir(path, 0700);
} else if (!S_ISDIR(st.st_mode)) {
    (void)unlink(path);
    (void)mkdir(path, 0700);
}
}

const char *fmx_resolve_asset(const char *rel_path, char *buf, size_t max_len) {
if (!buf || max_len == 0) return NULL;
*buf = '\0';
if (!is_safe_rel_path(rel_path)) return NULL;

const char *home = getenv("HOME");
if (strcmp(rel_path, "data/scope.txt") == 0 && home && *home) {
    int n = snprintf(buf, max_len, "%s/.felmonex/data/scope.txt", home);
    if (n > 0 && (size_t)n < max_len && access(buf, F_OK) == 0) return buf;
}
const char *env_home = getenv("FELMONEX_HOME");
if (env_home && *env_home) {
    int n = snprintf(buf, max_len, "%s/%s", env_home, rel_path);
    if (n > 0 && (size_t)n < max_len && access(buf, F_OK) == 0) return buf;
}
char *exe_path = calloc(1024, 1);
if (exe_path) {
    ssize_t len = readlink("/proc/self/exe", exe_path, 1023);
    if (len > 0) {
        *(exe_path + len) = '\0';
        char *dir = dirname(exe_path);
        int n = snprintf(buf, max_len, "%s/../%s", dir, rel_path);
        if (n > 0 && (size_t)n < max_len && access(buf, F_OK) == 0) { free(exe_path); return buf; }
        n = snprintf(buf, max_len, "%s/%s", dir, rel_path);
        if (n > 0 && (size_t)n < max_len && access(buf, F_OK) == 0) { free(exe_path); return buf; }
    }
    free(exe_path);
}
int n = snprintf(buf, max_len, "/opt/felmonex/%s", rel_path);
if (n > 0 && (size_t)n < max_len && access(buf, F_OK) == 0) return buf;

if (home && *home) {
    n = snprintf(buf, max_len, "%s/.felmonex/%s", home, rel_path);
    if (n > 0 && (size_t)n < max_len && access(buf, F_OK) == 0) return buf;
    char d1[1024], d2[1024], d3[1024];
    snprintf(d1, sizeof(d1), "%s/.felmonex", home);
    snprintf(d2, sizeof(d2), "%s/.felmonex/data", home);
    if (strcmp(rel_path, "data/scope.txt") == 0) {
        ensure_dir_0700(d1); ensure_dir_0700(d2);
        FILE *sf = fopen(buf, "w");
        if (sf) { fprintf(sf, "# Fail-closed scope\n127.0.0.1\nlocalhost\n"); fclose(sf); return buf; }
    } else if (strcmp(rel_path, "data/policy/governance.json") == 0) {
        snprintf(d3, sizeof(d3), "%s/.felmonex/data/policy", home);
        ensure_dir_0700(d1); ensure_dir_0700(d2); ensure_dir_0700(d3);
        FILE *gf = fopen(buf, "w");
        if (gf) {
            fprintf(gf, "{\"defaults\":{\"require_human_approval\":true},\"rate_limits\":{\"max_actions_per_minute\":60},\"tool_policies\":{}}");
            fclose(gf); return buf;
        }
    }
}
*buf = '\0';
return NULL;
}

static void apply_child_limits(int timeout_ms) {
struct rlimit rl_nproc = { .rlim_cur = 32, .rlim_max = 32 };
struct rlimit rl_fsize = { .rlim_cur = 16U * 1024U * 1024U, .rlim_max = 16U * 1024U * 1024U };
struct rlimit rl_nofile = { .rlim_cur = 64, .rlim_max = 64 };
rlim_t cpu_sec = (rlim_t)((timeout_ms > 0 ? (timeout_ms + 999) / 1000 : 10));
struct rlimit rl_cpu = { .rlim_cur = cpu_sec, .rlim_max = cpu_sec + 1 };

(void)setrlimit(RLIMIT_NPROC, &rl_nproc);
(void)setrlimit(RLIMIT_FSIZE, &rl_fsize);
(void)setrlimit(RLIMIT_NOFILE, &rl_nofile);
(void)setrlimit(RLIMIT_CPU, &rl_cpu);
#ifdef PR_SET_NO_NEW_PRIVS
(void)prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
#endif
}

int fmx_exec_capture_spec(const fmx_exec_spec_t *spec, char *out_buf, size_t max_len) {
if (!spec || !spec->argv || !spec->argv[0] || !out_buf || max_len == 0) return -1;
*out_buf = '\0';

const char *bin = spec->binary_path ? spec->binary_path : spec->argv[0];
#if FMX_HARDEN_EXEC
if (*bin != '/' || strcmp(bin, spec->argv[0]) != 0) return -1;
if (!fmx_exec_is_allowed_binary(bin)) return -1;
#endif

int timeout_ms = spec->timeout_ms > 0 ? spec->timeout_ms : 10000;
size_t cap = max_len;
if (spec->max_output > 0 && spec->max_output < cap) cap = spec->max_output;

#ifdef PR_SET_CHILD_SUBREAPER
(void)prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
#endif

int pfd[2];
if (pipe2(pfd, O_CLOEXEC | O_NONBLOCK) != 0) return -1;
pid_t pid = fork();
if (pid < 0) { close(*pfd); close(*(pfd + 1)); return -1; }

if (pid == 0) {
    (void)setpgid(0, 0);
    int dn_in = open("/dev/null", O_RDONLY);
    if (dn_in >= 0) { (void)dup2(dn_in, STDIN_FILENO); close(dn_in); }
    int dn_err = open("/dev/null", O_WRONLY);
    if (dn_err >= 0) { (void)dup2(dn_err, STDERR_FILENO); close(dn_err); }
    (void)dup2(*(pfd + 1), STDOUT_FILENO);
    close(*pfd); close(*(pfd + 1));
    apply_child_limits(timeout_ms);

#if FMX_HARDEN_EXEC
    char env_path[] = "PATH=/usr/bin:/bin";
    char env_lc[] = "LC_ALL=C";
    char env_home[] = "HOME=/";
    char *clean_env[] = { env_path, env_lc, env_home, NULL };
    char *const *use_env = spec->envp ? spec->envp : clean_env;
    execve(bin, spec->argv, use_env);
#else
    (void)spec;
    execvp(bin, spec->argv);
#endif
    _exit(127);
}
close(*(pfd + 1));

size_t tot = 0;
bool timed_out = false;
uint64_t deadline = fmx_now_ms() + (uint64_t)timeout_ms;
struct pollfd fds = { .fd = *pfd, .events = POLLIN };

while (tot + 1 < cap) {
    uint64_t now = fmx_now_ms();
    if (now >= deadline) { timed_out = true; break; }
    uint64_t rem = deadline - now;
    int wait_ms = (rem > 2147483647ULL) ? 2147483647 : (int)rem;
    int pr = poll(&fds, 1, wait_ms);
    if (pr == 0) { timed_out = true; break; }
    if (pr < 0) { if (errno == EINTR) continue; break; }
    if (fds.revents & (POLLIN | POLLHUP)) {
        ssize_t r = read(*pfd, out_buf + tot, cap - 1 - tot);
        if (r > 0) tot += (size_t)r;
        else if (r == 0 || (errno != EINTR && errno != EAGAIN)) break;
    } else break;
}
*(out_buf + tot) = '\0';
close(*pfd);

int st = 0;
if (timed_out) { (void)kill(-pid, SIGKILL); (void)waitpid(pid, &st, 0); return -2; }
    if (tot + 1 >= cap) { (void)kill(-pid, SIGKILL); }
(void)waitpid(pid, &st, 0);
return (tot > 2147483647U) ? 2147483647 : (int)tot;
}

int fmx_exec_capture(char *const *argv, char *out_buf, size_t max_len, int timeout_ms) {
if (!argv || !argv[0]) return -1;
fmx_exec_spec_t spec = {
    .binary_path = argv[0],
    .argv = argv,
    .envp = NULL,
    .timeout_ms = timeout_ms,
    .max_output = max_len
};
return fmx_exec_capture_spec(&spec, out_buf, max_len);
}
