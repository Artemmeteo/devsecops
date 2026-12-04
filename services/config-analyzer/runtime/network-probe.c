#include <arpa/inet.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

/* The same child connects directly and attempts the connection under the launcher. */
int main(int argc, char **argv) {
    if (argc == 2) {
        pid_t pid = fork();
        if (pid == 0) {
            execl(argv[0], argv[0], argv[1], "child", NULL);
            _exit(1);
        }
        int status;
        if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
            return 1;
        return WEXITSTATUS(status);
    }
    if (argc != 3)
        return 1;
    struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_port = htons(atoi(argv[1])),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
    };
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&address, sizeof(address)) < 0)
        return errno == EPERM ? 42 : 1;
    close(fd);
    return 0;
}
