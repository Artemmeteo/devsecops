#include <stdio.h>

void unbounded(void) {
    char line[80];
    gets(line);
}

void bounded(void) {
    char line[80];
    fgets(line, sizeof(line), stdin);
}
