#include <cstdio>
#include <iostream>
#include <string>

void unbounded() {
    char line[80];
    gets(line);
}

void bounded() {
    std::string line;
    std::getline(std::cin, line);
}
