#include <cstdlib>

int legacy_leak(int seed);

int read_null() {
    int* ptr = nullptr;
    return *ptr;
}

int main(int argc, char** argv) {
    if (argc > 1) {
        return std::system(argv[1]);
    }
    return legacy_leak(1) > 0 ? read_null() : 1;
}
