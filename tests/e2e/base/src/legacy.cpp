#include <cstdlib>

int legacy_leak(int seed) {
    int* buffer = static_cast<int*>(std::malloc(sizeof(int) * 4));
    if (buffer == nullptr) {
        return 0;
    }
    buffer[0] = seed;
    return buffer[0];
}
