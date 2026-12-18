int legacy_leak(int seed);

int main() {
    return legacy_leak(1) > 0 ? 0 : 1;
}
