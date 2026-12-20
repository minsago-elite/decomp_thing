extern int left(int), right(int);
__attribute__((noinline)) int measured(int x) {
    int y = left(x);
    return right(y) + 7;
}
int main(void) { return measured(2) != 13; }
