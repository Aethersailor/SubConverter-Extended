#include <cstdio>

// The Linux Go archive constructor expects argc and argv. musl calls
// .init_array functions without arguments, so the OpenWrt build puts the
// archive's constructor in its own section and invokes it at main entry.
extern "C" {
using GoInit = void (*)(int, char **);
extern GoInit __start_sce_go_init[], __stop_sce_go_init[];
int __real_main(int argc, char **argv);

int __wrap_main(int argc, char **argv) {
    if (__stop_sce_go_init != __start_sce_go_init + 1) {
        std::fputs("Unexpected Go archive initializer count\n", stderr);
        return 1;
    }
    __start_sce_go_init[0](argc, argv);
    return __real_main(argc, argv);
}
}
