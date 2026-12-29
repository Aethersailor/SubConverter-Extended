//! Process startup for Go archives embedded in OpenWrt executables.
#![cfg(all(target_os = "linux", target_env = "musl"))]

use std::ffi::{c_char, c_int};
use std::io::Write;

type GoInit = unsafe extern "C" fn(c_int, *mut *mut c_char);

unsafe extern "C" {
    static __start_sce_go_init: GoInit;
    static __stop_sce_go_init: [GoInit; 0];
    fn __real_main(argc: c_int, argv: *mut *mut c_char) -> c_int;
}

// musl calls .init_array functions without arguments. The bridge build moves
// Go's constructor into sce_go_init so only this entry point invokes it.
#[unsafe(no_mangle)]
unsafe extern "C" fn __wrap_main(argc: c_int, argv: *mut *mut c_char) -> c_int {
    let start = &raw const __start_sce_go_init;
    let end = (&raw const __stop_sce_go_init).cast::<GoInit>();
    if start.wrapping_add(1) != end {
        let _ = std::io::stderr().write_all(b"Unexpected Go archive initializer count\n");
        return 1;
    }
    // SAFETY: GNU ld defines these bounds for the single constructor above.
    // libc supplies argc and argv once, before the Rust main function runs.
    unsafe {
        (*start)(argc, argv);
        __real_main(argc, argv)
    }
}
