fn main() {
    println!("cargo:rerun-if-changed=c_src/disk_recovery.c");
    cc::Build::new()
        .file("c_src/disk_recovery.c")
        .flag("-fblocks")
        .compile("disk_recovery");
    println!("cargo:rustc-link-lib=framework=CoreServices");
    println!("cargo:rustc-link-lib=framework=CoreFoundation");
    println!("cargo:rustc-link-lib=framework=Security");
}
