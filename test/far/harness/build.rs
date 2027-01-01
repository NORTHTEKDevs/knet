// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// Links far.kry, made into an object file by object.sh.
fn main() {
    let obj = std::env::var("FAR_OBJ").expect("FAR_OBJ: run run.sh, or object.sh first");
    println!("cargo:rustc-link-arg={obj}");
    println!("cargo:rerun-if-env-changed=FAR_OBJ");
    println!("cargo:rerun-if-changed={obj}");
}
