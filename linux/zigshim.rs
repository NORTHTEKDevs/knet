// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// One small program, copied under the names that build tools look for, each
// passing its arguments on to zig:
//   zigcc.exe  -> zig cc -target x86_64-linux-musl   (C compiler for the Linux runtime)
//   zigar.exe  -> zig ar
//   clang.exe  -> zig clang                          (for "kryos build --release")
// ZIG names zig.exe.
use std::process::{exit, Command};

fn main() {
    let me = std::env::current_exe().unwrap_or_default();
    let name = me.file_stem().and_then(|s| s.to_str()).unwrap_or("").to_lowercase();
    let Some(zig) = std::env::var_os("ZIG") else {
        eprintln!("Set ZIG to the full path of zig.exe.");
        exit(1);
    };
    let mut cmd = Command::new(zig);
    match name.as_str() {
        "zigcc" => cmd.args(["cc", "-target", "x86_64-linux-musl"]),
        "zigar" => cmd.arg("ar"),
        _ => cmd.arg("clang"),
    };
    // cc-rs adds the Rust triple, which zig does not read.
    cmd.args(std::env::args_os().skip(1).filter(|a| {
        name != "zigcc" || !a.to_string_lossy().starts_with("--target=")
    }));
    match cmd.status() {
        Ok(s) => exit(s.code().unwrap_or(1)),
        Err(e) => {
            eprintln!("Could not start zig: {e}");
            exit(1);
        }
    }
}
