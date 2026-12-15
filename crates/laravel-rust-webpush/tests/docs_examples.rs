//! Compile each Rust example directly from the package documentation.
#![allow(
    dead_code,
    reason = "examples are compile-checked without sending notifications"
)]

include!(concat!(env!("OUT_DIR"), "/docs_examples.rs"));
