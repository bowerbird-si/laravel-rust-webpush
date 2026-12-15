//! Extract documentation snippets so the integration test compiles the published examples.
use std::{env, fs, io, path::PathBuf};

fn main() -> io::Result<()> {
    let docs = PathBuf::from("../../docs");
    let mut examples = String::new();
    if docs.is_dir() {
        for slug in [
            "cookbook",
            "getting-started",
            "configuration",
            "migrating-from-php",
        ] {
            let path = docs.join(format!("{slug}.md"));
            println!("cargo:rerun-if-changed={}", path.display());
            let text = fs::read_to_string(path)?;
            for (index, code) in text.split("```rust\n").skip(1).enumerate() {
                let (code, _) = code
                    .split_once("\n```")
                    .ok_or(io::Error::other("unclosed Rust code fence"))?;
                add_example(&mut examples, &slug.replace('-', "_"), index, code);
            }
        }
        let path = docs.join("home.toml");
        println!("cargo:rerun-if-changed={}", path.display());
        let text = fs::read_to_string(path)?;
        for (index, example) in text.split("code = \"\"\"").skip(1).enumerate() {
            let (code, _) = example
                .split_once("\"\"\"")
                .ok_or(io::Error::other("unclosed home example"))?;
            add_example(&mut examples, "home", index, code);
        }
    }
    let out = env::var_os("OUT_DIR").ok_or(io::Error::other("OUT_DIR is unavailable"))?;
    fs::write(PathBuf::from(out).join("docs_examples.rs"), examples)
}

fn add_example(output: &mut String, page: &str, index: usize, code: &str) {
    output.push_str(&format!("mod {page}_{index} {{\n{code}\n}}\n"));
}
