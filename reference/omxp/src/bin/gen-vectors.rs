//! Writes the deterministic test vectors to `test-vectors/` (repository root).
use std::path::PathBuf;

fn main() {
    let root = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors"));
    let files = omxp::vectors::generate().unwrap_or_else(|e| panic!("generating vectors: {e}"));
    for (path, bytes) in &files {
        let p = root.join(path);
        std::fs::create_dir_all(p.parent().expect("has parent")).expect("mkdir");
        std::fs::write(&p, bytes).expect("write");
    }
    println!("wrote {} files to {}", files.len(), root.display());
}
