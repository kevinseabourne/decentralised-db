/// Compatibility module for jwst
/// This module provides backward compatibility for code that uses jwst imports
pub use jwst_core::*;

pub fn print_versions(name: &str, version: &str) {
    println!("🚀 {} v{}", name, version);
    println!("📦 DecentralisedDB - Local-first, privacy-focused database");
}
