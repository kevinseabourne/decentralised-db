// New fuzz target file

#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Fuzz sharding logic
    if let Ok(key) = std::str::from_utf8(data) {
        let _ = shard_key(key);
    }
});
