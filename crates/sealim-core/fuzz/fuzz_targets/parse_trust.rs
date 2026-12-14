#![no_main]

use libfuzzer_sys::fuzz_target;
use sealim_core::TrustStore;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = TrustStore::from_file_json(text);
    }
});