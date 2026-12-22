#![no_main]

use libfuzzer_sys::fuzz_target;
use sealim_core::{verify, TrustStore};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let trust = TrustStore::default();
        let _ = verify(text, None, &trust, None);
    }
});