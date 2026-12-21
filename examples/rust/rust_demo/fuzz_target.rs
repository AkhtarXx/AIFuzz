#![no_main]
use libfuzzer_sys::fuzz_target;

/// Store one byte of the input into a small heap buffer.
///
/// Planted bug: when the input starts with b"BOOM", `idx` is set to
/// `buf.len()` and the unchecked write lands one byte past the heap
/// allocation. Under `cargo fuzz build --sanitizer address` this is reported
/// deterministically as an AddressSanitizer heap-buffer-overflow.
fn process_input(data: &[u8]) {
    let mut buf: Vec<u8> = vec![0u8; 8];
    if data.is_empty() {
        std::hint::black_box(&buf);
        return;
    }
    let idx = if data.starts_with(b"BOOM") {
        buf.len()
    } else {
        (data[0] as usize) % buf.len()
    };
    unsafe {
        *buf.get_unchecked_mut(idx) = data[0];
    }
    std::hint::black_box(&buf);
}

fuzz_target!(|data: &[u8]| {
    process_input(data);
});
