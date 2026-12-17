#![no_main]

use libfuzzer_sys::fuzz_target;
use onenote_parser::Parser;
use typed_path::TypedPath;

// The seeds in `tests/samples/encrypted-fuzz` are password-protected sections
// with this password.
fuzz_target!(|data: &[u8]| {
    let _ = Parser::new()
        .with_password("password")
        .parse_section_buffer(data, TypedPath::derive("fuzz.one"));
});
