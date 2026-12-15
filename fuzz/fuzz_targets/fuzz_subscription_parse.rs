#![no_main]

use laravel_rust_webpush_core::{EndpointPolicy, Subscription};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &str| {
    let _ = Subscription::from_json(input);
    let _ = EndpointPolicy::strict().validate(input);
});
