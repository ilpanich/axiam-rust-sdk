//! What an AXIAM server computes in an OPAQUE exchange, for the stub server of the browser tests.

use axiam_opaque::testing;
use wasm_bindgen::prelude::*;

/// `[setup, registration_response]`, both hex.
#[wasm_bindgen(js_name = registrationStart)]
pub fn registration_start(request_hex: &str) -> Vec<String> {
    let (setup, response) = testing::server_registration_start(request_hex);
    vec![setup, response]
}

/// The `KE2` for a stored record, hex.
#[wasm_bindgen(js_name = loginStart)]
pub fn login_start(setup_hex: &str, record_hex: &str, ke1_hex: &str) -> String {
    testing::server_login_start(setup_hex, record_hex, ke1_hex)
}
