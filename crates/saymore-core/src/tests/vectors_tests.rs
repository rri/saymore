// SPDX-License-Identifier: AGPL-3.0-only
//! Golden vectors shared with the web app (tests/vectors.json).

/// Golden vectors shared with the web app's encoder (`tests/vectors.json`).
#[test]
fn golden_vectors_are_current() {
    let v = crate::tests_vectors::render();
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/vectors.json");
    extern crate std;
    match std::fs::read_to_string(path) {
        Ok(existing) if existing == v => {}
        _ if std::env::var("SAYMORE_WRITE_VECTORS").is_ok() => std::fs::write(path, &v).unwrap(),
        _ => panic!("tests/vectors.json is out of date; rerun with SAYMORE_WRITE_VECTORS=1"),
    }
}
