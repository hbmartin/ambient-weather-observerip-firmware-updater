//! Entry points re-executed by the sandbox verification in this test binary.

pub use observerip_test_support::isolation::{Launcher, Placement};

#[test]
fn sandbox_probe() {
    observerip_test_support::isolation::sandbox_probe();
}

#[test]
fn an_ordinary_run_of_the_probe_sends_nothing() {
    observerip_test_support::isolation::an_ordinary_run_of_the_probe_sends_nothing();
}
