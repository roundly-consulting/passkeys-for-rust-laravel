//! Fleet sweep pins: no panic outside an application.

use package_toolkit_for_rust_laravel::app::NoApplication;
use passkeys_for_rust_laravel::{PasskeySettings, PasskeysError, passkeys};

fn no_application(error: &PasskeysError) -> bool {
    matches!(error, PasskeysError::Framework(error) if error.downcast_ref::<NoApplication>().is_some())
}

#[tokio::test]
async fn the_helper_is_an_error_outside_an_application() {
    let error = passkeys().await.err().unwrap_or_else(|| panic!("resolved"));
    assert!(no_application(&error), "{error:?}");
}

#[test]
fn the_settings_are_an_error_outside_an_application() {
    let error = PasskeySettings::current().err().unwrap_or_else(|| panic!("read"));
    assert!(no_application(&error), "{error:?}");
}

#[test]
fn the_config_is_the_defaults_outside_an_application() {
    let config = passkeys_for_rust_laravel::PasskeysConfig::current();
    assert_eq!(config.key_type, "bigint");
    let error = config.settings().err().unwrap_or_else(|| panic!("checked"));
    assert!(no_application(&error), "{error:?}");
}
