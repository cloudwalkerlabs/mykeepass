//! Android native shell for `MyKeePass`.
//!
//! Connects [`mykeepass_slint_mobile_view::MobileAppWindow`] directly to
//! [`mykeepass_app_model::AppController`] in Rust. Any required FFI/JNI
//! entry points are strictly confined to [`android_entry`].

#[forbid(unsafe_code)]
pub mod shell;

#[cfg(target_os = "android")]
mod android_entry;

#[cfg(target_os = "android")]
#[forbid(unsafe_code)]
mod android_services;

#[cfg(target_os = "android")]
#[forbid(unsafe_code)]
mod passkey_provider;

#[cfg(target_os = "android")]
#[forbid(unsafe_code)]
mod saf;
