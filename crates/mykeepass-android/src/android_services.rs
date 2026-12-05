//! Worker-side Android adapters. The Activity owns the native OS interactions.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use jni::errors::{Error, JniError, Result as JniResult};
use jni::objects::{JByteArray, JObject, JString};
use jni::refs::Global;
use jni::signature::MethodSignature;
use jni::strings::JNIStr;
use jni::{Env, JValue, JValueOwned, JavaVM, jni_sig, jni_str};
use mykeepass_app_config::AppPaths;
use mykeepass_app_model::ControllerConfig;
use mykeepass_app_model::services::{ClipboardPort, FilePickerPort, PickedBytes, PickedDocument};
use secrecy::{ExposeSecret, SecretString};

use crate::saf::AndroidSafFactory;
use mykeepass_core::{BiometricGate, PlatformError, SecretStore};
use zeroize::Zeroizing;

pub(crate) struct AndroidServices {
    vm: JavaVM,
    activity: Global<JObject<'static>>,
    authenticating: AtomicUsize,
    picking_document: AtomicUsize,
}

impl AndroidServices {
    pub(crate) fn new(vm: JavaVM, activity: Global<JObject<'static>>) -> Self {
        Self {
            vm,
            activity,
            authenticating: AtomicUsize::new(0),
            picking_document: AtomicUsize::new(0),
        }
    }

    pub(crate) fn controller_config(self: &Arc<Self>, paths: AppPaths) -> ControllerConfig {
        let mut config = ControllerConfig::new(
            paths,
            Arc::new(AndroidSecretStore {
                services: self.clone(),
                sealed: false,
            }),
        );
        config.biometric_secrets = Some(Arc::new(AndroidSecretStore {
            services: self.clone(),
            sealed: true,
        }));
        config.biometrics = Some(self.clone());
        config.clipboard = Some(self.clone());
        config.file_picker = Some(self.clone());
        config.document_storage = Some(Arc::new(AndroidSafFactory(self.clone())));
        config
    }

    pub(crate) fn authenticating(&self) -> bool {
        self.authenticating.load(Ordering::Acquire) != 0
    }

    pub(crate) fn picking_document(&self) -> bool {
        self.picking_document.load(Ordering::Acquire) != 0
    }

    pub(crate) fn is_activity(&self, env: &Env<'_>, activity: &JObject<'_>) -> JniResult<bool> {
        env.is_same_object(&self.activity, activity)
    }

    pub(crate) fn set_handles_back(&self, enabled: bool) -> Result<(), PlatformError> {
        self.call("Android could not update its Back callback", |call| {
            call.invoke(
                jni_str!("setHandlesBack"),
                jni_sig!((boolean) -> void),
                &[JValue::Bool(enabled.into())],
            )?;
            Ok(())
        })
    }

    pub(crate) fn open_url(&self, url: &str) -> Result<(), String> {
        self.call("No app could open this link", |call| {
            let link = call.env.new_string(url)?;
            call.invoke(
                jni_str!("openWebLink"),
                jni_sig!((JString) -> void),
                &[JValue::Object(link.as_ref())],
            )?;
            Ok(())
        })
        .map_err(|error| error.to_string())
    }

    pub(crate) fn open_licenses(&self) -> Result<(), PlatformError> {
        self.call("Android could not open third-party licenses", |call| {
            call.invoke(jni_str!("showLicenses"), jni_sig!(() -> void), &[])?;
            Ok(())
        })
    }

    fn begin_authentication(&self) -> NativeRequest<'_> {
        self.authenticating.fetch_add(1, Ordering::AcqRel);
        NativeRequest(&self.authenticating)
    }

    fn call<T>(
        &self,
        operation: &'static str,
        f: impl FnOnce(&mut ActivityCall<'_, '_>) -> JniResult<T>,
    ) -> Result<T, PlatformError> {
        let mut cancelled = false;
        // Controller workers are native Rust threads. Attach for the call and let
        // JNI release the local references and detach on return when necessary.
        let result = self.vm.attach_current_thread_for_scope(|env| {
            let result = f(&mut ActivityCall {
                env,
                activity: &self.activity,
            });
            if let Err(Error::JavaException) = &result {
                let exception = env.exception_occurred();
                env.exception_clear();
                if let Some(exception) = exception {
                    cancelled = env
                        .is_instance_of(
                            &exception,
                            jni_str!("java/util/concurrent/CancellationException"),
                        )
                        .unwrap_or(false);
                }
            }
            result
        });
        result.map_err(|_: Error| {
            if cancelled {
                PlatformError::Cancelled
            } else {
                PlatformError::Backend(operation.into())
            }
        })
    }
}

struct NativeRequest<'a>(&'a AtomicUsize);

impl Drop for NativeRequest<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct ActivityCall<'env, 'local> {
    env: &'env mut Env<'local>,
    activity: &'env Global<JObject<'static>>,
}

impl<'local> ActivityCall<'_, 'local> {
    fn invoke(
        &mut self,
        method: &JNIStr,
        signature: MethodSignature<'_, '_>,
        args: &[JValue<'_>],
    ) -> JniResult<JValueOwned<'local>> {
        self.env.call_method(self.activity, method, signature, args)
    }

    fn take_string(&mut self, value: JValueOwned<'local>) -> JniResult<Option<String>> {
        let object = value.l()?;
        if object.is_null() {
            return Ok(None);
        }
        self.env
            .cast_local::<JString>(object)?
            .try_to_string(self.env)
            .map(Some)
    }

    fn take_bytes(&mut self, value: JValueOwned<'local>) -> JniResult<Option<Zeroizing<Vec<u8>>>> {
        let object = value.l()?;
        if object.is_null() {
            return Ok(None);
        }
        let array = self.env.cast_local::<JByteArray>(object)?;
        let bytes = self.env.convert_byte_array(&array).map(Zeroizing::new);
        let length = array.len(self.env)?;
        let zeros = [0; 1024];
        for offset in (0..length).step_by(zeros.len()) {
            let count = (length - offset).min(zeros.len());
            let start =
                i32::try_from(offset).map_err(|_| Error::JniCall(JniError::InvalidArguments))?;
            array.set_region(self.env, start, &zeros[..count])?;
        }
        bytes.map(Some)
    }
}

struct AndroidSecretStore {
    services: Arc<AndroidServices>,
    sealed: bool,
}

impl SecretStore for AndroidSecretStore {
    fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
        let _authentication = self.sealed.then(|| self.services.begin_authentication());
        self.services
            .call("Android Keystore could not read the secret", |call| {
                let key = call.env.new_string(key)?;
                let value = call.invoke(
                    jni_str!("secretGet"),
                    jni_sig!((key: JString, sealed: bool) -> [i8]),
                    &[JValue::Object(&key), JValue::Bool(self.sealed)],
                )?;
                call.take_bytes(value)
            })
    }

    fn contains_secret(&self, key: &str) -> Result<bool, PlatformError> {
        self.services
            .call("Android Keystore could not check enrollment", |call| {
                let key = call.env.new_string(key)?;
                call.invoke(
                    jni_str!("secretContains"),
                    jni_sig!((key: JString, sealed: bool) -> bool),
                    &[JValue::Object(&key), JValue::Bool(self.sealed)],
                )?
                .z()
            })
    }

    fn set_secret(&self, key: &str, secret: &[u8]) -> Result<(), PlatformError> {
        let _authentication = self.sealed.then(|| self.services.begin_authentication());
        self.services
            .call("Android Keystore could not save the secret", |call| {
                let key = call.env.new_string(key)?;
                let bytes = call.env.byte_array_from_slice(secret)?;
                call.invoke(
                    jni_str!("secretSet"),
                    jni_sig!((key: JString, bytes: [i8], sealed: bool) -> ()),
                    &[
                        JValue::Object(&key),
                        JValue::Object(&bytes),
                        JValue::Bool(self.sealed),
                    ],
                )?
                .v()
            })
    }

    fn delete_secret(&self, key: &str) -> Result<(), PlatformError> {
        self.services
            .call("Android Keystore could not delete the secret", |call| {
                let key = call.env.new_string(key)?;
                call.invoke(
                    jni_str!("secretDelete"),
                    jni_sig!((key: JString, sealed: bool) -> ()),
                    &[JValue::Object(&key), JValue::Bool(self.sealed)],
                )?
                .v()
            })
    }
}

impl BiometricGate for AndroidServices {
    fn is_available(&self) -> bool {
        self.call("Biometrics unavailable", |call| {
            call.invoke(jni_str!("biometricAvailable"), jni_sig!(() -> bool), &[])?
                .z()
        })
        .unwrap_or(false)
    }

    fn verify(&self, reason: &str) -> Result<(), PlatformError> {
        let _authentication = self.begin_authentication();
        self.call("Biometric authentication unavailable", |call| {
            let reason = call.env.new_string(reason)?;
            call.invoke(
                jni_str!("biometricVerify"),
                jni_sig!((reason: JString) -> ()),
                &[JValue::Object(&reason)],
            )?
            .v()
        })
    }
}

impl ClipboardPort for AndroidServices {
    fn write_secret(&self, secret: &SecretString) -> Result<(), String> {
        self.call("Android clipboard unavailable", |call| {
            let bytes = call
                .env
                .byte_array_from_slice(secret.expose_secret().as_bytes())?;
            call.invoke(
                jni_str!("clipboardWrite"),
                jni_sig!((bytes: [i8]) -> ()),
                &[JValue::Object(&bytes)],
            )?
            .v()
        })
        .map_err(|error| error.to_string())
    }

    fn read_text_sha256(&self) -> Result<Option<[u8; 32]>, String> {
        let hash = self
            .call("Android clipboard requires foreground focus", |call| {
                let value = call.invoke(jni_str!("clipboardHash"), jni_sig!(() -> [i8]), &[])?;
                call.take_bytes(value)
            })
            .map_err(|error| error.to_string())?;
        hash.map(|bytes| {
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| "Invalid Android clipboard digest".to_owned())
        })
        .transpose()
    }

    fn clear(&self) -> Result<(), String> {
        self.call("Android clipboard requires foreground focus", |call| {
            call.invoke(jni_str!("clipboardClear"), jni_sig!(() -> ()), &[])?
                .v()
        })
        .map_err(|error| error.to_string())
    }
}

#[derive(Clone, Copy)]
pub(crate) enum DocumentRead {
    Import = 0,
    Vault = 1,
    Digest = 2,
}

impl AndroidServices {
    fn pick_document(&self, name: Option<&str>, persist: bool) -> Result<Option<String>, String> {
        self.picking_document.fetch_add(1, Ordering::AcqRel);
        let _request = NativeRequest(&self.picking_document);
        self.call(
            "Android document picker unavailable or permission denied",
            |call| {
                let name = name
                    .map(|s| call.env.new_string(s))
                    .transpose()?
                    .unwrap_or_default();
                let value = call.invoke(
                    jni_str!("pickDocument"),
                    jni_sig!((name: JString, persist: bool) -> JString),
                    &[JValue::Object(&name), JValue::Bool(persist)],
                )?;
                call.take_string(value)
            },
        )
        .map_err(|error| error.to_string())
    }

    fn document_name(&self, id: &str) -> Result<String, String> {
        self.call("Could not query Android document name", |call| {
            let id = call.env.new_string(id)?;
            let value = call.invoke(
                jni_str!("documentName"),
                jni_sig!((id: JString) -> JString),
                &[JValue::Object(&id)],
            )?;
            call.take_string(value)
        })
        .map(Option::unwrap_or_default)
        .map_err(|error| error.to_string())
    }

    pub(crate) fn has_read_grant(&self, id: &str) -> Result<bool, PlatformError> {
        self.call("Could not inspect Android document permission", |call| {
            let id = call.env.new_string(id)?;
            call.invoke(
                jni_str!("documentHasReadGrant"),
                jni_sig!((id: JString) -> bool),
                &[JValue::Object(&id)],
            )?
            .z()
        })
    }

    pub(crate) fn read_document(
        &self,
        id: &str,
        limit: i32,
        mode: DocumentRead,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
        self.call(
            "Could not read Android document within size limit",
            |call| {
                let id = call.env.new_string(id)?;
                let value = call.invoke(
                    jni_str!("documentRead"),
                    jni_sig!((id: JString, limit: i32, mode: i32) -> [i8]),
                    &[
                        JValue::Object(&id),
                        JValue::Int(limit),
                        JValue::Int(mode as i32),
                    ],
                )?;
                call.take_bytes(value)
            },
        )
    }

    pub(crate) fn publish_document(
        &self,
        id: &str,
        limit: i32,
        expected: &[u8; 32],
        bytes: &[u8],
    ) -> Result<i32, PlatformError> {
        self.call(
            "Could not write and verify Android vault document",
            |call| {
                let id = call.env.new_string(id)?;
                let expected = call.env.byte_array_from_slice(expected)?;
                let bytes = call.env.byte_array_from_slice(bytes)?;
                call.invoke(
                    jni_str!("documentPublish"),
                    jni_sig!((id: JString, limit: i32, expected: [i8], bytes: [i8]) -> i32),
                    &[
                        JValue::Object(&id),
                        JValue::Int(limit),
                        JValue::Object(&expected),
                        JValue::Object(&bytes),
                    ],
                )?
                .i()
            },
        )
    }

    fn pick_vault(&self, name: Option<&str>) -> Result<Option<PickedDocument>, String> {
        let Some(id) = self.pick_document(name, true)? else {
            return Ok(None);
        };
        let display_name = self.document_name(&id)?;
        Ok(Some(PickedDocument {
            id,
            display_name,
            provider_hint: "Device / Cloud File".into(),
        }))
    }

    fn pick_bytes(&self, limit: i32) -> Result<Option<PickedBytes>, String> {
        let Some(id) = self.pick_document(None, false)? else {
            return Ok(None);
        };
        let display_name = self.document_name(&id)?;
        let bytes = self
            .read_document(&id, limit, DocumentRead::Import)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "The selected Android document is no longer available".to_owned())?;
        Ok(Some(PickedBytes {
            display_name,
            bytes,
        }))
    }
}

impl FilePickerPort for AndroidServices {
    fn pick_open_vault(&self) -> Result<Option<PickedDocument>, String> {
        self.pick_vault(None)
    }

    fn pick_create_vault(&self, suggested_name: &str) -> Result<Option<PickedDocument>, String> {
        self.pick_vault(Some(suggested_name))
    }

    fn pick_keyfile_bytes(&self) -> Result<Option<PickedBytes>, String> {
        self.pick_bytes(4 * 1024 * 1024)
    }

    fn pick_import_attachment(&self) -> Result<Option<PickedBytes>, String> {
        self.pick_bytes(crate::saf::vault_limit())
    }

    fn pick_output(&self, suggested_name: &str) -> Result<Option<String>, String> {
        self.pick_document(Some(suggested_name), false)
    }

    fn write_output(&self, id: &str, bytes: &[u8]) -> Result<(), String> {
        self.call("Could not write Android output document", |call| {
            let id = call.env.new_string(id)?;
            let bytes = call.env.byte_array_from_slice(bytes)?;
            call.invoke(
                jni_str!("documentExport"),
                jni_sig!((id: JString, bytes: [i8]) -> ()),
                &[JValue::Object(&id), JValue::Object(&bytes)],
            )?
            .v()
        })
        .map_err(|error| error.to_string())
    }

    fn pick_custom_ca_pem(&self) -> Result<Option<PickedBytes>, String> {
        self.pick_bytes(1024 * 1024)
    }
}
