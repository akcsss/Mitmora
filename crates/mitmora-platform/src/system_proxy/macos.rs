//! SystemConfiguration preferences are staged per service and committed together.
//! Read-only inspection never requests authorization.
#![expect(
    unsafe_code,
    reason = "SystemConfiguration and Authorization Services FFI"
)]

use std::collections::BTreeMap;
use std::ptr::{null, null_mut};

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, CFTypeRef, TCFType};
use core_foundation::dictionary::{
    CFDictionary, CFDictionaryCreateMutableCopy, CFMutableDictionary,
};
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use security_framework_sys::authorization::{
    AuthorizationCopyRights, AuthorizationCreate, AuthorizationFlags, AuthorizationFree,
    AuthorizationItem, AuthorizationRef, AuthorizationRights, errAuthorizationCanceled,
    kAuthorizationFlagExtendRights, kAuthorizationFlagInteractionAllowed,
};
use system_configuration_sys::network_configuration::{
    SCNetworkProtocolGetConfiguration, SCNetworkProtocolGetEnabled,
    SCNetworkProtocolSetConfiguration, SCNetworkServiceCopyProtocol, SCNetworkServiceGetEnabled,
    SCNetworkServiceGetServiceID, SCNetworkSetCopyCurrent, SCNetworkSetCopyServices,
};
use system_configuration_sys::preferences::{
    SCPreferencesApplyChanges, SCPreferencesCommitChanges, SCPreferencesCreate,
    SCPreferencesCreateWithAuthorization, SCPreferencesLock, SCPreferencesUnlock,
};
use system_configuration_sys::schema_definitions::kSCEntNetProxies;

use super::native::Fields;
use super::{NativeProxy, PlatformError, SystemProxy, SystemProxySnapshot};

const KEYS: [&str; 8] = [
    "HTTPEnable",
    "HTTPProxy",
    "HTTPPort",
    "HTTPSEnable",
    "HTTPSProxy",
    "HTTPSPort",
    "ProxyAutoConfigEnable",
    "ProxyAutoDiscoveryEnable",
];

pub(super) struct MacProxy;

fn failure(operation: &str) -> PlatformError {
    PlatformError::SystemProxy(format!("macOS SystemConfiguration: {operation}"))
}

struct Authorization(AuthorizationRef);

impl Drop for Authorization {
    fn drop(&mut self) {
        // SAFETY: this owns the successful AuthorizationCreate result until preferences close.
        unsafe {
            AuthorizationFree(self.0, 0);
        }
    }
}

struct LockedPreferences(CFType);

impl Drop for LockedPreferences {
    fn drop(&mut self) {
        // SAFETY: constructed only after successfully locking this preferences session.
        unsafe {
            SCPreferencesUnlock(self.0.as_CFTypeRef());
        }
    }
}

/// Adopt a non-null Create/Copy result. The caller must supply an owned CF object.
unsafe fn owned(value: CFTypeRef) -> Result<CFType, PlatformError> {
    if value.is_null() {
        return Err(failure("preferences unavailable"));
    }
    // SAFETY: the caller transfers one owned reference.
    Ok(unsafe { CFType::wrap_under_create_rule(value) })
}

type Config = CFDictionary<CFType, CFType>;

fn services(prefs: &CFType) -> Result<BTreeMap<String, (CFType, Config)>, PlatformError> {
    let mut result = BTreeMap::new();
    // SAFETY: the set and services array stay alive throughout enumeration. Copy results
    // are adopted once and Get results are retained before leaving their owner's scope.
    unsafe {
        let set = owned(SCNetworkSetCopyCurrent(prefs.as_CFTypeRef()))?;
        let list = SCNetworkSetCopyServices(set.as_CFTypeRef());
        if list.is_null() {
            return Err(PlatformError::Unsupported);
        }
        let array = CFArray::<CFTypeRef>::wrap_under_create_rule(list);
        for service in array.get_all_values() {
            if SCNetworkServiceGetEnabled(service) == 0 {
                continue;
            }
            let id = SCNetworkServiceGetServiceID(service);
            let raw = SCNetworkServiceCopyProtocol(service, kSCEntNetProxies);
            if raw.is_null() {
                continue;
            }
            let protocol = owned(raw)?;
            if id.is_null() || SCNetworkProtocolGetEnabled(raw) == 0 {
                continue;
            }
            let config = SCNetworkProtocolGetConfiguration(raw);
            let dict = if config.is_null() {
                Config::from_CFType_pairs(&[])
            } else {
                Config::wrap_under_get_rule(config)
            };
            result.insert(
                CFString::wrap_under_get_rule(id).to_string(),
                (protocol, dict),
            );
        }
    }
    if result.is_empty() {
        return Err(PlatformError::Unsupported);
    }
    Ok(result)
}

fn read_fields(config: &Config) -> Result<Fields, PlatformError> {
    let mut fields = Fields::new();
    for key in KEYS {
        let Some(value) = config.find(CFString::new(key).as_CFType()) else {
            continue;
        };
        let text = if key.ends_with("Proxy") {
            value.downcast::<CFString>().map(|v| v.to_string())
        } else {
            value
                .downcast::<CFNumber>()
                .and_then(|n| n.to_i32())
                .map(|v| v.to_string())
        }
        .ok_or_else(|| failure("unexpected proxy property type"))?;
        fields.insert(key.into(), text);
    }
    Ok(fields)
}

fn stage(protocol: &CFType, config: &Config, fields: &Fields) -> Result<(), PlatformError> {
    // SAFETY: create an owned mutable copy of the valid configuration dictionary.
    let mut next = unsafe {
        let copy = CFDictionaryCreateMutableCopy(null(), 0, config.as_concrete_TypeRef());
        if copy.is_null() {
            return Err(failure("copy proxy settings"));
        }
        CFMutableDictionary::<CFType, CFType>::wrap_under_create_rule(copy)
    };
    for key in KEYS {
        let name = CFString::new(key).as_CFType();
        match fields.get(key) {
            None => next.remove(name),
            Some(value) if key.ends_with("Proxy") => {
                next.set(name, CFString::new(value).as_CFType())
            }
            Some(value) => {
                let number = value
                    .parse::<i32>()
                    .map_err(|_| failure("invalid numeric property"))?;
                next.set(name, CFNumber::from(number).as_CFType());
            }
        }
    }
    // SAFETY: protocol was copied from the locked session and next lives through the call.
    if unsafe {
        SCNetworkProtocolSetConfiguration(protocol.as_CFTypeRef(), next.as_concrete_TypeRef())
    } == 0
    {
        return Err(failure("stage proxy settings"));
    }
    Ok(())
}

impl SystemProxy for MacProxy {
    fn current(&self) -> Result<SystemProxySnapshot, PlatformError> {
        let name = CFString::new("Mitmora");
        // SAFETY: valid name, default allocator and default preferences domain.
        let prefs = unsafe {
            owned(SCPreferencesCreate(
                null(),
                name.as_concrete_TypeRef(),
                null(),
            ))?
        };
        let mut values = BTreeMap::new();
        for (id, (_, config)) in services(&prefs)? {
            values.insert(id, read_fields(&config)?);
        }
        Ok(NativeProxy::Macos(values).snapshot())
    }

    fn apply(&self, snapshot: &SystemProxySnapshot) -> Result<(), PlatformError> {
        self.replace(&self.current()?, snapshot)
    }

    fn replace(
        &self,
        expected: &SystemProxySnapshot,
        snapshot: &SystemProxySnapshot,
    ) -> Result<(), PlatformError> {
        let Some(NativeProxy::Macos(original)) = &expected.native else {
            return Err(PlatformError::Unsupported);
        };
        let Some(NativeProxy::Macos(target)) = &snapshot.native else {
            return Err(PlatformError::Unsupported);
        };
        let name = CFString::new("Mitmora");
        let mut auth = null_mut();
        // SAFETY: the output pointer is valid and the authorization outlives the locked session.
        let (_auth, locked) = unsafe {
            if AuthorizationCreate(null(), null(), 0, &mut auth) != 0 {
                return Err(PlatformError::AuthUnavailable);
            }
            let authorization = Authorization(auth);
            let right_name = b"system.preferences\0";
            let mut item = AuthorizationItem {
                name: right_name.as_ptr().cast(),
                valueLength: 0,
                value: null_mut(),
                flags: 0,
            };
            let rights = AuthorizationRights {
                count: 1,
                items: &mut item,
            };
            let flags: AuthorizationFlags =
                kAuthorizationFlagInteractionAllowed | kAuthorizationFlagExtendRights;
            let status =
                AuthorizationCopyRights(authorization.0, &rights, null(), flags, null_mut());
            if status == errAuthorizationCanceled {
                return Err(PlatformError::Cancelled);
            }
            if status != 0 {
                return Err(failure("authorization denied"));
            }
            let prefs = owned(SCPreferencesCreateWithAuthorization(
                null(),
                name.as_concrete_TypeRef(),
                null(),
                authorization.0,
            ))?;
            if SCPreferencesLock(prefs.as_CFTypeRef(), 0) == 0 {
                return Err(failure("access denied or network preferences busy"));
            }
            (authorization, LockedPreferences(prefs))
        };
        let live = services(&locked.0)?;
        for (id, fields) in target {
            let (protocol, config) = live
                .get(id)
                .ok_or_else(|| failure("network service changed"))?;
            let current = read_fields(config)?;
            if original.get(id) != Some(&current) {
                return Err(failure("proxy changed during authorization"));
            }
            if current != *fields {
                stage(protocol, config, fields)?;
            }
        }
        let prefs = locked.0.as_CFTypeRef();
        // SAFETY: both calls use the same still-locked preferences reference.
        if unsafe {
            SCPreferencesCommitChanges(prefs) == 0 || SCPreferencesApplyChanges(prefs) == 0
        } {
            return Err(failure("commit or apply proxy settings"));
        }
        Ok(())
    }
}
