//! Pure-Rust COM UI Automation (`IUIAutomation` / `CUIAutomation8`) for Windows, plus
//! pure-`std` browser URL extraction, control-type mapping, and password-field helpers.
//!
//! Zero external crates are used; COM calls are gated under
//! `#[cfg(all(feature = "os-native", target_os = "windows"))]`.

/// UIA property IDs from `UIAutomationClient.h`.
#[cfg(all(feature = "os-native", target_os = "windows"))]
pub const UIA_BOUNDING_RECTANGLE_PROPERTY_ID: i32 = 30001;
#[cfg(all(feature = "os-native", target_os = "windows"))]
pub const UIA_CONTROL_TYPE_PROPERTY_ID: i32 = 30003;
#[cfg(all(feature = "os-native", target_os = "windows"))]
pub const UIA_NAME_PROPERTY_ID: i32 = 30005;
#[cfg(all(feature = "os-native", target_os = "windows"))]
pub const UIA_AUTOMATION_ID_PROPERTY_ID: i32 = 30011;
#[cfg(all(feature = "os-native", target_os = "windows"))]
pub const UIA_CLASS_NAME_PROPERTY_ID: i32 = 30012;
#[cfg(all(feature = "os-native", target_os = "windows"))]
pub const UIA_IS_PASSWORD_PROPERTY_ID: i32 = 30019;
#[cfg(all(feature = "os-native", target_os = "windows"))]
pub const UIA_VALUE_VALUE_PROPERTY_ID: i32 = 30045;

/// Common UIA ControlType IDs from `UIAutomationClient.h`.
pub const UIA_CONTROL_TYPE_BUTTON: i32 = 50000;
pub const UIA_CONTROL_TYPE_CHECKBOX: i32 = 50002;
pub const UIA_CONTROL_TYPE_COMBOBOX: i32 = 50003;
pub const UIA_CONTROL_TYPE_EDIT: i32 = 50004;
pub const UIA_CONTROL_TYPE_HYPERLINK: i32 = 50005;
pub const UIA_CONTROL_TYPE_LIST: i32 = 50008;
pub const UIA_CONTROL_TYPE_LISTITEM: i32 = 50007;
pub const UIA_CONTROL_TYPE_MENU: i32 = 50009;
pub const UIA_CONTROL_TYPE_MENUITEM: i32 = 50011;
pub const UIA_CONTROL_TYPE_RADIOBUTTON: i32 = 50013;
pub const UIA_CONTROL_TYPE_TABITEM: i32 = 50019;
pub const UIA_CONTROL_TYPE_TEXT: i32 = 50020;
pub const UIA_CONTROL_TYPE_DOCUMENT: i32 = 50030;
pub const UIA_CONTROL_TYPE_WINDOW: i32 = 50032;
pub const UIA_CONTROL_TYPE_PANE: i32 = 50033;

/// Redacted replacement label for password-input accessibility nodes.
pub const REDACTED_PASSWORD_LABEL: &str = "[REDACTED_PASSWORD_FIELD]";

/// Focused element metadata extracted via Windows UI Automation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FocusedUiInfo {
    pub role: Option<String>,
    pub label: Option<String>,
    pub is_password_field: bool,
    pub url_domain: Option<String>,
    pub bounds: Option<(i32, i32, u32, u32)>,
}

/// Maps a Win32 UIA `ControlType` ID to a canonical lowercase role name.
pub fn uia_control_type_name(control_type: i32) -> &'static str {
    match control_type {
        UIA_CONTROL_TYPE_BUTTON => "button",
        UIA_CONTROL_TYPE_CHECKBOX => "checkbox",
        UIA_CONTROL_TYPE_COMBOBOX => "combobox",
        UIA_CONTROL_TYPE_EDIT => "edit",
        UIA_CONTROL_TYPE_HYPERLINK => "link",
        UIA_CONTROL_TYPE_LISTITEM => "listitem",
        UIA_CONTROL_TYPE_LIST => "list",
        UIA_CONTROL_TYPE_MENU => "menu",
        UIA_CONTROL_TYPE_MENUITEM => "menuitem",
        UIA_CONTROL_TYPE_RADIOBUTTON => "radiobutton",
        UIA_CONTROL_TYPE_TABITEM => "tabitem",
        UIA_CONTROL_TYPE_TEXT => "text",
        UIA_CONTROL_TYPE_DOCUMENT => "document",
        UIA_CONTROL_TYPE_WINDOW => "window",
        UIA_CONTROL_TYPE_PANE => "pane",
        _ => "control",
    }
}

/// Returns `true` when `process_path` identifies a known desktop web browser executable.
pub fn is_browser_process_path(process_path: &str) -> bool {
    let lower = process_path.trim().to_ascii_lowercase();
    let base = lower.rsplit(['\\', '/']).next().unwrap_or(lower.as_str());
    matches!(
        base,
        "chrome.exe"
            | "msedge.exe"
            | "firefox.exe"
            | "brave.exe"
            | "opera.exe"
            | "vivaldi.exe"
            | "arc.exe"
            | "waterfox.exe"
            | "chromium.exe"
    )
}

/// Returns `true` when a UIA `Edit` node matches known Chromium/Edge/Firefox address bars.
pub fn is_browser_address_bar(class_name: &str, automation_id: &str) -> bool {
    if class_name.eq_ignore_ascii_case("OmniboxViewViews") {
        return true;
    }
    matches!(
        automation_id,
        "urlbar-input" | "addressEditBox" | "view_1012" | "view_1022"
    )
}

/// Extracts a normalized lowercase hostname/domain from a raw browser URL string.
///
/// Strips any embedded userinfo (`user:pass@`), port, path, query, and fragment so
/// secrets in query strings or basic-auth URLs never enter `TargetContext::url_domain`.
pub fn extract_url_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_scheme = if let Some((_, rest)) = trimmed.split_once("://") {
        rest
    } else if trimmed.contains('.') && !trimmed.contains(' ') && !trimmed.contains('\\') {
        // Chromium Omnibox sometimes omits `https://` for display URLs.
        trimmed
    } else {
        return None;
    };

    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    if authority.is_empty() {
        return None;
    }
    // Strip any `user:pass@` userinfo.
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        // IPv6 literal `[::1]:8080`
        rest.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty()
        || normalized
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some(normalized)
}

#[cfg(all(feature = "os-native", target_os = "windows"))]
mod win32_com {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::null_mut;
    use std::slice;

    use pony_vesper_safety::PrivacyShield;

    use super::{
        extract_url_domain, is_browser_address_bar, is_browser_process_path, uia_control_type_name,
        FocusedUiInfo, REDACTED_PASSWORD_LABEL, UIA_AUTOMATION_ID_PROPERTY_ID,
        UIA_BOUNDING_RECTANGLE_PROPERTY_ID, UIA_CLASS_NAME_PROPERTY_ID, UIA_CONTROL_TYPE_DOCUMENT,
        UIA_CONTROL_TYPE_EDIT, UIA_CONTROL_TYPE_PROPERTY_ID, UIA_IS_PASSWORD_PROPERTY_ID,
        UIA_NAME_PROPERTY_ID, UIA_VALUE_VALUE_PROPERTY_ID,
    };
    use crate::driver::UiNode;

    const COINIT_MULTITHREADED: u32 = 0x0;
    const CLSCTX_INPROC_SERVER: u32 = 0x1;
    const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;

    const VT_I4: u16 = 3;
    const VT_BSTR: u16 = 8;
    const VT_BOOL: u16 = 11;
    const VT_ARRAY_R8: u16 = 0x2005; // VT_ARRAY (0x2000) | VT_R8 (5)

    // Maximum BFS nodes visited when reading a UI tree or searching a browser URL.
    const MAX_UIA_TREE_NODES: usize = 64;
    const MAX_UIA_TREE_DEPTH: usize = 6;
    const MAX_BROWSER_URL_NODES: usize = 48;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    // CLSID_CUIAutomation8 = {e22ad333-b25f-460c-83d0-0581107395c9}
    const CLSID_CUI_AUTOMATION8: Guid = Guid {
        data1: 0xe22a_d333,
        data2: 0xb25f,
        data3: 0x460c,
        data4: [0x83, 0xd0, 0x05, 0x81, 0x10, 0x73, 0x95, 0xc9],
    };

    // CLSID_CUIAutomation = {ff48dba4-60ef-4201-aa87-54103eef594e}
    const CLSID_CUI_AUTOMATION: Guid = Guid {
        data1: 0xff48_dba4,
        data2: 0x60ef,
        data3: 0x4201,
        data4: [0xaa, 0x87, 0x54, 0x10, 0x3e, 0xef, 0x59, 0x4e],
    };

    // IID_IUIAutomation = {30cbe57d-d9d0-452a-ab13-7ac5ac4825ee}
    const IID_IUI_AUTOMATION: Guid = Guid {
        data1: 0x30cb_e57d,
        data2: 0xd9d0,
        data3: 0x452a,
        data4: [0xab, 0x13, 0x7a, 0xc5, 0xac, 0x48, 0x25, 0xee],
    };

    #[repr(C)]
    struct Variant {
        vt: u16,
        w_reserved1: u16,
        w_reserved2: u16,
        w_reserved3: u16,
        data: [u64; 2],
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(size_of::<Variant>() == 24);
    const _: () = assert!(size_of::<Guid>() == 16);

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> i32;
        fn CoUninitialize();
        fn CoCreateInstance(
            rclsid: *const Guid,
            p_unk_outer: *mut c_void,
            dw_cls_context: u32,
            riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> i32;
    }

    #[link(name = "oleaut32")]
    extern "system" {
        fn VariantClear(pvarg: *mut Variant) -> i32;
        fn SysStringLen(bstr: *const u16) -> u32;
        fn SafeArrayGetLBound(psa: *mut c_void, n_dim: u32, pl_lbound: *mut i32) -> i32;
        fn SafeArrayGetUBound(psa: *mut c_void, n_dim: u32, pl_ubound: *mut i32) -> i32;
        fn SafeArrayAccessData(psa: *mut c_void, ppv_data: *mut *mut c_void) -> i32;
        fn SafeArrayUnaccessData(psa: *mut c_void) -> i32;
    }

    struct ComInitGuard {
        should_uninit: bool,
    }

    impl ComInitGuard {
        fn enter() -> Option<Self> {
            // SAFETY: CoInitializeEx initializes COM for the calling thread.
            let hr = unsafe { CoInitializeEx(null_mut(), COINIT_MULTITHREADED) };
            if hr == 0 || hr == 1 {
                Some(Self {
                    should_uninit: true,
                })
            } else if hr == RPC_E_CHANGED_MODE {
                // Already initialized in STA mode; usable without matching CoUninitialize.
                Some(Self {
                    should_uninit: false,
                })
            } else {
                None
            }
        }
    }

    impl Drop for ComInitGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                // SAFETY: Matches successful S_OK / S_FALSE CoInitializeEx on this thread.
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    struct ComPtr(*mut c_void);

    impl ComPtr {
        fn as_ptr(&self) -> *mut c_void {
            self.0
        }

        /// Reads function pointer at `slot` from this COM object's vtable.
        ///
        /// # Safety
        /// `slot` must be a valid vtable index for the concrete COM interface behind `self.0`.
        unsafe fn vtable_slot(&self, slot: usize) -> *const c_void {
            let vtbl = *(self.0 as *const *const *const c_void);
            *vtbl.add(slot)
        }
    }

    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Slot 2 is `IUnknown::Release` on every COM interface.
                unsafe {
                    let release: extern "system" fn(*mut c_void) -> u32 =
                        std::mem::transmute(self.vtable_slot(2));
                    let _ = release(self.0);
                }
            }
        }
    }

    struct VariantGuard(Variant);

    impl VariantGuard {
        fn empty() -> Self {
            Self(Variant {
                vt: 0,
                w_reserved1: 0,
                w_reserved2: 0,
                w_reserved3: 0,
                data: [0, 0],
            })
        }

        fn as_mut_ptr(&mut self) -> *mut Variant {
            &mut self.0
        }

        fn as_i32(&self) -> Option<i32> {
            if self.0.vt == VT_I4 {
                Some(self.0.data[0] as i32)
            } else {
                None
            }
        }

        fn as_bool(&self) -> Option<bool> {
            if self.0.vt == VT_BOOL {
                Some((self.0.data[0] as u16) != 0)
            } else {
                None
            }
        }

        fn as_string(&self) -> Option<String> {
            if self.0.vt != VT_BSTR {
                return None;
            }
            let ptr = self.0.data[0] as *const u16;
            if ptr.is_null() {
                return Some(String::new());
            }
            // SAFETY: `ptr` is a valid BSTR owned by `self.0` until `VariantClear`.
            unsafe {
                let len = SysStringLen(ptr) as usize;
                let units = slice::from_raw_parts(ptr, len);
                Some(String::from_utf16_lossy(units))
            }
        }

        fn as_rect(&self) -> Option<(i32, i32, u32, u32)> {
            if self.0.vt != VT_ARRAY_R8 {
                return None;
            }
            let psa = self.0.data[0] as *mut c_void;
            if psa.is_null() {
                return None;
            }
            // SAFETY: Reads a 1D SAFEARRAY of 4 f64s (`[left, top, width, height]`) and always unaccesses.
            unsafe {
                let mut lbound: i32 = 0;
                let mut ubound: i32 = -1;
                if SafeArrayGetLBound(psa, 1, &mut lbound) != 0
                    || SafeArrayGetUBound(psa, 1, &mut ubound) != 0
                {
                    return None;
                }
                let count = i64::from(ubound) - i64::from(lbound) + 1;
                if count < 4 {
                    return None;
                }
                let mut data_ptr: *mut c_void = null_mut();
                if SafeArrayAccessData(psa, &mut data_ptr) != 0 || data_ptr.is_null() {
                    return None;
                }
                let vals = slice::from_raw_parts(data_ptr.cast::<f64>(), 4);
                let all_finite = vals.iter().all(|v| v.is_finite());
                let res = if all_finite {
                    let left = vals[0].round() as i32;
                    let top = vals[1].round() as i32;
                    let width = vals[2].round().max(0.0) as u32;
                    let height = vals[3].round().max(0.0) as u32;
                    Some((left, top, width, height))
                } else {
                    None
                };
                let _ = SafeArrayUnaccessData(psa);
                res
            }
        }
    }

    impl Drop for VariantGuard {
        fn drop(&mut self) {
            // SAFETY: VariantClear releases any BSTR/SAFEARRAY owned by `self.0`.
            unsafe {
                let _ = VariantClear(&mut self.0);
            }
        }
    }

    fn create_uia_instance() -> Option<ComPtr> {
        let mut ptr: *mut c_void = null_mut();
        // SAFETY: Try CUIAutomation8 first, falling back to CUIAutomation.
        let hr = unsafe {
            CoCreateInstance(
                &CLSID_CUI_AUTOMATION8,
                null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_IUI_AUTOMATION,
                &mut ptr,
            )
        };
        if hr == 0 && !ptr.is_null() {
            return Some(ComPtr(ptr));
        }
        ptr = null_mut();
        // SAFETY: Fallback to CUIAutomation CLSID.
        let hr2 = unsafe {
            CoCreateInstance(
                &CLSID_CUI_AUTOMATION,
                null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_IUI_AUTOMATION,
                &mut ptr,
            )
        };
        if hr2 == 0 && !ptr.is_null() {
            Some(ComPtr(ptr))
        } else {
            None
        }
    }

    fn uia_get_focused_element(uia: &ComPtr) -> Option<ComPtr> {
        let mut out: *mut c_void = null_mut();
        // SAFETY: Slot 8 of IUIAutomation is `GetFocusedElement(IUIAutomationElement**)`.
        let hr = unsafe {
            let f: extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
                std::mem::transmute(uia.vtable_slot(8));
            f(uia.as_ptr(), &mut out)
        };
        if hr == 0 && !out.is_null() {
            Some(ComPtr(out))
        } else {
            None
        }
    }

    fn uia_element_from_handle(uia: &ComPtr, hwnd: *mut c_void) -> Option<ComPtr> {
        if hwnd.is_null() {
            return None;
        }
        let mut out: *mut c_void = null_mut();
        // SAFETY: Slot 6 of IUIAutomation is `ElementFromHandle(UIA_HWND, IUIAutomationElement**)`.
        let hr = unsafe {
            let f: extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32 =
                std::mem::transmute(uia.vtable_slot(6));
            f(uia.as_ptr(), hwnd, &mut out)
        };
        if hr == 0 && !out.is_null() {
            Some(ComPtr(out))
        } else {
            None
        }
    }

    fn uia_control_view_walker(uia: &ComPtr) -> Option<ComPtr> {
        let mut out: *mut c_void = null_mut();
        // SAFETY: Slot 14 of IUIAutomation is `get_ControlViewWalker(IUIAutomationTreeWalker**)`.
        let hr = unsafe {
            let f: extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
                std::mem::transmute(uia.vtable_slot(14));
            f(uia.as_ptr(), &mut out)
        };
        if hr == 0 && !out.is_null() {
            Some(ComPtr(out))
        } else {
            None
        }
    }

    fn walker_first_child(walker: &ComPtr, elem: &ComPtr) -> Option<ComPtr> {
        let mut out: *mut c_void = null_mut();
        // SAFETY: Slot 4 of IUIAutomationTreeWalker is `GetFirstChildElement`.
        let hr = unsafe {
            let f: extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32 =
                std::mem::transmute(walker.vtable_slot(4));
            f(walker.as_ptr(), elem.as_ptr(), &mut out)
        };
        if hr == 0 && !out.is_null() {
            Some(ComPtr(out))
        } else {
            None
        }
    }

    fn walker_next_sibling(walker: &ComPtr, elem: &ComPtr) -> Option<ComPtr> {
        let mut out: *mut c_void = null_mut();
        // SAFETY: Slot 6 of IUIAutomationTreeWalker is `GetNextSiblingElement`.
        let hr = unsafe {
            let f: extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32 =
                std::mem::transmute(walker.vtable_slot(6));
            f(walker.as_ptr(), elem.as_ptr(), &mut out)
        };
        if hr == 0 && !out.is_null() {
            Some(ComPtr(out))
        } else {
            None
        }
    }

    fn elem_get_property(elem: &ComPtr, prop_id: i32) -> Option<VariantGuard> {
        let mut var = VariantGuard::empty();
        // SAFETY: Slot 10 of IUIAutomationElement is `GetCurrentPropertyValue(PROPERTYID, VARIANT*)`.
        let hr = unsafe {
            let f: extern "system" fn(*mut c_void, i32, *mut Variant) -> i32 =
                std::mem::transmute(elem.vtable_slot(10));
            f(elem.as_ptr(), prop_id, var.as_mut_ptr())
        };
        if hr == 0 {
            Some(var)
        } else {
            None
        }
    }

    fn read_browser_url_domain(uia: &ComPtr, hwnd: *mut c_void) -> Option<String> {
        let root = uia_element_from_handle(uia, hwnd)?;
        let walker = uia_control_view_walker(uia)?;
        let mut queue: Vec<(ComPtr, usize)> = vec![(root, 0)];
        let mut visited = 0usize;

        while !queue.is_empty() && visited < MAX_BROWSER_URL_NODES {
            let (node, depth) = queue.remove(0);
            visited += 1;

            let ctrl_type = elem_get_property(&node, UIA_CONTROL_TYPE_PROPERTY_ID)
                .and_then(|v| v.as_i32())
                .unwrap_or(0);

            if ctrl_type == UIA_CONTROL_TYPE_DOCUMENT {
                if let Some(domain) = elem_get_property(&node, UIA_VALUE_VALUE_PROPERTY_ID)
                    .and_then(|v| v.as_string())
                    .filter(|val| val.contains("://"))
                    .and_then(|val| extract_url_domain(&val))
                {
                    return Some(domain);
                }
            } else if ctrl_type == UIA_CONTROL_TYPE_EDIT {
                let class_name = elem_get_property(&node, UIA_CLASS_NAME_PROPERTY_ID)
                    .and_then(|v| v.as_string())
                    .unwrap_or_default();
                let auto_id = elem_get_property(&node, UIA_AUTOMATION_ID_PROPERTY_ID)
                    .and_then(|v| v.as_string())
                    .unwrap_or_default();
                if is_browser_address_bar(&class_name, &auto_id) {
                    if let Some(domain) = elem_get_property(&node, UIA_VALUE_VALUE_PROPERTY_ID)
                        .and_then(|v| v.as_string())
                        .and_then(|val| extract_url_domain(&val))
                    {
                        return Some(domain);
                    }
                }
            }

            if depth < 5 && visited + queue.len() < MAX_BROWSER_URL_NODES {
                let mut child_opt = walker_first_child(&walker, &node);
                while let Some(child) = child_opt {
                    if visited + queue.len() >= MAX_BROWSER_URL_NODES {
                        break;
                    }
                    let next = walker_next_sibling(&walker, &child);
                    queue.push((child, depth + 1));
                    child_opt = next;
                }
            }
        }
        None
    }

    /// Queries the focused UIA element (and browser URL domain if `process_path` is a browser).
    pub fn query_focused_ui(hwnd: *mut c_void, process_path: &str) -> FocusedUiInfo {
        let Some(_com) = ComInitGuard::enter() else {
            return FocusedUiInfo::default();
        };
        let Some(uia) = create_uia_instance() else {
            return FocusedUiInfo::default();
        };

        let mut info = FocusedUiInfo::default();
        if let Some(focused) = uia_get_focused_element(&uia) {
            if let Some(ct) =
                elem_get_property(&focused, UIA_CONTROL_TYPE_PROPERTY_ID).and_then(|v| v.as_i32())
            {
                info.role = Some(uia_control_type_name(ct).to_string());
            }
            let is_pw = elem_get_property(&focused, UIA_IS_PASSWORD_PROPERTY_ID)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            info.is_password_field = is_pw;
            if is_pw {
                info.label = Some(REDACTED_PASSWORD_LABEL.to_string());
            } else if let Some(name) =
                elem_get_property(&focused, UIA_NAME_PROPERTY_ID).and_then(|v| v.as_string())
            {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    info.label = Some(trimmed.to_string());
                }
            }
            info.bounds = elem_get_property(&focused, UIA_BOUNDING_RECTANGLE_PROPERTY_ID)
                .and_then(|v| v.as_rect());
        }

        if is_browser_process_path(process_path) {
            info.url_domain = read_browser_url_domain(&uia, hwnd);
        }

        info
    }

    /// Walks a bounded breadth-first UIA control subtree for `hwnd`, redacting all password
    /// elements and running all labels through `privacy.redact_text()`.
    pub fn read_bounded_ui_tree(hwnd: *mut c_void, privacy: &PrivacyShield) -> Vec<UiNode> {
        let Some(_com) = ComInitGuard::enter() else {
            return Vec::new();
        };
        let Some(uia) = create_uia_instance() else {
            return Vec::new();
        };
        let Some(root) = uia_element_from_handle(&uia, hwnd) else {
            return Vec::new();
        };
        let Some(walker) = uia_control_view_walker(&uia) else {
            return Vec::new();
        };

        let mut nodes = Vec::new();
        let mut queue: Vec<(ComPtr, usize)> = vec![(root, 0)];

        while !queue.is_empty() && nodes.len() < MAX_UIA_TREE_NODES {
            let (elem, depth) = queue.remove(0);

            let ct = elem_get_property(&elem, UIA_CONTROL_TYPE_PROPERTY_ID)
                .and_then(|v| v.as_i32())
                .unwrap_or(0);
            let is_password_field = elem_get_property(&elem, UIA_IS_PASSWORD_PROPERTY_ID)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let label = if is_password_field {
                REDACTED_PASSWORD_LABEL.to_string()
            } else {
                let raw = elem_get_property(&elem, UIA_NAME_PROPERTY_ID)
                    .and_then(|v| v.as_string())
                    .unwrap_or_default();
                privacy.redact_text(raw.trim())
            };
            let bounds = elem_get_property(&elem, UIA_BOUNDING_RECTANGLE_PROPERTY_ID)
                .and_then(|v| v.as_rect())
                .unwrap_or((0, 0, 0, 0));

            nodes.push(UiNode {
                role: uia_control_type_name(ct).to_string(),
                label,
                is_password_field,
                bounds,
            });

            if depth < MAX_UIA_TREE_DEPTH && nodes.len() + queue.len() < MAX_UIA_TREE_NODES {
                let mut child_opt = walker_first_child(&walker, &elem);
                while let Some(child) = child_opt {
                    if nodes.len() + queue.len() >= MAX_UIA_TREE_NODES {
                        break;
                    }
                    let next = walker_next_sibling(&walker, &child);
                    queue.push((child, depth + 1));
                    child_opt = next;
                }
            }
        }

        nodes
    }
}

#[cfg(all(feature = "os-native", target_os = "windows"))]
pub use win32_com::{query_focused_ui, read_bounded_ui_tree};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_url_domain_normalizes_and_strips_userinfo_and_paths() {
        assert_eq!(
            extract_url_domain("https://App.GitHub.com:443/org/repo?token=secret#top"),
            Some("app.github.com".into())
        );
        assert_eq!(
            extract_url_domain("https://user:pass@vault.example.org/login"),
            Some("vault.example.org".into())
        );
        assert_eq!(
            extract_url_domain("docs.rust-lang.org/std/"),
            Some("docs.rust-lang.org".into())
        );
        assert_eq!(
            extract_url_domain("http://[::1]:8080/health"),
            Some("::1".into())
        );
        assert_eq!(extract_url_domain("   "), None);
        assert_eq!(extract_url_domain("not a url"), None);
    }

    #[test]
    fn browser_process_and_address_bar_detection_works() {
        assert!(is_browser_process_path(
            "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"
        ));
        assert!(is_browser_process_path("C:\\Windows\\msedge.exe"));
        assert!(!is_browser_process_path("C:\\Windows\\notepad.exe"));

        assert!(is_browser_address_bar("OmniboxViewViews", ""));
        assert!(is_browser_address_bar("", "urlbar-input"));
        assert!(is_browser_address_bar("", "addressEditBox"));
        assert!(!is_browser_address_bar("Edit", "searchBox"));
    }

    #[test]
    fn uia_control_type_name_maps_expected_roles() {
        assert_eq!(uia_control_type_name(UIA_CONTROL_TYPE_EDIT), "edit");
        assert_eq!(uia_control_type_name(UIA_CONTROL_TYPE_BUTTON), "button");
        assert_eq!(uia_control_type_name(UIA_CONTROL_TYPE_DOCUMENT), "document");
        assert_eq!(uia_control_type_name(99999), "control");
    }
}
