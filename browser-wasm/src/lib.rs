use apolo_shared::{BrowserEventDetails, BrowserTelemetryEvent, UrlAnalysisResult};
use std::slice;
use std::sync::Mutex;

const PROTECTED_DOMAINS: &[&str] = &[
    "apple-support.com",
    "sat.gob.mx",
    "bbva.mx",
    "banorte.com",
    "apolo.internal",
    "aegisqro.internal",
];

// Lista que TI publica desde el servidor; vacía = se usan los valores por defecto de arriba.
static CUSTOM_DOMAINS: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn protected_domains() -> Vec<String> {
    let custom = CUSTOM_DOMAINS.lock().unwrap();
    if custom.is_empty() {
        PROTECTED_DOMAINS.iter().map(|s| s.to_string()).collect()
    } else {
        custom.clone()
    }
}

fn extract_host_and_parts(url: &str) -> (&str, &str, &str) {
    let (scheme, rest) = if let Some(idx) = url.find("://") {
        (&url[..idx + 3], &url[idx + 3..])
    } else {
        ("", url)
    };
    let path_idx = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..path_idx];
    let suffix = &rest[path_idx..];
    let host = authority.split(':').next().unwrap_or(authority);
    (scheme, host, suffix)
}

fn detect_script(domain: &str) -> String {
    let mut has_cyrillic = false;
    let mut has_greek = false;
    for ch in domain.chars() {
        match ch {
            '\u{0400}'..='\u{04FF}' | '\u{0500}'..='\u{052F}' => has_cyrillic = true,
            '\u{0370}'..='\u{03FF}' | '\u{1F00}'..='\u{1FFF}' => has_greek = true,
            _ => {}
        }
    }
    match (has_cyrillic, has_greek) {
        (true, false) => "Cyrillic".into(),
        (false, true) => "Greek".into(),
        (true, true) => "Mixed".into(),
        (false, false) => "Latin".into(),
    }
}

fn map_homoglyph(ch: char) -> char {
    match ch {
        // Cyrillic confusables
        'а' | 'А' => 'a',
        'в' | 'В' => 'b',
        'с' | 'С' => 'c',
        'ԁ' => 'd',
        'е' | 'Е' => 'e',
        'һ' => 'h',
        'і' | 'І' => 'i',
        'ј' | 'Ј' => 'j',
        'к' | 'К' => 'k',
        'м' | 'М' => 'm',
        'н' | 'Н' => 'h',
        'о' | 'О' => 'o',
        'р' | 'Р' => 'p',
        'ԛ' => 'q',
        'ѕ' | 'Ѕ' => 's',
        'т' | 'Т' => 't',
        'у' | 'У' => 'y',
        'х' | 'Х' => 'x',
        'ԝ' => 'w',
        // Greek confusables
        'α' | 'Α' => 'a',
        'β' | 'Β' => 'b',
        'ε' | 'Ε' => 'e',
        'ζ' | 'Ζ' => 'z',
        'η' | 'Η' => 'h',
        'ι' | 'Ι' => 'i',
        'κ' | 'Κ' => 'k',
        'μ' | 'Μ' => 'm',
        'ν' | 'Ν' => 'n',
        'ο' | 'Ο' => 'o',
        'ρ' | 'Ρ' => 'p',
        'τ' | 'Τ' => 't',
        'υ' | 'Υ' => 'y',
        'χ' | 'Χ' => 'x',
        other => other.to_ascii_lowercase(),
    }
}

fn to_latin_skeleton(domain: &str) -> String {
    domain.chars().map(map_homoglyph).collect()
}

fn levenshtein(a: &str, b: &str) -> usize {
    let b_chars: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0; b_chars.len() + 1];

    for (i, ca) in a.chars().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1)
                .min(curr[j] + 1)
                .min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

fn similarity(a: &str, b: &str) -> f64 {
    let max_len = a.chars().count().max(b.chars().count());
    if max_len == 0 {
        return 1.0;
    }
    let dist = levenshtein(a, b);
    let raw = 1.0 - (dist as f64 / max_len as f64);
    (raw * 100.0).round() / 100.0
}

pub fn analyze_url(url: &str) -> UrlAnalysisResult {
    analyze_url_with(url, &protected_domains())
}

pub fn analyze_url_with(url: &str, domains: &[String]) -> UrlAnalysisResult {
    let (scheme, host, suffix) = extract_host_and_parts(url);
    let punycode_host = idna::domain_to_ascii(host).unwrap_or_else(|_| host.to_string());
    let punycode_url = format!("{scheme}{punycode_host}{suffix}");

    let detected_script = detect_script(host);
    let skeleton = to_latin_skeleton(host);

    let mut best_target: Option<String> = None;
    let mut best_score = 0.0_f64;

    for target in domains {
        let score = similarity(&skeleton, target);
        if score > best_score {
            best_score = score;
            best_target = Some(target.clone());
        }
    }

    let is_non_latin = detected_script != "Latin";
    let is_exact_legit = !is_non_latin
        && best_target
            .as_deref()
            .map(|t| t.eq_ignore_ascii_case(host))
            .unwrap_or(false);

    let is_suspicious = (is_non_latin && best_score >= 0.75)
        || (!is_exact_legit && best_score >= 0.80);

    let (event_type, action_taken, reason) = if is_suspicious {
        (
            "HOMOGRAPH_BLOCKED".to_string(),
            "BLOCKED".to_string(),
            format!(
                "Homograph/spoofing detected ({detected_script}) targeting {}",
                best_target.as_deref().unwrap_or("protected domain")
            ),
        )
    } else {
        (
            "CLEAN".to_string(),
            "ALLOWED".to_string(),
            "No homograph or typosquatting detected".to_string(),
        )
    };

    UrlAnalysisResult {
        is_suspicious,
        event_type,
        original_url: url.to_string(),
        punycode_url,
        domain: host.to_string(),
        matched_target: best_target,
        detected_script,
        similarity_score: best_score,
        action_taken,
        reason,
    }
}

pub fn analyze_url_to_telemetry(
    url: &str,
    employee_id: &str,
    device_id: &str,
    timestamp: &str,
) -> BrowserTelemetryEvent {
    let res = analyze_url(url);
    BrowserTelemetryEvent {
        employee_id: employee_id.to_string(),
        device_id: device_id.to_string(),
        timestamp: timestamp.to_string(),
        event_type: res.event_type,
        details: BrowserEventDetails {
            original_url: res.original_url,
            punycode_url: res.punycode_url,
            detected_script: res.detected_script,
            similarity_score: res.similarity_score,
            action_taken: res.action_taken,
        },
    }
}

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

#[no_mangle]
pub extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        unsafe {
            let _ = Vec::from_raw_parts(ptr, len, len);
        }
    }
}

/// Recibe una lista UTF-8 separada por comas con los dominios protegidos publicados por TI.
#[no_mangle]
pub extern "C" fn set_protected_domains_wasm(ptr: *const u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    if let Ok(csv) = std::str::from_utf8(bytes) {
        let list: Vec<String> = csv
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if !list.is_empty() {
            *CUSTOM_DOMAINS.lock().unwrap() = list;
        }
    }
}

/// Evaluates a UTF-8 URL and returns a newly allocated UTF-8 JSON `BrowserTelemetryEvent`.
/// Caller must free the returned buffer with `dealloc(ptr, out_len)`.
#[no_mangle]
pub extern "C" fn analyze_url_wasm(
    ptr: *const u8,
    len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    let url = if ptr.is_null() || len == 0 {
        ""
    } else {
        let bytes = unsafe { slice::from_raw_parts(ptr, len) };
        std::str::from_utf8(bytes).unwrap_or("")
    };

    let event = analyze_url_to_telemetry(url, "emp_042", "win_qro_01", "");
    let json = serde_json::to_string(&event).unwrap_or_else(|_| "{}".to_string());
    let bytes = json.into_bytes();
    let res_len = bytes.len();
    if !out_len.is_null() {
        unsafe {
            *out_len = res_len;
        }
    }
    let mut boxed = bytes.into_boxed_slice();
    let res_ptr = boxed.as_mut_ptr();
    std::mem::forget(boxed);
    res_ptr
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_cyrillic_homograph_apple_support() {
        let evt = analyze_url_to_telemetry(
            "https://аpple-support.com/login",
            "emp_042",
            "win_qro_01",
            "2026-11-27T14:32:00Z",
        );
        assert_eq!(evt.event_type, "HOMOGRAPH_BLOCKED");
        assert_eq!(evt.details.detected_script, "Cyrillic");
        assert!(evt.details.similarity_score >= 0.90);
        assert_eq!(evt.details.action_taken, "BLOCKED");
        assert!(evt.details.punycode_url.starts_with("https://xn--"));
    }

    #[test]
    fn detects_greek_homograph_sat() {
        let evt = analyze_url_to_telemetry(
            "https://sαt.gob.mx/portal",
            "emp_042",
            "win_qro_01",
            "2026-11-27T14:32:00Z",
        );
        assert_eq!(evt.event_type, "HOMOGRAPH_BLOCKED");
        assert_eq!(evt.details.detected_script, "Greek");
        assert!(evt.details.similarity_score >= 0.90);
        assert_eq!(evt.details.action_taken, "BLOCKED");
    }

    #[test]
    fn allows_legitimate_protected_domain() {
        let evt = analyze_url_to_telemetry(
            "https://bbva.mx/empresas",
            "emp_042",
            "win_qro_01",
            "2026-11-27T14:32:00Z",
        );
        assert_eq!(evt.event_type, "CLEAN");
        assert_eq!(evt.details.detected_script, "Latin");
        assert_eq!(evt.details.action_taken, "ALLOWED");
    }

    #[test]
    fn allows_unrelated_domain() {
        let evt = analyze_url_to_telemetry(
            "https://example.com/docs",
            "emp_042",
            "win_qro_01",
            "2026-11-27T14:32:00Z",
        );
        assert_eq!(evt.event_type, "CLEAN");
        assert_eq!(evt.details.action_taken, "ALLOWED");
    }

    #[test]
    fn custom_protected_domain_from_policy_is_detected() {
        let domains = vec!["empresa.mx".to_string()];
        let res = analyze_url_with("https://\u{0435}mpresa.mx/login", &domains);
        assert_eq!(res.event_type, "HOMOGRAPH_BLOCKED");
        assert_eq!(res.matched_target.as_deref(), Some("empresa.mx"));
    }
}
