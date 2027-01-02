use serde_json::Value;

/// Number of single-file `resource_limit` / `timeout` attempts allowed before
/// automatically promoting a non-recovery task to `multi_file` Lake merge.
pub const MULTI_FILE_RESOURCE_FALLBACK_ATTEMPTS: i32 = 3;

/// Lean 4 C++ kernel `-M` memory limit diagnostic (`lean::memory_exception`).
const KERNEL_EXCESSIVE_MEMORY_DIAG: &str = "(kernel) excessive memory consumption detected";

pub(super) fn is_kernel_memory_rejection(receipt_json: &Value) -> bool {
    receipt_json
        .get("detail")
        .and_then(Value::as_str)
        .is_some_and(|detail| detail.contains(KERNEL_EXCESSIVE_MEMORY_DIAG))
}
