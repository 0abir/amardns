pub const DASHBOARD_HTML: &str = include_str!("dashboard.html");

pub fn render_dashboard(machine_id: &str, region: &str) -> String {
    let safe_machine = machine_id
        .replace('\\', "\\\\")
        .replace('\'', "\\'")
        .replace('<', "\\x3c")
        .replace('>', "\\x3e");
    let safe_region = region
        .replace('\\', "\\\\")
        .replace('\'', "\\'")
        .replace('<', "\\x3c")
        .replace('>', "\\x3e");

    DASHBOARD_HTML
        .replace(
            "var _CURRENT_MACHINE_ID='';",
            &format!("var _CURRENT_MACHINE_ID='{}';", safe_machine),
        )
        .replace(
            "var _FLY_REGION='';",
            &format!("var _FLY_REGION='{}';", safe_region),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_dashboard_sanitization() {
        let rendered = render_dashboard("m_123'id", "iad");
        assert!(rendered.contains(r"var _CURRENT_MACHINE_ID='m_123\'id';"));
        assert!(rendered.contains(r"var _FLY_REGION='iad';"));
        assert!(!rendered.contains("Recent whitelist hits"));
        assert!(!rendered.contains("btn-refresh-wl-hits"));
        assert!(!rendered.contains("id=\"wl-hits\""));
        assert!(rendered.contains("renderWhitelistRow"));
    }
}
