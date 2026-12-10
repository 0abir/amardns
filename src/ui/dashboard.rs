pub const DASHBOARD_HTML: &str = include_str!("dashboard.html");

pub fn render_dashboard(machine_id: &str, region: &str) -> String {
    DASHBOARD_HTML.replacen(
        r#"data-machine="" data-region="""#,
        &format!(
            r#"data-machine="{}" data-region="{}""#,
            super::error::html_escape(machine_id),
            super::error::html_escape(region)
        ),
        1,
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn deployment_metadata_is_attribute_text() {
        let html = super::render_dashboard("instance&alpha", "region");
        assert!(html.contains(r#"data-machine="instance&amp;alpha" data-region="region""#));
    }
}
