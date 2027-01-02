use edl_assurance::Untrusted;
use serde_json::json;

#[test]
fn legitimate_customer_text_with_double_dash_is_accepted() {
    let payload = Untrusted::new(json!({
        "title": "CLI fails when run with --force",
        "body": "Steps: run `edsc check --strict`.\n-- Jane, Acme Support",
    }));
    let token = payload
        .parse_and_verify("SupportTicket", &["title", "body"])
        .expect("ordinary text must pass the membrane");
    assert_eq!(token.fields["title"], "CLI fails when run with --force");
}

#[test]
fn null_bytes_and_blatant_markers_are_rejected() {
    assert!(Untrusted::new(json!({ "title": "a\u{0}b" })).parse_and_verify("T", &["title"]).is_err());
    assert!(Untrusted::new(json!({ "title": "<script>x</script>" })).parse_and_verify("T", &["title"]).is_err());
}

#[test]
fn missing_required_field_is_rejected() {
    assert!(Untrusted::new(json!({ "other": "x" })).parse_and_verify("T", &["title"]).is_err());
}
