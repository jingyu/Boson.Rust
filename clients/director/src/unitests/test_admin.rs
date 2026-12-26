use super::*;

#[test]
fn admin_page_query_contains_pagination_and_ordering() {
    let query = page_query(2, 10, &[Sort::desc("createdAt")]);
    assert!(query.contains(&("page".to_owned(), "2".to_owned())));
    assert!(query.contains(&("pageSize".to_owned(), "10".to_owned())));
    assert!(query.contains(&("orderBy".to_owned(), "createdAt.desc".to_owned())));
}

#[test]
fn admin_response_errors_preserve_http_classification() {
    let error = admin_response_error(404, r#"{"message":"not found"}"#);
    assert!(matches!(error, Error::NotFound(_)));
    assert_eq!(error.status(), Some(404));

    let error = admin_response_error(401, "unauthorized");
    assert!(matches!(error, Error::Unauthorized(_)));
    assert_eq!(error.status(), Some(401));

    let error = admin_response_error(409, "conflict");
    assert!(matches!(error, Error::Conflict(_)));
    assert_eq!(error.status(), Some(409));
}

#[test]
fn admin_tokens_are_issued_with_the_configured_identity() {
    let key = SignKeyPair::random();
    let node_id = Id::random();
    let token = sign_admin_token(
        &key,
        &Id::from(key.public_key()),
        &node_id,
        Duration::from_secs(60),
    )
    .unwrap();
    assert!(!token.is_empty());
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .unwrap();
    assert_eq!(bytes.first(), Some(&0xd2));
}
