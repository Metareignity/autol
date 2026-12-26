use ed25519_dalek::SigningKey;
use edl_auth::{
    base64url_decode, base64url_encode, AuthError, JwksKey, JwksKeySet, JwtToken, JwtValidation,
    OidcClaims, RbacGuard, MAX_JWT_BYTES,
};
use rand::rngs::OsRng;

#[test]
fn test_base64url_roundtrip() {
    let cases = vec![
        b"".to_vec(),
        b"f".to_vec(),
        b"fo".to_vec(),
        b"foo".to_vec(),
        b"foob".to_vec(),
        b"fooba".to_vec(),
        b"foobar".to_vec(),
        vec![0x00, 0xff, 0xef, 0xbe, 0xad, 0xde],
        (0..255).collect::<Vec<u8>>(),
    ];

    for case in cases {
        let encoded = base64url_encode(&case);
        assert!(!encoded.contains('='));
        assert!(!encoded.contains('+'));
        assert!(!encoded.contains('/'));

        let decoded = base64url_decode(&encoded).expect("Decode should succeed");
        assert_eq!(decoded, case);
    }
}

#[test]
fn test_ed25519_jwt_verification_and_expiry() {
    let mut rng = OsRng;
    let signing_key = SigningKey::generate(&mut rng);
    let verifying_key = signing_key.verifying_key();

    let claims = OidcClaims {
        sub: "user-123".to_string(),
        iss: "https://auth.autol.internal".to_string(),
        aud: "edsc-control-plane".to_string(),
        exp: 1000,
        nbf: Some(500),
        iat: Some(500),
        email: Some("steward@autol.internal".to_string()),
        roles: vec!["TreasurySteward".to_string()],
        tenant_id: "tenant-finance".to_string(),
        jti: None,
    };

    let token_str = JwtToken::create_ed25519(&signing_key, &claims, Some("key-1"))
        .expect("JWT signing succeeds");

    let parsed = JwtToken::parse(&token_str).expect("Parsing valid JWT succeeds");
    assert_eq!(parsed.header.kid.as_deref(), Some("key-1"));
    assert_eq!(parsed.header.alg, "EdDSA");

    // 1. Valid at t = 750
    let verified = parsed.verify_ed25519(&verifying_key, 750).expect("Signature valid");
    assert_eq!(verified.sub, "user-123");

    // 2. Expired at t = 1000
    let exp_err = parsed.verify_ed25519(&verifying_key, 1000).unwrap_err();
    assert!(matches!(exp_err, AuthError::ExpiredToken { .. }));

    // 3. Not yet valid at t = 400
    let nbf_err = parsed.verify_ed25519(&verifying_key, 400).unwrap_err();
    assert!(matches!(nbf_err, AuthError::TokenNotYetValid { .. }));

    // 4. Tampered payload detection
    let mut tampered_parts: Vec<&str> = token_str.split('.').collect();
    let tampered_claims = OidcClaims {
        sub: "hacker".to_string(),
        ..claims.clone()
    };
    let tampered_claims_json = serde_json::to_vec(&tampered_claims).unwrap();
    let tampered_b64 = base64url_encode(&tampered_claims_json);
    tampered_parts[1] = &tampered_b64;
    let tampered_token = tampered_parts.join(".");

    let parsed_tampered = JwtToken::parse(&tampered_token).unwrap();
    let err = parsed_tampered.verify_ed25519(&verifying_key, 750).unwrap_err();
    assert_eq!(err, AuthError::SignatureMismatch);
}

#[test]
fn test_jwks_rotation_and_validation() {
    let mut rng = OsRng;
    let signing_key_v1 = SigningKey::generate(&mut rng);
    let signing_key_v2 = SigningKey::generate(&mut rng);

    let mut jwks = JwksKeySet::new();
    let key_v1 = JwksKey::new_eddsa("kid-v1", &signing_key_v1.verifying_key(), 100);
    jwks.insert_key(key_v1);

    let claims_v1 = OidcClaims {
        sub: "steward-1".to_string(),
        iss: "https://auth.autol.internal".to_string(),
        aud: "edsc-control-plane".to_string(),
        exp: 2000,
        nbf: None,
        iat: Some(100),
        email: Some("steward@enterprise.io".to_string()),
        roles: vec!["EnterpriseArchitect".to_string()],
        tenant_id: "tenant-acme".to_string(),
        jti: None,
    };

    let token_v1 = JwtToken::create_ed25519(&signing_key_v1, &claims_v1, Some("kid-v1")).unwrap();

    // Validates with kid-v1
    let validated = jwks.validate_token(&token_v1, 500, Some("tenant-acme")).unwrap();
    assert_eq!(validated.sub, "steward-1");

    // Tenant mismatch
    let err = jwks.validate_token(&token_v1, 500, Some("other-tenant")).unwrap_err();
    assert!(matches!(err, AuthError::TenantMismatch { .. }));

    // Key rotation: rotate to v2, expire v1 in 100 seconds
    let key_v2 = JwksKey::new_eddsa("kid-v2", &signing_key_v2.verifying_key(), 600);
    jwks.rotate_key("kid-v1", key_v2, 100); // v1 expires at 700

    // v1 still valid at t = 650
    assert!(jwks.validate_token(&token_v1, 650, Some("tenant-acme")).is_ok());

    // v1 expired at t = 750
    let exp_err = jwks.validate_token(&token_v1, 750, Some("tenant-acme")).unwrap_err();
    assert!(matches!(exp_err, AuthError::KeyExpired { .. }));

    // v2 token valid at t = 750
    let token_v2 = JwtToken::create_ed25519(&signing_key_v2, &claims_v1, Some("kid-v2")).unwrap();
    assert!(jwks.validate_token(&token_v2, 750, Some("tenant-acme")).is_ok());
}

#[test]
fn test_rbac_guard_authorization() {
    let treasury_steward = OidcClaims {
        sub: "user-treasury".to_string(),
        iss: "iss".to_string(),
        aud: "aud".to_string(),
        exp: 1000,
        nbf: None,
        iat: None,
        email: None,
        roles: vec!["TreasurySteward".to_string(), "FinanceManager".to_string()],
        tenant_id: "tenant-1".to_string(),
        jti: None,
    };

    let regular_operator = OidcClaims {
        sub: "user-operator".to_string(),
        iss: "iss".to_string(),
        aud: "aud".to_string(),
        exp: 1000,
        nbf: None,
        iat: None,
        email: None,
        roles: vec!["Operator".to_string()],
        tenant_id: "tenant-1".to_string(),
        jti: None,
    };

    // Require any
    assert!(RbacGuard::require_any(&treasury_steward, &["CFO", "TreasurySteward"]).is_ok());
    assert!(RbacGuard::require_any(&regular_operator, &["CFO", "TreasurySteward"]).is_err());

    // Require all
    assert!(RbacGuard::require_all(&treasury_steward, &["TreasurySteward", "FinanceManager"]).is_ok());
    assert!(RbacGuard::require_all(&treasury_steward, &["TreasurySteward", "CFO"]).is_err());

    // Spend authorization ($250,000 = 25,000,000 cents requires TreasurySteward or CFO)
    assert!(RbacGuard::validate_spend_authorization(&treasury_steward, 25_000_000).is_ok());
    assert!(RbacGuard::validate_spend_authorization(&regular_operator, 25_000_000).is_err());

    // Small spend (< $10,000) allowed for operator
    assert!(RbacGuard::validate_spend_authorization(&regular_operator, 500_000).is_ok());

    // Topology mutation requires EnterpriseArchitect
    assert!(RbacGuard::validate_topology_mutation(&treasury_steward).is_err());
    let architect = OidcClaims {
        roles: vec!["EnterpriseArchitect".to_string()],
        ..regular_operator
    };
    assert!(RbacGuard::validate_topology_mutation(&architect).is_ok());
}

#[test]
fn test_revocation_ledger_instant_token_revocation() {
    use edl_auth::{RevocationLedger, JwksKey, JwksKeySet};

    let mut jwks = JwksKeySet::new();
    let secret = b"super_secret_enterprise_hmac_signing_key_2026";
    jwks.insert_key(JwksKey::new_hmac("key-1", secret, 100));

    let mut claims = OidcClaims {
        sub: "user-revocable".to_string(),
        iss: "https://auth.acme.com".to_string(),
        aud: "autol-api".to_string(),
        exp: 2000,
        nbf: None,
        iat: Some(500),
        email: Some("revocable@acme.com".to_string()),
        roles: vec!["Steward".to_string()],
        tenant_id: "tenant-acme".to_string(),
        jti: Some("session-jti-uuid-999".to_string()),
    };

    let token = JwtToken::create_hmac_sha256(secret, &claims, Some("key-1")).unwrap();
    let mut revocation = RevocationLedger::new();

    // 1. Initial token validation succeeds
    let validated = jwks
        .validate_token_with_revocation(&token, 600, Some("tenant-acme"), &revocation)
        .expect("Token must be valid before revocation");
    assert_eq!(validated.sub, "user-revocable");

    // 2. Revoke the token
    revocation.revoke("session-jti-uuid-999", "Security breach / Offboarding", 601);
    assert!(revocation.is_revoked("session-jti-uuid-999"));
    assert!(!revocation.is_revoked("unrelated-jti-000"));

    // 3. Subsequent token validation must fail with TokenRevoked
    let err = jwks
        .validate_token_with_revocation(&token, 602, Some("tenant-acme"), &revocation)
        .unwrap_err();
    assert!(matches!(err, AuthError::TokenRevoked { ref jti, .. } if jti == "session-jti-uuid-999"));

    // 4. Token without jti is not blocked by specific jti revocation
    claims.jti = None;
    let token_no_jti = JwtToken::create_hmac_sha256(secret, &claims, Some("key-1")).unwrap();
    assert!(jwks
        .validate_token_with_revocation(&token_no_jti, 603, Some("tenant-acme"), &revocation)
        .is_ok());
}

#[test]
fn test_dynamic_jwks_json_import() {
    use edl_auth::{base64url_encode, JwksKeySet};

    let mut jwks = JwksKeySet::new();

    // Fabricate an RFC 7517 JWKS JSON document
    let hmac_secret = b"symmetric_json_imported_secret_key_32b";
    let hmac_b64 = base64url_encode(hmac_secret);

    let jwks_json = format!(
        r#"{{
            "keys": [
                {{
                    "kty": "oct",
                    "kid": "imported-hmac-key-1",
                    "alg": "HS256",
                    "k": "{}"
                }}
            ]
        }}"#,
        hmac_b64
    );

    let count = jwks
        .import_jwks_json(&jwks_json, 1000, Some(3600))
        .expect("JWKS JSON import must succeed");
    assert_eq!(count, 1);
    assert!(jwks.get("imported-hmac-key-1").is_some());

    let claims = OidcClaims {
        sub: "service-worker".to_string(),
        iss: "https://idp.enterprise.com".to_string(),
        aud: "autol".to_string(),
        exp: 2000,
        nbf: None,
        iat: Some(1000),
        email: None,
        roles: vec!["ServiceAccount".to_string()],
        tenant_id: "tenant-cloud".to_string(),
        jti: Some("svc-token-1".to_string()),
    };

    let token = JwtToken::create_hmac_sha256(
        hmac_secret,
        &claims,
        Some("imported-hmac-key-1"),
    )
    .unwrap();

    let validated = jwks
        .validate_token(&token, 1050, Some("tenant-cloud"))
        .expect("Imported key must validate signed token");
    assert_eq!(validated.sub, "service-worker");
}

/// RS256 token signed with OpenSSL (`openssl dgst -sha256 -sign`) by a throwaway 2048-bit test key.
const RS256_TEST_MODULUS_HEX: &str = "926BD89D590DD3ED24D27633227E433296ACD7D57467A5C44FDF871F96BFA9438E0790FC2F74440BF0BD9F52C55E39415D1F21248AB9409B4A56917C00A5F8037AF79AF03F725932F069A9F34A9E780213211652C8A968002A2765DD1AE85F5811DAB36DC15FEB724EF0211036D7A1B159D4AE03501A57446AA14EA9A3A7E3071E1CD99709C2072AB68F5B51E76B37BB14D374B6CC1D3F44D745E72E35CE4E44D5CBD53AEC15312998883ABA383007AF586775711E14610FD983EEFF28A50DEB1CBCCDC8CA807F7D082028569EFB79661D92990CFC8C0A1D2DF2F2027EADC1E6B038DBE7C434C293C363A5E7C43E1D0FB1A2EC9A367ACFA0169DBC749D588D8F";
const RS256_TEST_TOKEN: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InJzYS0xIn0.eyJzdWIiOiJzdmMtMSIsImlzcyI6Imh0dHBzOi8vaWRwLnRlc3QiLCJhdWQiOiJlZHNjIiwiZXhwIjo0MTAyNDQ0ODAwLCJpYXQiOjE3MDAwMDAwMDAsInJvbGVzIjpbImFkbWluIl0sInRlbmFudF9pZCI6InQxIn0.drUmgxDX_5ZAFftD6PbSDdZ7ovT2Z5hhAg80A2mVjw9WebsO_m0MZT531DuaiwI-7XRkNpeo2kSSyd613W0iXUKxJaUXenryuWT0zPh2pzpUMnjedydnWe_3SW0YbgDCZdTOfiQ6jN0_wwA5-3VKx-7kCXH5FCZNd5YrvtZhT1xwcHfk9rJ3nNV0mRFtvfSD1114c4IafCJkW45efbZnS6PG4xKsyhHUhWeXY13EKA5RKtKJ9bsGeJo3NBjogRUwmG3SvjDzIbEhZgPSmrR7kvapK6UoCn5jTJGtz3p_KVN32mP0LNMNlstW_H9eP39QJ06-GHBha2FPvIAbrgskbA";

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
        .collect()
}

#[test]
fn test_rs256_openssl_signed_token_verifies() {
    let n = hex_to_bytes(RS256_TEST_MODULUS_HEX);
    let token = JwtToken::parse(RS256_TEST_TOKEN).expect("parse RS256 token");
    let claims = token.verify_rs256(&n, &[0x01, 0x00, 0x01], 1_700_000_100).expect("valid RS256 signature");
    assert_eq!(claims.sub, "svc-1");
    assert_eq!(claims.roles, vec!["admin".to_string()]);
}

#[test]
fn test_rs256_rejects_tampered_payload_and_wrong_key() {
    let n = hex_to_bytes(RS256_TEST_MODULUS_HEX);

    // Swap in a different payload while keeping the original signature.
    let mut parts: Vec<&str> = RS256_TEST_TOKEN.split('.').collect();
    let forged_claims = base64url_encode(
        br#"{"sub":"attacker","iss":"https://idp.test","aud":"edsc","exp":4102444800,"roles":["admin"],"tenant_id":"t1"}"#,
    );
    parts[1] = &forged_claims;
    let forged = JwtToken::parse(&parts.join(".")).expect("parse forged token");
    assert!(matches!(
        forged.verify_rs256(&n, &[0x01, 0x00, 0x01], 1_700_000_100),
        Err(AuthError::SignatureMismatch)
    ));

    // Flip one modulus bit: signature must not verify under a different key.
    let mut wrong_n = n.clone();
    wrong_n[100] ^= 0x01;
    let token = JwtToken::parse(RS256_TEST_TOKEN).expect("parse");
    assert!(token.verify_rs256(&wrong_n, &[0x01, 0x00, 0x01], 1_700_000_100).is_err());
}

#[test]
fn test_rs256_rejects_undersized_modulus() {
    let token = JwtToken::parse(RS256_TEST_TOKEN).expect("parse");
    let small_n = vec![0xC3u8; 128]; // 1024-bit
    assert!(matches!(
        token.verify_rs256(&small_n, &[0x01, 0x00, 0x01], 1_700_000_100),
        Err(AuthError::KeyError(_))
    ));
}

#[test]
fn test_rejects_alg_none_and_unknown_and_header_attacks() {
    let payload = base64url_encode(
        br#"{"sub":"u1","iss":"https://idp","aud":"edsc","exp":9999999999,"tenant_id":"t1"}"#,
    );

    for header in [
        r#"{"alg":"none","typ":"JWT","kid":"k1"}"#,
        r#"{"alg":"NONE","typ":"JWT","kid":"k1"}"#,
        r#"{"alg":"","typ":"JWT","kid":"k1"}"#,
    ] {
        let token = format!("{}.{}.sig", base64url_encode(header.as_bytes()), payload);
        assert!(matches!(
            JwtToken::parse(&token),
            Err(AuthError::DisallowedAlgorithm { .. })
        ));
    }

    let hs512 = format!(
        "{}.{}.sig",
        base64url_encode(br#"{"alg":"HS512","typ":"JWT","kid":"k1"}"#),
        payload
    );
    assert!(matches!(
        JwtToken::parse(&hs512),
        Err(AuthError::UnsupportedAlgorithm(_))
    ));

    for bad_header in [
        r#"{"alg":"HS256","typ":"JWE","kid":"k1"}"#,
        r#"{"alg":"HS256","typ":"JWT","b64":false,"kid":"k1"}"#,
        r#"{"alg":"HS256","typ":"JWT","crit":[],"kid":"k1"}"#,
        r#"{"alg":"HS256","typ":"JWT","crit":["exp"],"kid":"k1"}"#,
        r#"{"alg":"HS256","typ":"JWT","crit":["b64"],"kid":"k1"}"#,
        r#"{"alg":"HS256","typ":"JWT","crit":["b64","b64"],"b64":true,"kid":"k1"}"#,
    ] {
        let token = format!("{}.{}.sig", base64url_encode(bad_header.as_bytes()), payload);
        assert!(
            matches!(JwtToken::parse(&token), Err(AuthError::InvalidHeader(_))),
            "expected InvalidHeader for {bad_header}"
        );
    }

    // Oversized JWT rejected before splitting
    let huge = format!("{}.{}.{}", "a".repeat(MAX_JWT_BYTES), payload, "sig");
    assert!(matches!(
        JwtToken::parse(&huge),
        Err(AuthError::MalformedJwt(_))
    ));
}

#[test]
fn test_rejects_algorithm_confusion_and_missing_kid() {
    let mut rng = OsRng;
    let signing_key = SigningKey::generate(&mut rng);
    let mut jwks = JwksKeySet::new();
    jwks.insert_key(JwksKey::new_eddsa("ed-1", &signing_key.verifying_key(), 100));

    let claims = OidcClaims {
        sub: "alice".to_string(),
        iss: "https://idp.test".to_string(),
        aud: "edsc".to_string(),
        exp: 2000,
        nbf: None,
        iat: Some(500),
        email: None,
        roles: vec!["Operator".to_string()],
        tenant_id: "t1".to_string(),
        jti: Some("j1".to_string()),
    };

    // Forge an HS256 token pointing to an EdDSA kid (classic algorithm confusion)
    let hs_token = JwtToken::create_hmac_sha256(
        b"attacker_secret_of_at_least_32_bytes_len",
        &claims,
        Some("ed-1"),
    )
    .unwrap();
    let err = jwks.validate_token(&hs_token, 600, Some("t1")).unwrap_err();
    assert!(matches!(err, AuthError::AlgorithmMismatch { .. }));

    // Missing kid returns typed MissingKeyId
    let no_kid = JwtToken::create_ed25519(&signing_key, &claims, None).unwrap();
    assert_eq!(
        jwks.validate_token(&no_kid, 600, Some("t1")),
        Err(AuthError::MissingKeyId)
    );

    // Policy restricting algorithms rejects disallowed algorithm even with valid key/sig
    let ed_token = JwtToken::create_ed25519(&signing_key, &claims, Some("ed-1")).unwrap();
    let policy = JwtValidation::new().with_algorithms(&["RS256"]);
    assert!(matches!(
        jwks.validate_token_with_policy(&ed_token, 600, &policy, None),
        Err(AuthError::DisallowedAlgorithm { .. })
    ));

    // Empty allowed_algorithms policy fails closed
    let empty_policy = JwtValidation::new().with_algorithms(&[]);
    assert!(matches!(
        jwks.validate_token_with_policy(&ed_token, 600, &empty_policy, None),
        Err(AuthError::DisallowedAlgorithm { .. })
    ));
}

#[test]
fn test_rejects_short_hmac_secret_and_checks_signature_before_expiry() {
    let claims = OidcClaims {
        sub: "u1".to_string(),
        iss: "https://idp.test".to_string(),
        aud: "edsc".to_string(),
        exp: 1000,
        nbf: None,
        iat: Some(500),
        email: None,
        roles: vec![],
        tenant_id: "t1".to_string(),
        jti: None,
    };

    assert!(matches!(
        JwtToken::create_hmac_sha256(b"too-short", &claims, Some("k1")),
        Err(AuthError::KeyError(_))
    ));

    let secret = b"0123456789abcdef0123456789abcdef";
    let token_str = JwtToken::create_hmac_sha256(secret, &claims, Some("k1")).unwrap();
    let mut parts: Vec<&str> = token_str.split('.').collect();
    let wrong_sig = base64url_encode(&[0u8; 32]);
    parts[2] = &wrong_sig;
    let forged = JwtToken::parse(&parts.join(".")).unwrap();

    // Even when current_time is far past exp, forged signature must fail with SignatureMismatch
    assert_eq!(
        forged.verify_hmac_sha256(secret, 9_999),
        Err(AuthError::SignatureMismatch)
    );
}

#[test]
fn test_policy_validates_iss_aud_sub_leeway_iat_lifetime_and_jti() {
    let secret = b"enterprise_policy_test_secret_key_32b!";
    let mut jwks = JwksKeySet::new();
    jwks.insert_key(JwksKey::new_hmac("k1", secret, 100));

    let claims = OidcClaims {
        sub: "alice".to_string(),
        iss: "https://idp.acme.com".to_string(),
        aud: "edsc-api".to_string(),
        exp: 2000,
        nbf: Some(1000),
        iat: Some(1000),
        email: None,
        roles: vec!["Operator".to_string()],
        tenant_id: "acme".to_string(),
        jti: Some("jti-42".to_string()),
    };
    let token = JwtToken::create_hmac_sha256(secret, &claims, Some("k1")).unwrap();

    let policy = JwtValidation::new()
        .with_algorithms(&["HS256"])
        .with_issuer(&["https://idp.acme.com"])
        .with_audience(&["edsc-api"])
        .with_tenant("acme")
        .with_subject("alice")
        .with_leeway(30)
        .with_max_lifetime(1000)
        .require_jti();

    // Valid within leeway for nbf (975 + 30 >= 1000) and exp (2025 - 30 < 2000)
    assert!(jwks.validate_token_with_policy(&token, 975, &policy, None).is_ok());
    assert!(jwks.validate_token_with_policy(&token, 2025, &policy, None).is_ok());
    // Past leeway fails
    assert!(matches!(
        jwks.validate_token_with_policy(&token, 2030, &policy, None),
        Err(AuthError::ExpiredToken { .. })
    ));
    // Future iat beyond leeway fails
    assert!(matches!(
        jwks.validate_token_with_policy(&token, 969, &policy, None),
        Err(AuthError::TokenNotYetValid { .. })
    ));

    // Issuer/audience/subject/max_lifetime mismatch
    let bad_iss = policy.clone().with_issuer(&["https://other.idp"]);
    assert!(matches!(
        jwks.validate_token_with_policy(&token, 1500, &bad_iss, None),
        Err(AuthError::IssuerMismatch { .. })
    ));
    let bad_aud = policy.clone().with_audience(&["other-aud"]);
    assert!(matches!(
        jwks.validate_token_with_policy(&token, 1500, &bad_aud, None),
        Err(AuthError::AudienceMismatch { .. })
    ));
    let bad_sub = policy.clone().with_subject("bob");
    assert!(matches!(
        jwks.validate_token_with_policy(&token, 1500, &bad_sub, None),
        Err(AuthError::SubjectMismatch { .. })
    ));
    let bad_life = policy.clone().with_max_lifetime(999);
    assert!(matches!(
        jwks.validate_token_with_policy(&token, 1500, &bad_life, None),
        Err(AuthError::InvalidClaim { claim: "exp", .. })
    ));

    // Missing jti when required
    let no_jti_claims = OidcClaims { jti: None, ..claims.clone() };
    let no_jti_token = JwtToken::create_hmac_sha256(secret, &no_jti_claims, Some("k1")).unwrap();
    assert_eq!(
        jwks.validate_token_with_policy(&no_jti_token, 1500, &policy, None),
        Err(AuthError::MissingJwtId)
    );

    // Future iat check when nbf is absent
    let future_iat_claims = OidcClaims {
        nbf: None,
        iat: Some(1800),
        ..claims
    };
    let future_iat_token =
        JwtToken::create_hmac_sha256(secret, &future_iat_claims, Some("k1")).unwrap();
    assert!(matches!(
        jwks.validate_token_with_policy(&future_iat_token, 1500, &policy, None),
        Err(AuthError::InvalidClaim { claim: "iat", .. })
    ));
}

#[test]
fn test_import_jwks_filters_enc_wrong_crv_and_mismatched_alg() {
    let mut rng = OsRng;
    let ed_key = SigningKey::generate(&mut rng);
    let ed_x = base64url_encode(&ed_key.verifying_key().to_bytes());
    let hmac_k = base64url_encode(b"0123456789abcdef0123456789abcdef");

    let jwks_json = format!(
        r#"{{
            "keys": [
                {{"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": "valid-ed", "x": "{ed_x}"}},
                {{"kty": "OKP", "crv": "Ed25519", "use": "enc", "alg": "EdDSA", "kid": "skip-enc", "x": "{ed_x}"}},
                {{"kty": "OKP", "crv": "X25519", "use": "sig", "alg": "EdDSA", "kid": "skip-x25519", "x": "{ed_x}"}},
                {{"kty": "OKP", "crv": "Ed25519", "key_ops": ["encrypt"], "kid": "skip-ops", "x": "{ed_x}"}},
                {{"kty": "oct", "alg": "RS256", "kid": "skip-alg-mismatch", "k": "{hmac_k}"}},
                {{"kty": "oct", "use": "sig", "alg": "HS256", "kid": "valid-hs", "k": "{hmac_k}"}}
            ]
        }}"#
    );

    let mut jwks = JwksKeySet::new();
    let count = jwks.import_jwks_json(&jwks_json, 1000, Some(600)).unwrap();
    assert_eq!(count, 2);
    assert!(jwks.get("valid-ed").is_some());
    assert!(jwks.get("valid-hs").is_some());
    assert!(jwks.get("skip-enc").is_none());
    assert!(jwks.get("skip-x25519").is_none());
    assert!(jwks.get("skip-ops").is_none());
    assert!(jwks.get("skip-alg-mismatch").is_none());

    // Short HMAC key in JWKS must be rejected outright
    let short_k = base64url_encode(b"short-key");
    let bad_jwks = format!(r#"{{"keys":[{{"kty":"oct","kid":"weak","alg":"HS256","k":"{short_k}"}}]}}"#);
    assert!(matches!(
        jwks.import_jwks_json(&bad_jwks, 1000, None),
        Err(AuthError::KeyError(_))
    ));
}

#[test]
fn test_base64url_rejects_padding_whitespace_and_noncanonical_bits() {
    assert!(matches!(
        base64url_decode("Zm9v="),
        Err(AuthError::Base64DecodeError(_))
    ));
    assert!(matches!(
        base64url_decode(" Zm9v"),
        Err(AuthError::Base64DecodeError(_))
    ));
    // 'A' = 0, 'B' = 1 -> unused low 4 bits are non-zero
    assert!(matches!(
        base64url_decode("AB"),
        Err(AuthError::Base64DecodeError(_))
    ));
    // 'AAA' -> third char 'B' (1) has unused low 2 bits non-zero
    assert!(matches!(
        base64url_decode("AAB"),
        Err(AuthError::Base64DecodeError(_))
    ));
}
