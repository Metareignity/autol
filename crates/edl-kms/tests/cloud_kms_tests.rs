use edl_kms::{
    vault::{b64_decode, b64_encode},
    AwsKmsConfig, AwsKmsProvider, AwsKmsTransport, AzureKvConfig, AzureKvProvider,
    BearerJsonTransport, GcpKmsConfig, GcpKmsProvider, KmsError, KmsProvider,
};
use serde_json::{json, Value};

#[derive(Debug)]
struct MockAwsKms;

impl AwsKmsTransport for MockAwsKms {
    fn post_target(&self, _url: &str, target: &str, body: &Value) -> Result<Value, KmsError> {
        match target {
            "TrentService.GenerateDataKey" => {
                let dek = [7u8; 32];
                let b64 = b64_encode(&dek);
                Ok(json!({ "Plaintext": b64, "CiphertextBlob": format!("wrapped:{b64}") }))
            }
            "TrentService.Encrypt" => {
                let pt = body["Plaintext"].as_str().unwrap();
                Ok(json!({ "CiphertextBlob": format!("wrapped:{pt}") }))
            }
            "TrentService.Decrypt" => {
                let cb = body["CiphertextBlob"].as_str().unwrap();
                let pt = cb.strip_prefix("wrapped:").unwrap();
                Ok(json!({ "Plaintext": pt }))
            }
            other => Err(KmsError::ProviderError(format!("unknown target: {other}"))),
        }
    }
}

#[derive(Debug)]
struct MockBearerKms;

impl BearerJsonTransport for MockBearerKms {
    fn post_bearer_json(
        &self,
        url: &str,
        bearer_token: &str,
        body: &Value,
    ) -> Result<Value, KmsError> {
        assert_eq!(bearer_token, "secret-tok");
        if url.contains(":encrypt") {
            let pt = body["plaintext"].as_str().unwrap();
            Ok(json!({ "ciphertext": format!("gcp:{pt}") }))
        } else if url.contains(":decrypt") {
            let ct = body["ciphertext"].as_str().unwrap();
            Ok(json!({ "plaintext": ct.strip_prefix("gcp:").unwrap() }))
        } else if url.contains("/wrapkey") {
            let val = body["value"].as_str().unwrap();
            Ok(json!({ "value": format!("az:{val}") }))
        } else if url.contains("/unwrapkey") {
            let val = body["value"].as_str().unwrap();
            Ok(json!({ "value": val.strip_prefix("az:").unwrap() }))
        } else {
            Err(KmsError::ProviderError(format!("unexpected url: {url}")))
        }
    }
}

#[test]
fn aws_gcp_azure_kms_providers_round_trip_and_redact_tokens() {
    let aws = AwsKmsProvider::new(AwsKmsConfig::new("us-east-1"), Box::new(MockAwsKms));
    let dk = aws.generate_data_key("alias/autol").expect("aws gdk");
    let unwrapped = aws.unwrap_key("alias/autol", &dk.wrapped).expect("aws unwrap");
    assert_eq!(unwrapped, dk.plaintext.to_vec());

    let gcp = GcpKmsProvider::new(
        GcpKmsConfig::new("projects/p/locations/global/keyRings/r/cryptoKeys/k"),
        "secret-tok",
        Box::new(MockBearerKms),
    );
    assert!(!format!("{gcp:?}").contains("secret-tok"));
    let g_dk = gcp.generate_data_key("k").expect("gcp gdk");
    let g_pt = gcp.unwrap_key("k", &g_dk.wrapped).expect("gcp unwrap");
    assert_eq!(g_pt, g_dk.plaintext.to_vec());

    let az = AzureKvProvider::new(
        AzureKvConfig::new("https://demo.vault.azure.net", "autol-kek"),
        "secret-tok",
        Box::new(MockBearerKms),
    );
    assert!(!format!("{az:?}").contains("secret-tok"));
    let a_dk = az.generate_data_key("autol-kek").expect("az gdk");
    let a_pt = az.unwrap_key("autol-kek", &a_dk.wrapped).expect("az unwrap");
    assert_eq!(a_pt, a_dk.plaintext.to_vec());
    assert_eq!(b64_decode(&b64_encode(&a_dk.plaintext)).unwrap(), a_dk.plaintext);
}
