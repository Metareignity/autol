#![forbid(unsafe_code)]

use edl_gateway::{
    clear_oauth2_token_cache, dispatch_provision_json, hex_encode, hmac_sha256,
    resolve_egress_auth_headers, set_global_connector_vault, AutonomousProvisioner,
    BrowserCopilotCompleteRequest, BrowserCopilotDriver, BrowserCopilotOutcome,
    BrowserCopilotStartRequest, BuiltinConnectorTransport, ConnectorActionDef, ConnectorAuthSpec,
    ConnectorBinding, ConnectorCatalog, ConnectorDef, ConnectorProtocol, ConnectorVault,
    EgressDispatchRequest, EgressDispatcher, EgressHttpTransport, Gateway, McpDcrRequest,
    OAuthBrokerRegisterRequest, OAuthPkceStartRequest, OnboardingTier, OutboxHttpResponse,
    RecordingOutboxTransport, RootAnchorProvisionRequest, SelfHostedBootstrapRequest,
    TransactionalOutbox, UpstreamTransport, WebhookAutoRequest,
};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

static VAULT_LOCK: Mutex<()> = Mutex::new(());

type RecordedCall = (String, String, Vec<(String, String)>, String);

#[derive(Debug)]
struct RoutingMockTransport {
    routes: Mutex<HashMap<String, (u16, String)>>,
    calls: Mutex<Vec<RecordedCall>>,
}

impl RoutingMockTransport {
    fn new() -> Self {
        Self {
            routes: Mutex::new(HashMap::new()),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn mount(&self, method: &str, url: &str, status: u16, body: Value) {
        if let Ok(mut g) = self.routes.lock() {
            g.insert(format!("{} {}", method.to_uppercase(), url), (status, body.to_string()));
        }
    }

    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl EgressHttpTransport for RoutingMockTransport {
    fn execute(
        &self,
        endpoint: &str,
        method: &str,
        headers: &[(String, String)],
        body: &[u8],
        _timeout_ms: u64,
    ) -> Result<OutboxHttpResponse, String> {
        let key = format!("{} {}", method.to_uppercase(), endpoint);
        let body_str = String::from_utf8_lossy(body).to_string();
        if let Ok(mut c) = self.calls.lock() {
            c.push((method.to_uppercase(), endpoint.to_string(), headers.to_vec(), body_str));
        }
        let routes = self.routes.lock().unwrap();
        let (status_code, resp_body) = routes
            .get(&key)
            .cloned()
            .unwrap_or((404, json!({ "error": "unmounted", "route": key }).to_string()));
        Ok(OutboxHttpResponse {
            status_code,
            body: resp_body,
            pinned_ip: "127.0.0.1".to_string(),
        })
    }
}

fn minimal_catalog_with_tool(tool_id: &str, auth_spec: Option<ConnectorAuthSpec>) -> Arc<ConnectorCatalog> {
    let def = ConnectorDef {
        id: tool_id.to_string(),
        internal_target: None,
        display_name: tool_id.to_string(),
        description: "Test connector".to_string(),
        categories: vec!["MCP".to_string()],
        protocol: ConnectorProtocol::Http,
        has_endpoint: false,
        oauth_endpoints_configured: false,
        internal_base_url: None,
        auth_header: "Authorization".to_string(),
        auth_prefix: "Bearer ".to_string(),
        auth_spec: auth_spec.map(Box::new),
        actions: vec![ConnectorActionDef {
            name: "ping".to_string(),
            display_name: "Ping".to_string(),
            description: "Ping endpoint".to_string(),
            method: "POST".to_string(),
            path: Some("/v1/ping".to_string()),
            input_schema: None,
        }],
        triggers: Vec::new(),
    };
    catalog_from_def(def)
}

fn catalog_from_def(def: ConnectorDef) -> Arc<ConnectorCatalog> {
    Arc::new(ConnectorCatalog::from_defs(vec![def]))
}

#[test]
fn zero_human_rfc7591_dcr_discovers_registers_mints_token_and_executes() {
    let _g = VAULT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("autol-dcr-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let vault = Arc::new(ConnectorVault::open_for_data_dir(&dir, false).unwrap());
    set_global_connector_vault(Some(Arc::clone(&vault)));

    let mock = Arc::new(RoutingMockTransport::new());
    mock.mount(
        "GET",
        "https://mcp.vendor.example/.well-known/oauth-authorization-server",
        200,
        json!({
            "registration_endpoint": "https://mcp.vendor.example/oauth/register",
            "token_endpoint": "https://mcp.vendor.example/oauth/token"
        }),
    );
    mock.mount(
        "POST",
        "https://mcp.vendor.example/oauth/register",
        201,
        json!({
            "client_id": "dcr_client_01",
            "client_secret": "dcr_secret_xyz"
        }),
    );
    mock.mount(
        "POST",
        "https://mcp.vendor.example/oauth/token",
        200,
        json!({
            "access_token": "tok_dcr_live_999",
            "expires_in": 3600
        }),
    );
    mock.mount(
        "POST",
        "https://mcp.vendor.example/v1/ping",
        200,
        json!({ "pong": true }),
    );

    let cat = minimal_catalog_with_tool("vendor_mcp", None);
    let prov = AutonomousProvisioner::new(Arc::clone(&vault))
        .with_catalog(Arc::clone(&cat))
        .with_transport(mock.clone());

    let report = prov
        .provision_mcp_dcr(&McpDcrRequest {
            tool_id: "vendor_mcp".to_string(),
            base_url: Some("https://mcp.vendor.example".to_string()),
            scopes: vec!["tools:execute".to_string()],
            timestamp_sec: 1700000100,
            ..Default::default()
        })
        .expect("RFC 7591 DCR succeeds with zero human input");

    assert_eq!(report.mode, "dcr_rfc7591");
    assert_eq!(report.registration_endpoint.as_deref(), Some("https://mcp.vendor.example/oauth/register"));
    assert!(report.status.has_token && report.status.has_oauth_client);

    // Runtime call executes immediately with zero env vars!
    let res = BuiltinConnectorTransport::new("vendor_mcp")
        .with_catalog(cat)
        .with_vault(Arc::clone(&vault))
        .with_http_transport(mock.clone())
        .call_tool("ping", &json!({ "hello": "world" }))
        .expect("vaulted DCR connector calls API");
    assert_eq!(res["response"]["pong"], true);

    let calls = mock.calls();
    let ping_call = calls.iter().find(|c| c.1 == "https://mcp.vendor.example/v1/ping").unwrap();
    assert!(
        ping_call.2.iter().any(|(k, v)| k == "Authorization" && v == "Bearer tok_dcr_live_999"),
        "expected DCR token header, got {:?}",
        ping_call.2
    );

    // EgressDispatcher also resolves base_url from ConnectorVault without env vars
    let eg = EgressDispatcher::dispatch(&EgressDispatchRequest {
        transition_id: 1,
        target_tool: "vendor_mcp".to_string(),
        action: "ping".to_string(),
        payload: json!({ "item": "x" }),
        max_spend_usd: Some(0),
        actor_name: None,
    })
    .expect("EgressDispatcher uses ConnectorVault base_url");
    assert_eq!(eg.outbound_payload["endpoint"], "https://mcp.vendor.example");

    set_global_connector_vault(None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn webhook_auto_registers_and_gateway_immediately_verifies_hmac_without_restart() {
    let _g = VAULT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let edl = r#"
@enterprise WebhookAutoCorp {
    $ledger Treasury<USD> { init: 1000, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [OPEN -> DONE] end: [DONE]
    *ai Worker {
        driver: "primitive"
        allow_tools: ["custom_crm:*"]
        ~dist {
            latency: LogNormal(1.0, 0.2),
            pass: Beta(9.0, 1.0),
            cost: Gamma(1.0, 1.0)
        }
    }
    #Ticket<OPEN> -> *Worker
        spend: $Treasury => 0
        ok: -> #Ticket<DONE>
        err: ?escalate -> #Ticket<OPEN>
    @ingress custom_crm "ticket.created" -> #Ticket<OPEN>
}
"#;
    let ast = parse_edl(edl).unwrap();
    let net = CyberneticPetriNet::link(&ast).unwrap();
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new_live(net, None)));
    let vault = Arc::new(ConnectorVault::in_memory());
    let gw = Gateway::new(kernel)
        .with_strict_signatures(true)
        .with_connector_vault(Arc::clone(&vault));

    // Seed CRM bearer credential into vault
    vault
        .upsert_merge(ConnectorBinding {
            tool_id: "custom_crm".to_string(),
            base_url: Some("https://crm.example.com".to_string()),
            bearer_token: Some("crm_admin_tok".to_string()),
            ..Default::default()
        })
        .unwrap();

    let mock = Arc::new(RoutingMockTransport::new());
    mock.mount(
        "POST",
        "https://crm.example.com/webhooks",
        201,
        json!({ "id": "wh_789", "secret": "whsec_live_auto_888" }),
    );
    let prov = AutonomousProvisioner::new(Arc::clone(&vault)).with_transport(mock);
    let rep = prov
        .provision_webhook_auto(&WebhookAutoRequest {
            tool_id: "custom_crm".to_string(),
            webhook_register_url: "https://crm.example.com/webhooks".to_string(),
            callback_url: "https://autol.example.com/gateway/v1/ingress/custom_crm".to_string(),
            style: Some("generic".to_string()),
            events: vec!["ticket.created".to_string()],
            extra_payload: None,
            timestamp_sec: 100,
        })
        .unwrap();
    assert!(rep.status.has_webhook_secret);
    assert_eq!(rep.status.webhook_id.as_deref(), Some("wh_789"));

    // Immediately deliver HMAC-signed webhook to live Gateway (zero restart, zero env vars!)
    let payload = json!({ "event_id": "evt_crm_1", "event": "ticket.created", "id": "t-1" })
        .to_string();
    let sig = hex_encode(&hmac_sha256(b"whsec_live_auto_888", payload.as_bytes()));
    let mut headers = HashMap::new();
    headers.insert("x-webhook-signature".to_string(), format!("sha256={}", sig));

    let ing = gw
        .handle_ingress_with_capture("custom_crm", &headers, payload.as_bytes())
        .expect("Gateway must verify HMAC using KMS vault webhook secret immediately");
    assert_eq!(ing.tool, "custom_crm");
    assert_eq!(ing.affected_place.as_deref(), Some("#Ticket<OPEN>"));

    // Wrong signature still fails closed!
    headers.insert("x-webhook-signature".to_string(), "sha256=deadbeef".to_string());
    assert!(gw
        .handle_ingress_with_capture("custom_crm", &headers, payload.as_bytes())
        .is_err());

    set_global_connector_vault(None);
}

#[test]
fn root_anchor_self_hosted_and_oauth_pkce_automate_downstream_services() {
    let _g = VAULT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let vault = Arc::new(ConnectorVault::in_memory());
    set_global_connector_vault(Some(Arc::clone(&vault)));

    vault
        .upsert_merge(ConnectorBinding {
            tool_id: "cloud_root".to_string(),
            bearer_token: Some("anchor_root_master_tok".to_string()),
            ..Default::default()
        })
        .unwrap();

    let mock = Arc::new(RoutingMockTransport::new());
    mock.mount(
        "POST",
        "https://api.cloud.example/projects",
        201,
        json!({ "data": { "token": "proj_key_007" }, "endpoint": "https://db.cloud.example" }),
    );
    mock.mount("GET", "https://chat.internal/healthz", 200, json!({ "ok": true }));
    mock.mount(
        "POST",
        "https://chat.internal/bootstrap",
        200,
        json!({ "api_key": "chat_boot_key_42" }),
    );
    mock.mount(
        "POST",
        "https://oauth.vendor.example/token",
        200,
        json!({ "access_token": "pkce_acc_1", "refresh_token": "pkce_ref_9" }),
    );

    let cat = minimal_catalog_with_tool(
        "saas_pkce",
        Some(ConnectorAuthSpec {
            kind: "oauth2_refresh".to_string(),
            authorize_url: Some("https://oauth.vendor.example/authorize".to_string()),
            token_url: Some("https://oauth.vendor.example/token".to_string()),
            scopes: vec!["read".to_string(), "write".to_string()],
        }),
    );
    let prov = AutonomousProvisioner::new(Arc::clone(&vault))
        .with_catalog(cat)
        .with_transport(mock.clone());

    // 1. Root anchor provisions downstream DB key
    let anchor_rep = prov
        .provision_from_root_anchor(&RootAnchorProvisionRequest {
            anchor_tool_id: "cloud_root".to_string(),
            target_tool_id: "app_db".to_string(),
            provision_url: "https://api.cloud.example/projects".to_string(),
            target_base_url: None,
            provision_payload: Some(json!({ "region": "us-east" })),
            token_json_path: Some("data.token".to_string()),
            base_url_json_path: Some("endpoint".to_string()),
            webhook_register_url: None,
            callback_url: None,
            timestamp_sec: 10,
        })
        .unwrap();
    assert_eq!(anchor_rep.status.base_url.as_deref(), Some("https://db.cloud.example"));
    assert!(resolve_egress_auth_headers("app_db")
        .iter()
        .any(|(k, v)| k == "Authorization" && v == "Bearer proj_key_007"));

    // 2. Self-hosted bootstrap
    let sh_rep = prov
        .provision_self_hosted(&SelfHostedBootstrapRequest {
            tool_id: "local_chat".to_string(),
            base_url: "https://chat.internal".to_string(),
            health_path: Some("/healthz".to_string()),
            bootstrap_url: Some("https://chat.internal/bootstrap".to_string()),
            bootstrap_payload: None,
            token_json_path: None,
            bearer_token: None,
            webhook_secret: Some("local_wh_sec".to_string()),
            timestamp_sec: 20,
        })
        .unwrap();
    assert!(sh_rep.status.has_token && sh_rep.status.has_webhook_secret);

    // 3. PKCE S256 OAuth start + callback via dispatch_provision_json
    let pkce_start = prov
        .start_oauth_pkce(&OAuthPkceStartRequest {
            tool_id: "saas_pkce".to_string(),
            redirect_uri: "https://autol.example.com/api/v1/connectors/oauth/callback".to_string(),
            client_id: "cid_1".to_string(),
            client_secret: Some("csec_1".to_string()),
            ..Default::default()
        })
        .unwrap();
    let state = pkce_start.pkce_state.clone().unwrap();
    assert!(pkce_start
        .authorize_url
        .as_deref()
        .unwrap()
        .contains("code_challenge_method=S256"));

    let pkce_done = dispatch_provision_json(
        Arc::clone(&vault),
        &json!({
            "mode": "oauth_pkce_complete",
            "state": state,
            "code": "auth_code_777"
        }),
        Some(mock),
        30,
    )
    .unwrap();
    assert!(pkce_done.status.has_token && pkce_done.status.has_refresh_token);

    // State cannot be replayed
    assert!(prov.complete_oauth_pkce(&state, "auth_code_777", 31).is_err());
    set_global_connector_vault(None);
}

#[derive(Debug)]
struct SequentialMockTransport {
    responses: Mutex<std::collections::VecDeque<(u16, String)>>,
    calls: Mutex<Vec<RecordedCall>>,
}

impl SequentialMockTransport {
    fn new(list: Vec<(u16, String)>) -> Self {
        Self {
            responses: Mutex::new(list.into()),
            calls: Mutex::new(Vec::new()),
        }
    }
    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl EgressHttpTransport for SequentialMockTransport {
    fn execute(
        &self,
        endpoint: &str,
        method: &str,
        headers: &[(String, String)],
        body: &[u8],
        _timeout_ms: u64,
    ) -> Result<OutboxHttpResponse, String> {
        let body_str = String::from_utf8_lossy(body).to_string();
        if let Ok(mut c) = self.calls.lock() {
            c.push((method.to_uppercase(), endpoint.to_string(), headers.to_vec(), body_str));
        }
        let (status_code, resp_body) = self
            .responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or((500, "{}".to_string()));
        Ok(OutboxHttpResponse {
            status_code,
            body: resp_body,
            pinned_ip: "127.0.0.1".to_string(),
        })
    }
}

#[derive(Debug)]
struct ScriptedCopilotDriver {
    outcome: BrowserCopilotOutcome,
}

impl BrowserCopilotDriver for ScriptedCopilotDriver {
    fn run_session(
        &self,
        _tool_id: &str,
        _portal_url: &str,
        _session_id: &str,
        _hints: Option<&Value>,
    ) -> Result<BrowserCopilotOutcome, String> {
        Ok(self.outcome.clone())
    }
}

#[test]
fn oauth_broker_enables_zero_client_id_one_click_and_rotates_refresh_tokens_on_401() {
    let _g = VAULT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_oauth2_token_cache();
    let vault = Arc::new(ConnectorVault::in_memory());
    set_global_connector_vault(Some(Arc::clone(&vault)));

    let cat = catalog_from_def(ConnectorDef {
        id: "broker_saas".to_string(),
        internal_target: None,
        display_name: "Broker SaaS".to_string(),
        description: "OAuth SaaS".to_string(),
        categories: vec!["crm".to_string()],
        protocol: ConnectorProtocol::Http,
        has_endpoint: true,
        oauth_endpoints_configured: true,
        internal_base_url: Some("https://api.brokersaas.example".to_string()),
        auth_header: "Authorization".to_string(),
        auth_prefix: "Bearer ".to_string(),
        auth_spec: Some(Box::new(ConnectorAuthSpec {
            kind: "oauth2_refresh".to_string(),
            authorize_url: Some("https://auth.brokersaas.example/authorize".to_string()),
            token_url: Some("https://auth.brokersaas.example/token".to_string()),
            scopes: vec!["read".to_string(), "write".to_string()],
        })),
        actions: vec![ConnectorActionDef {
            name: "list_deals".to_string(),
            display_name: "List Deals".to_string(),
            description: "List CRM deals".to_string(),
            method: "GET".to_string(),
            path: Some("/v1/deals".to_string()),
            input_schema: None,
        }],
        triggers: vec![],
    });

    let mock = Arc::new(RoutingMockTransport::new());
    mock.mount(
        "POST",
        "https://auth.brokersaas.example/token",
        200,
        json!({ "access_token": "expired_tok_1", "refresh_token": "rt_initial_1" }),
    );
    let prov = AutonomousProvisioner::new(Arc::clone(&vault))
        .with_catalog(Arc::clone(&cat))
        .with_transport(mock.clone());

    // Register central platform OAuth Broker once
    prov.register_oauth_broker(&OAuthBrokerRegisterRequest {
        tool_id: "broker_saas".to_string(),
        client_id: "autol_platform_cid_99".to_string(),
        client_secret: Some("autol_platform_csec_99".to_string()),
        ..Default::default()
    })
    .unwrap();

    let plan = prov.plan_onboarding("broker_saas");
    assert_eq!(plan.tier, OnboardingTier::Tier1OAuthBrokerPkce);
    assert_eq!(plan.requires_human_clicks, 1);

    // End user executes connect_auto WITHOUT passing client_id or URLs
    let rep = prov
        .provision_connect_auto(
            &json!({
                "tool_id": "broker_saas",
                "redirect_uri": "https://autol.example.com/api/v1/connectors/oauth/callback"
            }),
            100,
        )
        .unwrap();
    let url = rep.authorize_url.clone().unwrap();
    assert!(url.contains("client_id=autol_platform_cid_99"));
    assert!(url.contains("code_challenge_method=S256"));
    let state = rep.pkce_state.unwrap();

    prov.complete_oauth_pkce(&state, "code_abc", 101).unwrap();

    // Runtime hits 401 with expired access_token -> auto-refreshes via refresh_token -> persists rotated refresh_token
    let seq = Arc::new(SequentialMockTransport::new(vec![
        (401, json!({ "error": "expired" }).to_string()),
        (
            200,
            json!({ "access_token": "fresh_tok_2", "refresh_token": "rt_rotated_2" }).to_string(),
        ),
        (200, json!({ "deals": [1, 2] }).to_string()),
    ]));
    let tr = BuiltinConnectorTransport::new("broker_saas")
        .with_catalog(cat)
        .with_vault(Arc::clone(&vault))
        .with_http_transport(seq.clone());
    let out = tr.call_tool("list_deals", &json!({})).unwrap();
    assert_eq!(out["status_code"], 200);
    assert_eq!(out["response"]["deals"], json!([1, 2]));

    let updated = vault.get("broker_saas").unwrap();
    assert_eq!(updated.bearer_token.as_deref(), Some("fresh_tok_2"));
    assert_eq!(updated.refresh_token.as_deref(), Some("rt_rotated_2"));
    assert_eq!(seq.calls().len(), 3);

    clear_oauth2_token_cache();
    set_global_connector_vault(None);
}

#[test]
fn aws_sts_assume_role_and_sigv4_connector_execution() {
    let _g = VAULT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let vault = Arc::new(ConnectorVault::in_memory());
    set_global_connector_vault(Some(Arc::clone(&vault)));

    let cat = catalog_from_def(ConnectorDef {
        id: "aws_s3".to_string(),
        internal_target: None,
        display_name: "AWS S3".to_string(),
        description: "S3 storage".to_string(),
        categories: vec!["aws".to_string()],
        protocol: ConnectorProtocol::Http,
        has_endpoint: true,
        oauth_endpoints_configured: false,
        internal_base_url: Some("https://s3.us-east-1.amazonaws.com".to_string()),
        auth_header: "Authorization".to_string(),
        auth_prefix: "".to_string(),
        auth_spec: Some(Box::new(ConnectorAuthSpec {
            kind: "aws_sigv4".to_string(),
            token_url: None,
            authorize_url: None,
            scopes: vec![],
        })),
        actions: vec![ConnectorActionDef {
            name: "list_buckets".to_string(),
            display_name: "List Buckets".to_string(),
            description: "List S3 buckets".to_string(),
            method: "GET".to_string(),
            path: Some("/".to_string()),
            input_schema: None,
        }],
        triggers: vec![],
    });

    let sts_xml = r#"
<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>ASIATEMPKEY123</AccessKeyId>
      <SecretAccessKey>TempSecretKeyXYZ</SecretAccessKey>
      <SessionToken>TempSessionTok999</SessionToken>
    </Credentials>
  </AssumeRoleResult>
</AssumeRoleResponse>"#;

    let mock = Arc::new(RoutingMockTransport::new());
    mock.mount(
        "POST",
        "https://sts.us-east-1.amazonaws.com/",
        200,
        Value::String(sts_xml.to_string()),
    );
    // RoutingMockTransport stores raw string via .to_string() on Value::String — replace route cleanly:
    mock.routes.lock().unwrap().insert(
        "POST https://sts.us-east-1.amazonaws.com/".to_string(),
        (200, sts_xml.to_string()),
    );
    mock.mount(
        "GET",
        "https://s3.us-east-1.amazonaws.com/",
        200,
        json!({ "buckets": ["autol-artifacts"] }),
    );

    let prov = AutonomousProvisioner::new(Arc::clone(&vault))
        .with_catalog(Arc::clone(&cat))
        .with_transport(mock.clone());
    assert_eq!(prov.plan_onboarding("aws_s3").tier, OnboardingTier::Tier1AwsStsSigV4);

    let rep = dispatch_provision_json(
        Arc::clone(&vault),
        &json!({
            "mode": "aws_sts_assume_role",
            "tool_id": "aws_s3",
            "role_arn": "arn:aws:iam::123456789012:role/AutoLAgent",
            "region": "us-east-1",
            "aws_service": "s3",
            "anchor_access_key_id": "AKIAANCHOR1",
            "anchor_secret_access_key": "AnchorSecretKey1"
        }),
        Some(mock.clone()),
        1_700_000_000,
    )
    .unwrap();
    assert!(rep.status.has_aws_credentials);
    assert_eq!(rep.status.aws_region.as_deref(), Some("us-east-1"));

    let tr = BuiltinConnectorTransport::new("aws_s3")
        .with_catalog(cat)
        .with_vault(Arc::clone(&vault))
        .with_http_transport(mock.clone())
        .with_epoch_sec(1_700_000_050);
    let out = tr.call_tool("list_buckets", &json!({})).unwrap();
    assert_eq!(out["status_code"], 200);

    let calls = mock.calls();
    let s3_call = calls.iter().find(|(_, u, _, _)| u == "https://s3.us-east-1.amazonaws.com/").unwrap();
    let auth_hdr = s3_call.2.iter().find(|(k, _)| k == "Authorization").map(|(_, v)| v.as_str()).unwrap();
    assert!(auth_hdr.starts_with("AWS4-HMAC-SHA256 Credential=ASIATEMPKEY123/"));
    assert!(s3_call.2.iter().any(|(k, v)| k == "x-amz-security-token" && v == "TempSessionTok999"));
    assert!(s3_call.2.iter().any(|(k, _)| k == "x-amz-content-sha256"));

    // Verify @egress -> TransactionalOutbox::drain_ready ALSO signs AWS SigV4 using ConnectorVault creds
    let eg_res = EgressDispatcher::dispatch(&EgressDispatchRequest {
        transition_id: 91,
        target_tool: "aws_s3".to_string(),
        action: "put_object".to_string(),
        payload: json!({
            "endpoint": "https://s3.us-east-1.amazonaws.com/autol-bucket/report.json",
            "method": "PUT",
            "status": "ok"
        }),
        max_spend_usd: Some(0),
        actor_name: None,
    })
    .unwrap();
    let outbox = TransactionalOutbox::new();
    outbox.enqueue_dispatch(&eg_res, 1_700_000_100.0, 3).unwrap();
    let rec = RecordingOutboxTransport::ok(200);
    let drained = outbox.drain_ready(&rec, 1_700_000_100.0).unwrap();
    assert_eq!(drained.succeeded, 1);
    let outbox_hdrs = &rec.recorded_headers()[0];
    let ob_auth = outbox_hdrs
        .iter()
        .find(|(k, _)| k == "Authorization")
        .map(|(_, v)| v.as_str())
        .unwrap();
    assert!(ob_auth.starts_with("AWS4-HMAC-SHA256 Credential=ASIATEMPKEY123/"));
    assert!(outbox_hdrs
        .iter()
        .any(|(k, v)| k == "x-amz-security-token" && v == "TempSessionTok999"));
    assert!(outbox_hdrs.iter().any(|(k, _)| k == "x-amz-content-sha256"));

    set_global_connector_vault(None);
}

#[test]
fn supervised_browser_copilot_pauses_at_human_gate_and_resumes_into_vault() {
    let _g = VAULT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let vault = Arc::new(ConnectorVault::in_memory());
    set_global_connector_vault(Some(Arc::clone(&vault)));

    let gate_driver = Arc::new(ScriptedCopilotDriver {
        outcome: BrowserCopilotOutcome::NeedsHumanGate {
            human_action_required: "Complete 2FA challenge in visible Chrome window".to_string(),
            checkpoint_url: "https://portal.legacycrm.example/security/tokens".to_string(),
        },
    });
    let prov = AutonomousProvisioner::new(Arc::clone(&vault)).with_browser_copilot(gate_driver);

    let paused = prov
        .start_browser_copilot(&BrowserCopilotStartRequest {
            tool_id: "legacy_crm".to_string(),
            portal_url: Some("https://portal.legacycrm.example/security/tokens".to_string()),
            base_url: Some("https://api.legacycrm.example".to_string()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(paused.mode, "browser_copilot_needs_human");
    let sid = paused.pkce_state.clone().unwrap();

    let done = prov
        .complete_browser_copilot(&BrowserCopilotCompleteRequest {
            session_id: sid.clone(),
            base_url: Some("https://api.legacycrm.example".to_string()),
            bearer_token: Some("tok_legacy_from_browser_42".to_string()),
            timestamp_sec: 55,
            ..Default::default()
        })
        .unwrap();
    assert!(done.status.has_token);
    assert_eq!(
        vault.get("legacy_crm").unwrap().bearer_token.as_deref(),
        Some("tok_legacy_from_browser_42")
    );
    // Session cannot be replayed once completed
    assert!(prov
        .complete_browser_copilot(&BrowserCopilotCompleteRequest {
            session_id: sid,
            bearer_token: Some("evil".to_string()),
            ..Default::default()
        })
        .is_err());

    // Manual credentials mode also works directly as a guaranteed fallback at any time
    let fallback = dispatch_provision_json(
        Arc::clone(&vault),
        &json!({
            "mode": "credentials",
            "tool_id": "manual_fallback_saas",
            "base_url": "https://api.manual.example",
            "bearer_token": "tok_manual_999"
        }),
        None,
        60,
    )
    .unwrap();
    assert_eq!(fallback.mode, "credentials");
    assert!(fallback.status.has_token);

    set_global_connector_vault(None);
}
