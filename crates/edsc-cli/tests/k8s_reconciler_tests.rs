#![forbid(unsafe_code)]

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, patch};
use axum::{Json, Router};
use edl_parser::parse_edl;
use edsc_cli::k8s_client::{K8sClientConfig, K8sReconcileClient};
use edsc_operator::EnterprisePhase;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const K8S_EDL: &str = r#"@enterprise AcmeCloud {
    $ledger Cash<USD> { init: 5000, floor: 0, burn_rate_daily: 50, role: operating }
    #entity Job { id: string }
    ~fsm #Job: [QUEUED -> DONE] end: [DONE]
    *ai worker {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "claude"
        scope: ["jobs/*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    #Job<QUEUED> -> *worker
        spend: $Cash => 10
        ok: -> #Job<DONE>
        err: ?escalate -> #Job<QUEUED>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *worker
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}"#;

#[derive(Default)]
struct MockK8sStore {
    resources: HashMap<String, Value>,
    requests: Vec<(String, String)>,
    conflict_once_paths: HashMap<String, bool>,
    last_patch_resource_versions: HashMap<String, String>,
}

async fn handle_namespaced_resource(
    State(store): State<Arc<Mutex<MockK8sStore>>>,
    method: Method,
    uri: axum::http::Uri,
    body: axum::body::Bytes,
) -> Response {
    let path = uri.path().to_string();
    let mut g = store.lock().expect("lock store");
    g.requests.push((method.as_str().to_string(), path.clone()));

    match method {
        Method::GET => {
            if let Some(val) = g.resources.get(&path) {
                (StatusCode::OK, Json(val.clone())).into_response()
            } else {
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({"kind": "Status", "status": "Failure", "code": 404})),
                )
                    .into_response()
            }
        }
        Method::POST => {
            let val: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
            let name = val
                .pointer("/metadata/name")
                .and_then(|v| v.as_str())
                .unwrap_or("unnamed");
            let item_key = format!("{}/{}", path.trim_end_matches('/'), name);
            g.resources.insert(item_key, val.clone());
            (StatusCode::CREATED, Json(val)).into_response()
        }
        Method::PATCH => {
            let val: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
            if let Some(rv) = val
                .pointer("/metadata/resourceVersion")
                .and_then(|v| v.as_str())
            {
                g.last_patch_resource_versions
                    .insert(path.clone(), rv.to_string());
            }
            if let Some(should_conflict) = g.conflict_once_paths.get_mut(&path) {
                if *should_conflict {
                    *should_conflict = false;
                    return (
                        StatusCode::CONFLICT,
                        Json(json!({"kind": "Status", "status": "Failure", "reason": "Conflict", "code": 409})),
                    )
                        .into_response();
                }
            }
            let mut stored = val.clone();
            if let Some(meta) = stored
                .as_object_mut()
                .and_then(|o| o.get_mut("metadata"))
                .and_then(|m| m.as_object_mut())
            {
                meta.insert("resourceVersion".to_string(), json!("42"));
            }
            g.resources.insert(path, stored.clone());
            (StatusCode::OK, Json(stored)).into_response()
        }
        Method::DELETE => {
            g.resources.remove(&path);
            (StatusCode::OK, Json(json!({"status": "Success"}))).into_response()
        }
        _ => (StatusCode::METHOD_NOT_ALLOWED, Body::empty()).into_response(),
    }
}

async fn handle_scale(
    State(store): State<Arc<Mutex<MockK8sStore>>>,
    Path((ns, name)): Path<(String, String)>,
    body: axum::body::Bytes,
) -> Response {
    let path = format!("/apis/apps/v1/namespaces/{}/statefulsets/{}/scale", ns, name);
    let val: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    let mut g = store.lock().expect("lock store");
    g.requests.push(("PATCH".to_string(), path.clone()));
    g.resources.insert(path, val.clone());
    (StatusCode::OK, Json(val)).into_response()
}

#[test]
fn operator_reconcile_applies_and_updates_k8s_resources_over_http() {
    let store = Arc::new(Mutex::new(MockK8sStore::default()));
    let app = Router::new()
        .route("/api/v1/namespaces/{ns}/configmaps", any(handle_namespaced_resource))
        .route("/api/v1/namespaces/{ns}/configmaps/{name}", any(handle_namespaced_resource))
        .route("/api/v1/namespaces/{ns}/services", any(handle_namespaced_resource))
        .route("/api/v1/namespaces/{ns}/services/{name}", any(handle_namespaced_resource))
        .route("/apis/apps/v1/namespaces/{ns}/statefulsets", any(handle_namespaced_resource))
        .route("/apis/apps/v1/namespaces/{ns}/statefulsets/{name}", any(handle_namespaced_resource))
        .route("/apis/apps/v1/namespaces/{ns}/statefulsets/{name}/scale", patch(handle_scale))
        .with_state(Arc::clone(&store));

    let rt = edsc_cli::http_client::shared_runtime();
    let (addr, shutdown_tx) = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock k8s api");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await;
        });
        (addr, tx)
    });

    let ast = parse_edl(K8S_EDL).expect("valid EDL");
    edl_checker::check_ast(&ast).expect("valid checker");

    let mut cfg = K8sClientConfig::new(
        format!("http://{}", addr),
        Some("test-k8s-sa-token".to_string()),
        "autol-prod",
    );
    cfg.image = "ghcr.io/autol/edsc:v2".to_string();
    cfg.storage_size = "50Gi".to_string();
    cfg.storage_class_name = Some("gp3".to_string());
    cfg.cpu_request = Some("1".to_string());
    cfg.cpu_limit = Some("4".to_string());
    cfg.memory_request = Some("1Gi".to_string());
    cfg.memory_limit = Some("4Gi".to_string());

    let client = K8sReconcileClient::new(cfg).expect("build k8s client");

    // 1. First reconcile pass: resources don't exist yet -> POST created
    let summary_create = client
        .reconcile_and_apply(&ast, K8S_EDL, 3)
        .expect("first reconcile");
    assert_eq!(summary_create.enterprise_name, "acmecloud");
    assert_eq!(summary_create.namespace, "autol-prod");
    assert_eq!(summary_create.status.phase, EnterprisePhase::Running);
    assert!(summary_create
        .applied_actions
        .iter()
        .any(|a| a == "ConfigMap/acmecloud-edl-spec (created)"));
    assert!(summary_create
        .applied_actions
        .iter()
        .any(|a| a == "Service/acmecloud-peers headless:9090 (created)"));
    assert!(summary_create
        .applied_actions
        .iter()
        .any(|a| a == "Service/acmecloud-grpc cluster:8080 (created)"));
    assert!(summary_create
        .applied_actions
        .iter()
        .any(|a| a == "StatefulSet/acmecloud replicas=3 (created)"));

    // Verify StatefulSet pod template carries live cluster args and health probes
    {
        let g = store.lock().expect("lock store");
        let sts = g
            .resources
            .get("/apis/apps/v1/namespaces/autol-prod/statefulsets/acmecloud")
            .expect("statefulset created");
        assert_eq!(sts["spec"]["replicas"], 3);
        let container = &sts["spec"]["template"]["spec"]["containers"][0];
        assert_eq!(container["image"], "ghcr.io/autol/edsc:v2");
        assert_eq!(container["livenessProbe"]["httpGet"]["path"], "/healthz");
        assert_eq!(container["readinessProbe"]["httpGet"]["path"], "/readyz");
        assert_eq!(container["resources"]["requests"]["cpu"], "1");
        assert_eq!(container["resources"]["requests"]["memory"], "1Gi");
        assert_eq!(container["resources"]["limits"]["cpu"], "4");
        assert_eq!(container["resources"]["limits"]["memory"], "4Gi");
        let pvc = &sts["spec"]["volumeClaimTemplates"][0]["spec"];
        assert_eq!(pvc["storageClassName"], "gp3");
        assert_eq!(pvc["resources"]["requests"]["storage"], "50Gi");
        let args: Vec<&str> = container["args"]
            .as_array()
            .expect("args")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(args.contains(&"--peers"));
        assert!(args.iter().any(|a| a.contains("acmecloud-0@acmecloud-0.acmecloud-peers.autol-prod.svc.cluster.local:9090")));
    }

    // 2. Second reconcile pass: simulate a 409 Conflict on StatefulSet PATCH and verify retry
    // with live resourceVersion propagation.
    let sts_path = "/apis/apps/v1/namespaces/autol-prod/statefulsets/acmecloud".to_string();
    {
        let mut g = store.lock().expect("lock store");
        if let Some(sts) = g.resources.get_mut(&sts_path) {
            sts["metadata"]["resourceVersion"] = json!("7");
        }
        g.conflict_once_paths.insert(sts_path.clone(), true);
    }
    let summary_patch = client
        .reconcile_and_apply(&ast, K8S_EDL, 5)
        .expect("second reconcile");
    assert!(summary_patch
        .applied_actions
        .iter()
        .any(|a| a == "ConfigMap/acmecloud-edl-spec (patched)"));
    assert!(summary_patch
        .applied_actions
        .iter()
        .any(|a| a == "StatefulSet/acmecloud replicas=5 (patched)"));
    {
        let g = store.lock().expect("lock store");
        assert_eq!(
            g.last_patch_resource_versions
                .get(&sts_path)
                .map(|s| s.as_str()),
            Some("7")
        );
        let patch_hits = g
            .requests
            .iter()
            .filter(|(m, p)| m == "PATCH" && p == &sts_path)
            .count();
        assert_eq!(patch_hits, 2, "must retry exactly once after 409 Conflict");
    }

    // 3. YAML manifest generator includes multi-node StatefulSet + Services + probes
    let yaml = edsc_cli::generate_k8s_manifest_bundle(&ast, K8S_EDL);
    assert!(yaml.contains("kind: StatefulSet"));
    assert!(yaml.contains("path: /healthz"));
    assert!(yaml.contains("path: /readyz"));
    assert!(yaml.contains("provider: local"));
    assert!(!yaml.contains("provider: vault"));

    let _ = shutdown_tx.send(());
}
