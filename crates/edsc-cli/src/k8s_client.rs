#![forbid(unsafe_code)]

use edl_ast::EnterpriseAst;
use edsc_operator::{
    EnterprisePhase, EnterpriseReconciler, EnterpriseResource, EnterpriseSpec, EnterpriseStatus,
    ObjectMeta, OperatorError, ReconcileAction, ResourceRequirements, StorageSpec,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::Duration;
use thiserror::Error;

const SA_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const SA_CA_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";
const SA_NS_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/namespace";
const MAX_CONFLICT_RETRIES: usize = 3;
const MAX_API_ERROR_BODY_BYTES: usize = 1024;

/// Returns `true` for transient Kubernetes API status codes safe to retry on idempotent mutations.
pub fn is_retryable_k8s_status(status: u16) -> bool {
    matches!(status, 409 | 429 | 500 | 502 | 503 | 504)
}

fn truncate_error_body(body: &str) -> String {
    if body.len() <= MAX_API_ERROR_BODY_BYTES {
        body.to_string()
    } else {
        let mut end = MAX_API_ERROR_BODY_BYTES;
        while end > 0 && !body.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...[truncated]", &body[..end])
    }
}

#[derive(Debug, Error)]
pub enum K8sClientError {
    #[error("Kubernetes client configuration error: {0}")]
    Config(String),
    #[error("Kubernetes HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Kubernetes API rejected {method} {url} with status {status}: {body}")]
    ApiStatus {
        method: String,
        url: String,
        status: u16,
        body: String,
    },
    #[error("Operator reconciler error: {0}")]
    Operator(#[from] OperatorError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K8sClientConfig {
    pub api_base: String,
    pub bearer_token: Option<String>,
    pub ca_cert_pem: Option<Vec<u8>>,
    pub namespace: String,
    pub image: String,
    pub storage_size: String,
    pub storage_class_name: Option<String>,
    pub cpu_request: Option<String>,
    pub cpu_limit: Option<String>,
    pub memory_request: Option<String>,
    pub memory_limit: Option<String>,
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

impl K8sClientConfig {
    pub fn new(
        api_base: impl Into<String>,
        bearer_token: Option<String>,
        namespace: impl Into<String>,
    ) -> Self {
        Self {
            api_base: api_base.into().trim_end_matches('/').to_string(),
            bearer_token,
            ca_cert_pem: None,
            namespace: namespace.into(),
            image: non_empty_env("EDSC_K8S_IMAGE").unwrap_or_else(|| "edsc:latest".to_string()),
            storage_size: non_empty_env("EDSC_K8S_STORAGE_SIZE")
                .unwrap_or_else(|| "10Gi".to_string()),
            storage_class_name: non_empty_env("EDSC_K8S_STORAGE_CLASS"),
            cpu_request: Some(
                non_empty_env("EDSC_K8S_CPU_REQUEST").unwrap_or_else(|| "500m".to_string()),
            ),
            cpu_limit: Some(
                non_empty_env("EDSC_K8S_CPU_LIMIT").unwrap_or_else(|| "2".to_string()),
            ),
            memory_request: Some(
                non_empty_env("EDSC_K8S_MEMORY_REQUEST").unwrap_or_else(|| "512Mi".to_string()),
            ),
            memory_limit: Some(
                non_empty_env("EDSC_K8S_MEMORY_LIMIT").unwrap_or_else(|| "2Gi".to_string()),
            ),
        }
    }

    pub fn resource_requirements(&self) -> Option<ResourceRequirements> {
        if self.cpu_request.is_none()
            && self.cpu_limit.is_none()
            && self.memory_request.is_none()
            && self.memory_limit.is_none()
        {
            None
        } else {
            Some(ResourceRequirements {
                cpu_request: self.cpu_request.clone(),
                cpu_limit: self.cpu_limit.clone(),
                memory_request: self.memory_request.clone(),
                memory_limit: self.memory_limit.clone(),
            })
        }
    }

    /// Loads cluster configuration from `EDSC_K8S_*` environment overrides or
    /// standard in-cluster Kubernetes ServiceAccount environment & mounts.
    pub fn from_env(namespace_override: Option<&str>) -> Result<Self, K8sClientError> {
        let api_base = if let Ok(explicit) = std::env::var("EDSC_K8S_API_URL") {
            let trimmed = explicit.trim().trim_end_matches('/').to_string();
            if trimmed.is_empty() {
                return Err(K8sClientError::Config(
                    "EDSC_K8S_API_URL is empty".to_string(),
                ));
            }
            trimmed
        } else if let Ok(host) = std::env::var("KUBERNETES_SERVICE_HOST") {
            let port = std::env::var("KUBERNETES_SERVICE_PORT")
                .ok()
                .filter(|p| !p.trim().is_empty())
                .unwrap_or_else(|| "443".to_string());
            format!("https://{}:{}", host.trim(), port.trim())
        } else {
            return Err(K8sClientError::Config(
                "No Kubernetes API server configured (set EDSC_K8S_API_URL or run in-cluster)"
                    .to_string(),
            ));
        };

        let bearer_token = std::env::var("EDSC_K8S_BEARER_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::fs::read_to_string(SA_TOKEN_PATH)
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });

        let ca_cert_pem = std::env::var("EDSC_K8S_CA_CERT_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .and_then(|p| std::fs::read(p).ok())
            .or_else(|| std::fs::read(SA_CA_PATH).ok());

        let namespace = namespace_override
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::env::var("EDSC_K8S_NAMESPACE")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| {
                std::fs::read_to_string(SA_NS_PATH)
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "default".to_string());

        let mut cfg = Self::new(api_base, bearer_token, namespace);
        cfg.ca_cert_pem = ca_cert_pem;
        Ok(cfg)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedReconcileSummary {
    pub enterprise_name: String,
    pub namespace: String,
    pub replicas: u32,
    pub applied_actions: Vec<String>,
    pub status: EnterpriseStatus,
}

/// Sanitize an EDL enterprise name into a valid RFC 1123 Kubernetes resource name.
pub fn sanitize_k8s_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "autol-enterprise".to_string()
    } else {
        trimmed
    }
}

/// Deterministic peer list for a Kubernetes `StatefulSet` (`<name>-<i>@<name>-<i>.<svc>.<ns>.svc.cluster.local:9090`).
pub fn statefulset_peer_specs(name: &str, namespace: &str, replicas: u32, raft_port: u16) -> String {
    let svc = format!("{}-peers", name);
    (0..replicas)
        .map(|idx| {
            format!(
                "{0}-{1}@{0}-{1}.{2}.{3}.svc.cluster.local:{4}",
                name, idx, svc, namespace, raft_port
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

pub fn build_configmap_json(name: &str, namespace: &str, raw_edl: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/name": "autol-enterprise",
                "app.kubernetes.io/managed-by": "edsc-operator"
            }
        },
        "data": {
            "model.edl": raw_edl
        }
    })
}

fn build_service_json(
    name: &str,
    namespace: &str,
    app_name: &str,
    port_name: &str,
    port: u16,
    headless: bool,
) -> Value {
    let mut spec = json!({
        "selector": {
            "app.kubernetes.io/name": "autol-enterprise",
            "app.kubernetes.io/instance": app_name
        },
        "ports": [{
            "name": port_name,
            "port": port,
            "targetPort": port,
            "protocol": "TCP"
        }]
    });
    if let Some(obj) = spec.as_object_mut() {
        if headless {
            obj.insert("clusterIP".to_string(), json!("None"));
            obj.insert("publishNotReadyAddresses".to_string(), json!(true));
        } else {
            obj.insert("type".to_string(), json!("ClusterIP"));
        }
    }
    json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/name": "autol-enterprise",
                "app.kubernetes.io/instance": app_name,
                "app.kubernetes.io/managed-by": "edsc-operator"
            }
        },
        "spec": spec
    })
}

pub fn build_headless_service_json(name: &str, namespace: &str, app_name: &str, port: u16) -> Value {
    build_service_json(name, namespace, app_name, "raft", port, true)
}

pub fn build_cluster_service_json(name: &str, namespace: &str, app_name: &str, http_port: u16) -> Value {
    build_service_json(name, namespace, app_name, "http", http_port, false)
}

pub fn build_statefulset_json(
    name: &str,
    namespace: &str,
    replicas: u32,
    storage: &StorageSpec,
    resources: Option<&ResourceRequirements>,
    configmap_name: &str,
    image: &str,
) -> Value {
    let peers_csv = statefulset_peer_specs(name, namespace, replicas, 9090);
    let mut container = json!({
        "name": "edsc",
        "image": image,
        "args": [
            "daemon",
            "/etc/edsc/model.edl",
            "--production",
            "--port", "8080",
            "--cluster-id", name,
            "--node-id", "$(POD_NAME)",
            "--peers", peers_csv,
            "--data-dir", "/var/lib/edsc"
        ],
        "env": [
            {
                "name": "POD_NAME",
                "valueFrom": {
                    "fieldRef": { "fieldPath": "metadata.name" }
                }
            },
            { "name": "EDSC_RAFT_PORT", "value": "9090" }
        ],
        "ports": [
            { "name": "http", "containerPort": 8080, "protocol": "TCP" },
            { "name": "raft", "containerPort": 9090, "protocol": "TCP" }
        ],
        "livenessProbe": {
            "httpGet": { "path": "/healthz", "port": 8080 },
            "initialDelaySeconds": 5,
            "periodSeconds": 10
        },
        "readinessProbe": {
            "httpGet": { "path": "/readyz", "port": 8080 },
            "initialDelaySeconds": 3,
            "periodSeconds": 5
        },
        "volumeMounts": [
            { "name": "edl-spec", "mountPath": "/etc/edsc", "readOnly": true },
            { "name": "data", "mountPath": "/var/lib/edsc" }
        ]
    });
    if let Some(res) = resources {
        let mut req_map = serde_json::Map::new();
        let mut lim_map = serde_json::Map::new();
        if let Some(ref cpu) = res.cpu_request {
            req_map.insert("cpu".to_string(), json!(cpu));
        }
        if let Some(ref mem) = res.memory_request {
            req_map.insert("memory".to_string(), json!(mem));
        }
        if let Some(ref cpu) = res.cpu_limit {
            lim_map.insert("cpu".to_string(), json!(cpu));
        }
        if let Some(ref mem) = res.memory_limit {
            lim_map.insert("memory".to_string(), json!(mem));
        }
        let mut resources_obj = serde_json::Map::new();
        if !req_map.is_empty() {
            resources_obj.insert("requests".to_string(), Value::Object(req_map));
        }
        if !lim_map.is_empty() {
            resources_obj.insert("limits".to_string(), Value::Object(lim_map));
        }
        if !resources_obj.is_empty() {
            container["resources"] = Value::Object(resources_obj);
        }
    }
    let mut pvc_spec = json!({
        "accessModes": ["ReadWriteOnce"],
        "resources": {
            "requests": { "storage": storage.size }
        }
    });
    if let Some(sc) = storage
        .storage_class_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        pvc_spec["storageClassName"] = json!(sc.trim());
    }
    json!({
        "apiVersion": "apps/v1",
        "kind": "StatefulSet",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/name": "autol-enterprise",
                "app.kubernetes.io/instance": name,
                "app.kubernetes.io/managed-by": "edsc-operator"
            }
        },
        "spec": {
            "serviceName": format!("{}-peers", name),
            "replicas": replicas,
            "selector": {
                "matchLabels": {
                    "app.kubernetes.io/name": "autol-enterprise",
                    "app.kubernetes.io/instance": name
                }
            },
            "template": {
                "metadata": {
                    "labels": {
                        "app.kubernetes.io/name": "autol-enterprise",
                        "app.kubernetes.io/instance": name
                    }
                },
                "spec": {
                    "terminationGracePeriodSeconds": 30,
                    "containers": [container],
                    "volumes": [{
                        "name": "edl-spec",
                        "configMap": { "name": configmap_name }
                    }]
                }
            },
            "volumeClaimTemplates": [{
                "metadata": { "name": "data" },
                "spec": pvc_spec
            }]
        }
    })
}

/// Async Kubernetes REST API reconciler client powered by `reqwest` + `rustls`.
#[derive(Debug, Clone)]
pub struct K8sReconcileClient {
    config: K8sClientConfig,
    http: reqwest::Client,
}

impl K8sReconcileClient {
    pub fn new(config: K8sClientConfig) -> Result<Self, K8sClientError> {
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .connect_timeout(Duration::from_secs(5));
        if let Some(ref pem) = config.ca_cert_pem {
            let cert = reqwest::Certificate::from_pem(pem)?;
            builder = builder.add_root_certificate(cert);
        }
        let http = builder.build()?;
        Ok(Self { config, http })
    }

    pub fn config(&self) -> &K8sClientConfig {
        &self.config
    }

    async fn send_json(
        &self,
        method: reqwest::Method,
        url: &str,
        body: Option<&Value>,
        content_type: &str,
    ) -> Result<(u16, String), K8sClientError> {
        let mut req = self.http.request(method.clone(), url);
        if let Some(ref tok) = self.config.bearer_token {
            req = req.bearer_auth(tok);
        }
        if let Some(b) = body {
            let payload = serde_json::to_vec(b)
                .map_err(|e| K8sClientError::Config(format!("JSON encode failed: {}", e)))?;
            req = req.header("Content-Type", content_type).body(payload);
        }
        let resp = req.send().await?;
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        Ok((status, text))
    }

    async fn apply_resource(
        &self,
        collection_url: &str,
        item_url: &str,
        body: &Value,
    ) -> Result<&'static str, K8sClientError> {
        let mut attempt = 0usize;
        loop {
            let (get_status, get_body) = self
                .send_json(reqwest::Method::GET, item_url, None, "application/json")
                .await?;
            match get_status {
                404 => {
                    let (post_status, post_body) = self
                        .send_json(
                            reqwest::Method::POST,
                            collection_url,
                            Some(body),
                            "application/json",
                        )
                        .await?;
                    if (200..300).contains(&post_status) {
                        return Ok("created");
                    }
                    // Race: another operator created it concurrently; re-GET and PATCH.
                    if is_retryable_k8s_status(post_status) && attempt < MAX_CONFLICT_RETRIES {
                        attempt += 1;
                        tokio::time::sleep(Duration::from_millis(50u64 << (attempt - 1))).await;
                        continue;
                    }
                    return Err(K8sClientError::ApiStatus {
                        method: "POST".to_string(),
                        url: collection_url.to_string(),
                        status: post_status,
                        body: truncate_error_body(&post_body),
                    });
                }
                200..=299 => {
                    // Carry live resourceVersion for optimistic concurrency conflict detection.
                    let mut patch_body = body.clone();
                    if let Some(rv) = serde_json::from_str::<Value>(&get_body)
                        .ok()
                        .and_then(|v| {
                            v.pointer("/metadata/resourceVersion")
                                .and_then(|s| s.as_str())
                                .map(|s| s.to_string())
                        })
                    {
                        if let Some(meta) = patch_body
                            .as_object_mut()
                            .and_then(|o| o.get_mut("metadata"))
                            .and_then(|m| m.as_object_mut())
                        {
                            meta.insert("resourceVersion".to_string(), Value::String(rv));
                        }
                    }
                    let (patch_status, patch_body_resp) = self
                        .send_json(
                            reqwest::Method::PATCH,
                            item_url,
                            Some(&patch_body),
                            "application/merge-patch+json",
                        )
                        .await?;
                    if (200..300).contains(&patch_status) {
                        return Ok("patched");
                    }
                    if is_retryable_k8s_status(patch_status) && attempt < MAX_CONFLICT_RETRIES {
                        attempt += 1;
                        tokio::time::sleep(Duration::from_millis(50u64 << (attempt - 1))).await;
                        continue;
                    }
                    return Err(K8sClientError::ApiStatus {
                        method: "PATCH".to_string(),
                        url: item_url.to_string(),
                        status: patch_status,
                        body: truncate_error_body(&patch_body_resp),
                    });
                }
                other => {
                    if is_retryable_k8s_status(other) && attempt < MAX_CONFLICT_RETRIES {
                        attempt += 1;
                        tokio::time::sleep(Duration::from_millis(50u64 << (attempt - 1))).await;
                        continue;
                    }
                    return Err(K8sClientError::ApiStatus {
                        method: "GET".to_string(),
                        url: item_url.to_string(),
                        status: other,
                        body: truncate_error_body(&get_body),
                    });
                }
            }
        }
    }

    /// Runs `EnterpriseReconciler::reconcile` for the given EDL topology and applies the resulting
    /// ConfigMap, Services, and StatefulSet directly against the live Kubernetes API.
    pub async fn reconcile_and_apply_async(
        &self,
        ast: &EnterpriseAst,
        raw_edl_source: &str,
        replicas: u32,
    ) -> Result<AppliedReconcileSummary, K8sClientError> {
        let k8s_name = sanitize_k8s_name(&ast.name);
        let ns = &self.config.namespace;
        let cm_name = format!("{}-edl-spec", k8s_name);
        let base = &self.config.api_base;

        let mut applied_actions = Vec::new();

        // 1. Sync ConfigMap carrying the EDL design
        let cm_collection = format!("{}/api/v1/namespaces/{}/configmaps", base, ns);
        let cm_item = format!("{}/{}", cm_collection, cm_name);
        let cm_verb = self
            .apply_resource(
                &cm_collection,
                &cm_item,
                &build_configmap_json(&cm_name, ns, raw_edl_source),
            )
            .await?;
        applied_actions.push(format!("ConfigMap/{} ({})", cm_name, cm_verb));

        // 2. Plan reconcile actions using edsc_operator::EnterpriseReconciler
        let resource = EnterpriseResource {
            api_version: "edsc.io/v1alpha1".to_string(),
            kind: "Enterprise".to_string(),
            metadata: ObjectMeta {
                name: k8s_name.clone(),
                namespace: ns.clone(),
                generation: 1,
                resource_version: None,
                finalizers: vec![edsc_operator::ENTERPRISE_FINALIZER.to_string()],
                deletion_timestamp: None,
                labels: HashMap::new(),
                annotations: HashMap::new(),
            },
            spec: EnterpriseSpec {
                edl_source_config_map: cm_name.clone(),
                replicas,
                storage: StorageSpec {
                    storage_class_name: self.config.storage_class_name.clone(),
                    size: self.config.storage_size.clone(),
                },
                resources: self.config.resource_requirements(),
                kms: None,
                oidc: None,
            },
            status: Some(EnterpriseStatus {
                phase: EnterprisePhase::Pending,
                observed_generation: 0,
                ready_replicas: 0,
                current_term: 1,
                leader_node: None,
                state_root_hash: None,
                conditions: Vec::new(),
            }),
        };

        let plan = EnterpriseReconciler::new().reconcile(&resource)?;

        for action in plan.actions {
            match action {
                ReconcileAction::CreateHeadlessService {
                    name,
                    namespace,
                    port,
                } => {
                    let url_col = format!("{}/api/v1/namespaces/{}/services", base, namespace);
                    let url_item = format!("{}/{}", url_col, name);
                    let verb = self
                        .apply_resource(
                            &url_col,
                            &url_item,
                            &build_headless_service_json(&name, &namespace, &k8s_name, port),
                        )
                        .await?;
                    applied_actions.push(format!("Service/{} headless:{} ({})", name, port, verb));
                }
                ReconcileAction::CreateClusterService {
                    name,
                    namespace,
                    grpc_port,
                } => {
                    let url_col = format!("{}/api/v1/namespaces/{}/services", base, namespace);
                    let url_item = format!("{}/{}", url_col, name);
                    let verb = self
                        .apply_resource(
                            &url_col,
                            &url_item,
                            &build_cluster_service_json(&name, &namespace, &k8s_name, grpc_port),
                        )
                        .await?;
                    applied_actions.push(format!("Service/{} cluster:{} ({})", name, grpc_port, verb));
                }
                ReconcileAction::CreateStatefulSet {
                    name,
                    namespace,
                    replicas: r,
                    storage_size,
                    storage_class_name,
                    resources,
                } => {
                    let url_col =
                        format!("{}/apis/apps/v1/namespaces/{}/statefulsets", base, namespace);
                    let url_item = format!("{}/{}", url_col, name);
                    let verb = self
                        .apply_resource(
                            &url_col,
                            &url_item,
                            &build_statefulset_json(
                                &name,
                                &namespace,
                                r,
                                &StorageSpec {
                                    storage_class_name,
                                    size: storage_size,
                                },
                                resources.as_ref(),
                                &cm_name,
                                &self.config.image,
                            ),
                        )
                        .await?;
                    applied_actions.push(format!("StatefulSet/{} replicas={} ({})", name, r, verb));
                }
                ReconcileAction::UpdateStatefulSetReplicas {
                    name,
                    namespace,
                    target_replicas,
                } => {
                    let scale_url = format!(
                        "{}/apis/apps/v1/namespaces/{}/statefulsets/{}/scale",
                        base, namespace, name
                    );
                    let body = json!({ "spec": { "replicas": target_replicas } });
                    let (st, text) = self
                        .send_json(
                            reqwest::Method::PATCH,
                            &scale_url,
                            Some(&body),
                            "application/merge-patch+json",
                        )
                        .await?;
                    if !(200..300).contains(&st) {
                        return Err(K8sClientError::ApiStatus {
                            method: "PATCH".to_string(),
                            url: scale_url,
                            status: st,
                            body: text,
                        });
                    }
                    applied_actions.push(format!(
                        "StatefulSet/{}/scale replicas={}",
                        name, target_replicas
                    ));
                }
                ReconcileAction::DeleteStatefulSet { name, namespace } => {
                    let sts_url = format!(
                        "{}/apis/apps/v1/namespaces/{}/statefulsets/{}",
                        base, namespace, name
                    );
                    let (st, text) = self
                        .send_json(reqwest::Method::DELETE, &sts_url, None, "application/json")
                        .await?;
                    if !(200..300).contains(&st) && st != 404 {
                        return Err(K8sClientError::ApiStatus {
                            method: "DELETE".to_string(),
                            url: sts_url,
                            status: st,
                            body: truncate_error_body(&text),
                        });
                    }
                    applied_actions.push(format!("StatefulSet/{} deleted", name));
                }
                ReconcileAction::DeleteService { name, namespace } => {
                    let svc_url =
                        format!("{}/api/v1/namespaces/{}/services/{}", base, namespace, name);
                    let (st, text) = self
                        .send_json(reqwest::Method::DELETE, &svc_url, None, "application/json")
                        .await?;
                    if !(200..300).contains(&st) && st != 404 {
                        return Err(K8sClientError::ApiStatus {
                            method: "DELETE".to_string(),
                            url: svc_url,
                            status: st,
                            body: truncate_error_body(&text),
                        });
                    }
                    applied_actions.push(format!("Service/{} deleted", name));
                }
                ReconcileAction::AddFinalizer {
                    name,
                    namespace,
                    finalizer,
                } => {
                    let cr_url = format!(
                        "{}/apis/edsc.io/v1alpha1/namespaces/{}/enterprises/{}",
                        base, namespace, name
                    );
                    let body = json!({ "metadata": { "finalizers": [finalizer] } });
                    let (st, text) = self
                        .send_json(
                            reqwest::Method::PATCH,
                            &cr_url,
                            Some(&body),
                            "application/merge-patch+json",
                        )
                        .await?;
                    if !(200..300).contains(&st) {
                        return Err(K8sClientError::ApiStatus {
                            method: "PATCH".to_string(),
                            url: cr_url,
                            status: st,
                            body: truncate_error_body(&text),
                        });
                    }
                    applied_actions.push(format!("Enterprise/{} finalizer+ {}", name, finalizer));
                }
                ReconcileAction::RemoveFinalizer {
                    name,
                    namespace,
                    finalizer,
                } => {
                    let cr_url = format!(
                        "{}/apis/edsc.io/v1alpha1/namespaces/{}/enterprises/{}",
                        base, namespace, name
                    );
                    let body = json!({ "metadata": { "finalizers": [] } });
                    let (st, text) = self
                        .send_json(
                            reqwest::Method::PATCH,
                            &cr_url,
                            Some(&body),
                            "application/merge-patch+json",
                        )
                        .await?;
                    if !(200..300).contains(&st) && st != 404 {
                        return Err(K8sClientError::ApiStatus {
                            method: "PATCH".to_string(),
                            url: cr_url,
                            status: st,
                            body: truncate_error_body(&text),
                        });
                    }
                    applied_actions.push(format!("Enterprise/{} finalizer- {}", name, finalizer));
                }
                ReconcileAction::RestartPod {
                    pod_name,
                    namespace,
                } => {
                    let pod_url =
                        format!("{}/api/v1/namespaces/{}/pods/{}", base, namespace, pod_name);
                    let (st, text) = self
                        .send_json(reqwest::Method::DELETE, &pod_url, None, "application/json")
                        .await?;
                    if !(200..300).contains(&st) && st != 404 {
                        return Err(K8sClientError::ApiStatus {
                            method: "DELETE".to_string(),
                            url: pod_url,
                            status: st,
                            body: truncate_error_body(&text),
                        });
                    }
                    applied_actions.push(format!("Pod/{} deleted", pod_name));
                }
            }
        }

        Ok(AppliedReconcileSummary {
            enterprise_name: k8s_name,
            namespace: ns.clone(),
            replicas,
            applied_actions,
            status: plan.status,
        })
    }

    pub fn reconcile_and_apply(
        &self,
        ast: &EnterpriseAst,
        raw_edl_source: &str,
        replicas: u32,
    ) -> Result<AppliedReconcileSummary, K8sClientError> {
        crate::http_client::block_on(self.reconcile_and_apply_async(ast, raw_edl_source, replicas))
    }
}
