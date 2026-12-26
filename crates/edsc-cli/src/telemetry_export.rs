use edl_ast::EnterpriseAst;
use edsc_operator::{render_enterprise_crd_yaml, render_holondeployment_crd_yaml};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Generates a production-grade Grafana 10.x dashboard JSON mapped to an EDL enterprise model.
///
/// Automatically creates metrics panels for all linear ledgers ($Treasury), entity queues (#Feature),
/// actor transitions (*BuilderSwarm), and microkernel invariant health.
pub fn generate_grafana_dashboard(ast: &EnterpriseAst) -> Value {
    let clean_name = ast.name.replace('_', "-").to_lowercase();
    let uid = format!("autol-{}", clean_name);
    let title = format!("AutoL: {} - Enterprise Telemetry Dashboard", ast.name);

    let mut panels: Vec<Value> = Vec::new();
    let mut panel_id: u64 = 1;
    let mut y_offset: u64 = 0;

    // 1. Overview Row Header
    panels.push(json!({
        "collapsed": false,
        "gridPos": { "h": 1, "w": 24, "x": 0, "y": y_offset },
        "id": panel_id,
        "title": "Enterprise Capital & Linear Ledgers ($)",
        "type": "row"
    }));
    panel_id += 1;
    y_offset += 1;

    // Ledger Stat Panels (4 columns wide each)
    let mut x_offset: u64 = 0;
    for ledger in &ast.ledgers {
        let ledger_clean = ledger.name.trim_start_matches('$');
        let floor_val = ledger.floor;

        panels.push(json!({
            "id": panel_id,
            "title": format!("${} Balance", ledger_clean),
            "type": "stat",
            "gridPos": { "h": 4, "w": 6, "x": x_offset, "y": y_offset },
            "fieldConfig": {
                "defaults": {
                    "unit": "currencyUSD",
                    "thresholds": {
                        "mode": "absolute",
                        "steps": [
                            { "color": "red", "value": null },
                            { "color": "yellow", "value": floor_val as f64 },
                            { "color": "green", "value": (floor_val as f64) * 1.5 }
                        ]
                    }
                }
            },
            "targets": [
                {
                    "expr": format!("enterprise_ledger_balance{{ledger=\"${}\"}} or autol_ledger_balance{{enterprise=\"{}\", ledger=\"${}\"}}", ledger_clean, ast.name, ledger_clean),
                    "legendFormat": format!("${}", ledger_clean),
                    "refId": "A"
                }
            ]
        }));
        panel_id += 1;
        x_offset = (x_offset + 6) % 24;
        if x_offset == 0 {
            y_offset += 4;
        }
    }
    if x_offset != 0 {
        y_offset += 4;
    }

    // 2. Entity Queues & WIP Row Header
    panels.push(json!({
        "collapsed": false,
        "gridPos": { "h": 1, "w": 24, "x": 0, "y": y_offset },
        "id": panel_id,
        "title": "Entity Queues & Work-in-Progress (WIP)",
        "type": "row"
    }));
    panel_id += 1;
    y_offset += 1;

    x_offset = 0;
    for entity in &ast.entities {
        let entity_clean = entity.name.trim_start_matches('#');
        panels.push(json!({
            "id": panel_id,
            "title": format!("#{}: In-Flight & Queue Depth", entity_clean),
            "type": "timeseries",
            "gridPos": { "h": 6, "w": 12, "x": x_offset, "y": y_offset },
            "fieldConfig": {
                "defaults": {
                    "unit": "short",
                    "custom": {
                        "drawStyle": "line",
                        "fillOpacity": 15
                    }
                }
            },
            "targets": [
                {
                    "expr": format!("enterprise_queue_depth{{queue=\"#{}\"}} or autol_queue_depth{{enterprise=\"{}\", queue=\"#{}\"}}", entity_clean, ast.name, entity_clean),
                    "legendFormat": format!("#{}", entity_clean),
                    "refId": "A"
                }
            ]
        }));
        panel_id += 1;
        x_offset = (x_offset + 12) % 24;
        if x_offset == 0 {
            y_offset += 6;
        }
    }
    if x_offset != 0 {
        y_offset += 6;
    }

    // 3. Transitions & Latency Row
    panels.push(json!({
        "collapsed": false,
        "gridPos": { "h": 1, "w": 24, "x": 0, "y": y_offset },
        "id": panel_id,
        "title": "Transitions & Throughput",
        "type": "row"
    }));
    panel_id += 1;
    y_offset += 1;

    for (idx, tr) in ast.transitions.iter().enumerate() {
        let target_name = match &tr.target {
            edl_ast::TransitionTarget::Actor(name) => name.clone(),
            edl_ast::TransitionTarget::State(s) => format!("{}:{}", s.entity, s.state),
        };
        let tr_label = format!("{}_{}_{}", tr.source.entity, tr.source.state, target_name)
            .replace(|c: char| !c.is_alphanumeric() && c != '_', "_");
        panels.push(json!({
            "id": panel_id,
            "title": format!("Firing Rate: {}", tr_label),
            "type": "timeseries",
            "gridPos": { "h": 6, "w": 8, "x": ((idx as u64) % 3) * 8, "y": y_offset + (((idx as u64) / 3) * 6) },
            "fieldConfig": {
                "defaults": {
                    "unit": "ops",
                    "custom": {
                        "drawStyle": "bars"
                    }
                }
            },
            "targets": [
                {
                    "expr": format!("rate(autol_transition_firings_total{{enterprise=\"{}\", transition=\"{}\"}}[1m])", ast.name, tr_label),
                    "legendFormat": tr_label,
                    "refId": "A"
                }
            ]
        }));
        panel_id += 1;
    }
    y_offset += (ast.transitions.len() as u64).div_ceil(3) * 6;

    // 4. Invariant Engine & State Root Health
    panels.push(json!({
        "collapsed": false,
        "gridPos": { "h": 1, "w": 24, "x": 0, "y": y_offset },
        "id": panel_id,
        "title": "Microkernel Invariant State & Durability",
        "type": "row"
    }));
    panel_id += 1;
    y_offset += 1;

    panels.push(json!({
        "id": panel_id,
        "title": "Simulation Clock (Seconds)",
        "type": "stat",
        "gridPos": { "h": 4, "w": 8, "x": 0, "y": y_offset },
        "targets": [{ "expr": format!("autol_clock_seconds{{enterprise=\"{}\"}}", ast.name), "refId": "A" }]
    }));
    panel_id += 1;

    panels.push(json!({
        "id": panel_id,
        "title": "Autonomous Cycles Executed",
        "type": "stat",
        "gridPos": { "h": 4, "w": 8, "x": 8, "y": y_offset },
        "targets": [{ "expr": format!("autol_cycles_total{{enterprise=\"{}\"}}", ast.name), "refId": "A" }]
    }));
    panel_id += 1;

    panels.push(json!({
        "id": panel_id,
        "title": "Active Invariant Locks",
        "type": "stat",
        "gridPos": { "h": 4, "w": 8, "x": 16, "y": y_offset },
        "fieldConfig": {
            "defaults": {
                "thresholds": {
                    "mode": "absolute",
                    "steps": [
                        { "color": "green", "value": null },
                        { "color": "yellow", "value": 5.0 },
                        { "color": "red", "value": 20.0 }
                    ]
                }
            }
        },
        "targets": [{ "expr": format!("autol_active_locks{{enterprise=\"{}\"}}", ast.name), "refId": "A" }]
    }));

    json!({
        "annotations": { "list": [] },
        "editable": true,
        "fiscalYearStartMonth": 0,
        "graphTooltip": 1,
        "id": null,
        "links": [],
        "liveNow": true,
        "panels": panels,
        "refresh": "5s",
        "schemaVersion": 38,
        "tags": ["autol", "ctspn", "microkernel", "enterprise"],
        "time": { "from": "now-15m", "to": "now" },
        "timepicker": {},
        "timezone": "browser",
        "title": title,
        "uid": uid,
        "version": 1
    })
}

/// Generates a multi-document Kubernetes manifest bundle for GitOps / ArgoCD deployment.
///
/// Contains:
/// 1. Enterprise CustomResourceDefinition
/// 2. HolonDeployment CustomResourceDefinition
/// 3. ConfigMap embedding the .edl source code
/// 4. Enterprise Custom Resource
/// 5. HolonDeployment Custom Resources for each unique actor/holon in the topology
pub fn generate_k8s_manifest_bundle(ast: &EnterpriseAst, raw_edl_source: &str) -> String {
    let clean_k8s_name = ast.name.replace('_', "-").to_lowercase();
    let cm_name = format!("{}-edl-spec", clean_k8s_name);

    let mut bundle = String::new();

    // 1. Enterprise CRD
    bundle.push_str(render_enterprise_crd_yaml().trim());
    bundle.push_str("\n---\n");

    // 2. HolonDeployment CRD
    bundle.push_str(render_holondeployment_crd_yaml().trim());
    bundle.push_str("\n---\n");

    // 3. ConfigMap
    bundle.push_str(&format!(
        r#"apiVersion: v1
kind: ConfigMap
metadata:
  name: {}
  namespace: default
  labels:
    app.kubernetes.io/name: autol-enterprise
    app.kubernetes.io/instance: {}
data:
  model.edl: |
"#,
        cm_name, clean_k8s_name
    ));
    for line in raw_edl_source.lines() {
        bundle.push_str("    ");
        bundle.push_str(line);
        bundle.push('\n');
    }
    bundle.push_str("---\n");

    // 4. Enterprise CR
    bundle.push_str(&format!(
        r#"apiVersion: edsc.io/v1alpha1
kind: Enterprise
metadata:
  name: {}
  namespace: default
  labels:
    app.kubernetes.io/name: autol-enterprise
spec:
  edlSourceConfigMap: {}
  replicas: 3
  storage:
    size: 10Gi
  kms:
    provider: local
    keyName: autol-master-key
  oidc:
    issuerUrl: https://auth.enterprise.internal
    clientId: autol-edsc-daemon
---
apiVersion: v1
kind: Service
metadata:
  name: {0}-peers
  namespace: default
  labels:
    app.kubernetes.io/name: autol-enterprise
    app.kubernetes.io/instance: {0}
spec:
  clusterIP: None
  publishNotReadyAddresses: true
  selector:
    app.kubernetes.io/name: autol-enterprise
    app.kubernetes.io/instance: {0}
  ports:
    - name: raft
      port: 9090
      targetPort: 9090
---
apiVersion: v1
kind: Service
metadata:
  name: {0}-api
  namespace: default
  labels:
    app.kubernetes.io/name: autol-enterprise
    app.kubernetes.io/instance: {0}
spec:
  type: ClusterIP
  selector:
    app.kubernetes.io/name: autol-enterprise
    app.kubernetes.io/instance: {0}
  ports:
    - name: http
      port: 8080
      targetPort: 8080
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: {0}
  namespace: default
  labels:
    app.kubernetes.io/name: autol-enterprise
    app.kubernetes.io/instance: {0}
spec:
  serviceName: {0}-peers
  replicas: 3
  selector:
    matchLabels:
      app.kubernetes.io/name: autol-enterprise
      app.kubernetes.io/instance: {0}
  template:
    metadata:
      labels:
        app.kubernetes.io/name: autol-enterprise
        app.kubernetes.io/instance: {0}
    spec:
      terminationGracePeriodSeconds: 30
      containers:
        - name: edsc
          image: edsc:latest
          args:
            - daemon
            - /etc/edsc/model.edl
            - --production
            - --port
            - "8080"
            - --cluster-id
            - {0}
            - --node-id
            - "$(POD_NAME)"
            - --peers
            - "{0}-0@{0}-0.{0}-peers.default.svc.cluster.local:9090,{0}-1@{0}-1.{0}-peers.default.svc.cluster.local:9090,{0}-2@{0}-2.{0}-peers.default.svc.cluster.local:9090"
            - --data-dir
            - /var/lib/edsc
          env:
            - name: POD_NAME
              valueFrom:
                fieldRef:
                  fieldPath: metadata.name
            - name: EDSC_RAFT_PORT
              value: "9090"
          ports:
            - name: http
              containerPort: 8080
            - name: raft
              containerPort: 9090
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8080
            initialDelaySeconds: 5
            periodSeconds: 10
          readinessProbe:
            httpGet:
              path: /readyz
              port: 8080
            initialDelaySeconds: 3
            periodSeconds: 5
          resources:
            requests:
              cpu: 500m
              memory: 512Mi
            limits:
              cpu: "2"
              memory: 2Gi
          volumeMounts:
            - name: edl-spec
              mountPath: /etc/edsc
              readOnly: true
            - name: data
              mountPath: /var/lib/edsc
      volumes:
        - name: edl-spec
          configMap:
            name: {1}
  volumeClaimTemplates:
    - metadata:
        name: data
      spec:
        accessModes: ["ReadWriteOnce"]
        resources:
          requests:
            storage: 10Gi
"#,
        clean_k8s_name, cm_name
    ));

    // 5. HolonDeployment CRs
    let mut actors = BTreeSet::new();
    for tr in &ast.transitions {
        match &tr.target {
            edl_ast::TransitionTarget::Actor(name) => {
                actors.insert(name.clone());
            }
            edl_ast::TransitionTarget::State(_) => {}
        }
    }

    for actor in actors {
        let clean_actor = actor.replace(|c: char| !c.is_alphanumeric(), "-").to_lowercase();
        bundle.push_str("---\n");
        bundle.push_str(&format!(
            r#"apiVersion: edsc.io/v1alpha1
kind: HolonDeployment
metadata:
  name: {}-{}
  namespace: default
  labels:
    app.kubernetes.io/name: autol-holon
    enterpriseRef: {}
spec:
  enterpriseRef: {}
  holonName: {}
  driverType: Mcp
"#,
            clean_k8s_name, clean_actor, clean_k8s_name, clean_k8s_name, actor
        ));
    }

    bundle
}
