use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorAuthKind {
    HmacSha256,
    Bearer,
    None,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SensorBinding {
    pub name: String,
    pub route: String,
    #[serde(default = "default_auth_kind")]
    pub auth_kind: SensorAuthKind,
    pub secret_env: Option<String>,
    pub on_event: String,
    pub inject_token: String,
    pub settle_ledger: Option<String>,
    pub amount_path: Option<String>,
    pub description: Option<String>,
}

fn default_auth_kind() -> SensorAuthKind {
    SensorAuthKind::HmacSha256
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActuatorBinding {
    pub name: String,
    pub on_transition: String,
    pub endpoint: String,
    #[serde(default = "default_method")]
    pub method: String,
    pub auth_token_env: Option<String>,
    pub health_endpoint: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    pub body_template: Option<serde_json::Value>,
}

fn default_method() -> String {
    "POST".to_string()
}

fn default_timeout_ms() -> u64 {
    5000
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentBinding {
    pub actor: String,
    pub driver: String,
    pub model: Option<String>,
    #[serde(default)]
    pub mcp_servers: Vec<String>,
    pub dual_control_checker: Option<String>,
    #[serde(default)]
    pub requires_passkey: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubstrateManifest {
    pub name: String,
    pub enterprise: String,
    #[serde(default = "default_env")]
    pub environment: String,
    #[serde(default)]
    pub sensors: Vec<SensorBinding>,
    #[serde(default)]
    pub actuators: Vec<ActuatorBinding>,
    #[serde(default)]
    pub agents: Vec<AgentBinding>,
}

fn default_env() -> String {
    "production".to_string()
}

impl SubstrateManifest {
    pub fn from_json_str(json: &str) -> Result<Self, crate::GatewayError> {
        serde_json::from_str(json)
            .map_err(|e| crate::GatewayError::Domain(format!("SUBSTRATE_MANIFEST_JSON_PARSE_ERROR: {}", e)))
    }

    pub fn to_json_string(&self) -> Result<String, crate::GatewayError> {
        serde_json::to_string_pretty(self)
            .map_err(|e| crate::GatewayError::Domain(format!("SUBSTRATE_MANIFEST_SERIALIZE_ERROR: {}", e)))
    }

    pub fn find_sensor_by_route(&self, route: &str) -> Option<&SensorBinding> {
        self.sensors.iter().find(|s| s.route == route)
    }

    pub fn find_actuator_for_transition(&self, transition_repr: &str) -> Option<&ActuatorBinding> {
        self.actuators.iter().find(|a| a.on_transition == transition_repr)
    }

    pub fn find_agent_by_actor(&self, actor: &str) -> Option<&AgentBinding> {
        self.agents.iter().find(|a| a.actor == actor)
    }
}
