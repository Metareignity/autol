/// Renders canonical Kubernetes CustomResourceDefinition (CRD) YAML for `Enterprise`.
pub fn render_enterprise_crd_yaml() -> &'static str {
    r#"apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: enterprises.edsc.io
spec:
  group: edsc.io
  names:
    kind: Enterprise
    listKind: EnterpriseList
    plural: enterprises
    singular: enterprise
    shortNames:
      - ent
  scope: Namespaced
  versions:
    - name: v1alpha1
      served: true
      storage: true
      subresources:
        status: {}
      schema:
        openAPIV3Schema:
          type: object
          required:
            - spec
          properties:
            spec:
              type: object
              required:
                - edlSourceConfigMap
                - replicas
                - storage
              properties:
                edlSourceConfigMap:
                  type: string
                  description: ConfigMap holding the compiled .edl specification.
                replicas:
                  type: integer
                  minimum: 1
                  default: 3
                  description: Number of Raft state machine consensus replicas.
                storage:
                  type: object
                  required:
                    - size
                  properties:
                    storageClassName:
                      type: string
                    size:
                      type: string
                      default: 10Gi
                resources:
                  type: object
                  properties:
                    cpuRequest:
                      type: string
                      default: 500m
                    cpuLimit:
                      type: string
                      default: "2"
                    memoryRequest:
                      type: string
                      default: 512Mi
                    memoryLimit:
                      type: string
                      default: 2Gi
                kms:
                  type: object
                  required:
                    - provider
                    - keyName
                  properties:
                    provider:
                      type: string
                      enum: [vault, aws-kms, mock]
                    vaultRole:
                      type: string
                    keyName:
                      type: string
                oidc:
                  type: object
                  required:
                    - issuerUrl
                    - clientId
                  properties:
                    issuerUrl:
                      type: string
                    clientId:
                      type: string
            status:
              type: object
              properties:
                phase:
                  type: string
                  enum: [Pending, Compiling, Synchronizing, Running, Degraded, Failed]
                observedGeneration:
                  type: integer
                readyReplicas:
                  type: integer
                currentTerm:
                  type: integer
                leaderNode:
                  type: string
                stateRootHash:
                  type: string
                conditions:
                  type: array
                  items:
                    type: object
                    required:
                      - type
                      - status
                    properties:
                      type:
                        type: string
                      status:
                        type: string
                      lastTransitionTime:
                        type: string
                      reason:
                        type: string
                      message:
                        type: string
"#
}

/// Renders canonical Kubernetes CustomResourceDefinition (CRD) YAML for `HolonDeployment`.
pub fn render_holondeployment_crd_yaml() -> &'static str {
    r#"apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: holondeployments.edsc.io
spec:
  group: edsc.io
  names:
    kind: HolonDeployment
    listKind: HolonDeploymentList
    plural: holondeployments
    singular: holondeployment
    shortNames:
      - holon
  scope: Namespaced
  versions:
    - name: v1alpha1
      served: true
      storage: true
      schema:
        openAPIV3Schema:
          type: object
          required:
            - spec
          properties:
            spec:
              type: object
              required:
                - enterpriseRef
                - holonName
                - driverType
              properties:
                enterpriseRef:
                  type: string
                  description: Name of the target Enterprise resource.
                holonName:
                  type: string
                  description: Holon identifier in the Petri Net topology.
                driverType:
                  type: string
                  enum: [Substrate, Mcp, HumanSteward]
                env:
                  type: array
                  items:
                    type: object
                    required:
                      - name
                      - value
                    properties:
                      name:
                        type: string
                      value:
                        type: string
"#
}
