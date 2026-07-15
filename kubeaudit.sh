#!/bin/bash

set -uo pipefail

KUBECTL="${KUBECTL:-./kubectl}"

if [ ! -x "$KUBECTL" ]; then
    echo "[!] kubectl not found or not executable: $KUBECTL"
    exit 1
fi

if ! command -v jq >/dev/null 2>&1; then
    echo "[!] jq is required"
    exit 1
fi

TS=$(date +%Y%m%d-%H%M%S)
AUDIT_DIR="k8s-audit-$TS"

mkdir -p "$AUDIT_DIR"/{cluster,nodes,workloads,networking,storage,rbac,security}

run_cmd() {
    local outfile="$1"
    shift

    "$@" > "$outfile" 2>&1 || {
        echo "Command failed: $*" > "$outfile"
    }
}

echo "[+] Creating audit directory: $AUDIT_DIR"

########################
# CLUSTER
########################

run_cmd "$AUDIT_DIR/cluster/current_context.txt" \
    $KUBECTL config current-context

run_cmd "$AUDIT_DIR/cluster/cluster_info.txt" \
    $KUBECTL cluster-info

run_cmd "$AUDIT_DIR/cluster/version.txt" \
    $KUBECTL version

run_cmd "$AUDIT_DIR/cluster/api_resources.txt" \
    $KUBECTL api-resources

run_cmd "$AUDIT_DIR/cluster/namespaces.txt" \
    $KUBECTL get ns -o wide

########################
# NODES
########################

run_cmd "$AUDIT_DIR/nodes/nodes.txt" \
    $KUBECTL get nodes -o wide

for NODE in $($KUBECTL get nodes -o name 2>/dev/null | cut -d/ -f2); do
    run_cmd "$AUDIT_DIR/nodes/${NODE}.describe.txt" \
        $KUBECTL describe node "$NODE"
done

########################
# WORKLOADS
########################

run_cmd "$AUDIT_DIR/workloads/pods.txt" \
    $KUBECTL get pods -A -o wide

run_cmd "$AUDIT_DIR/workloads/deployments.txt" \
    $KUBECTL get deployments -A -o wide

run_cmd "$AUDIT_DIR/workloads/statefulsets.txt" \
    $KUBECTL get statefulsets -A -o wide

run_cmd "$AUDIT_DIR/workloads/daemonsets.txt" \
    $KUBECTL get daemonsets -A -o wide

run_cmd "$AUDIT_DIR/workloads/jobs.txt" \
    $KUBECTL get jobs -A

run_cmd "$AUDIT_DIR/workloads/cronjobs.txt" \
    $KUBECTL get cronjobs -A

run_cmd "$AUDIT_DIR/workloads/replicasets.txt" \
    $KUBECTL get replicasets -A

########################
# NETWORKING
########################

run_cmd "$AUDIT_DIR/networking/services.txt" \
    $KUBECTL get svc -A -o wide

run_cmd "$AUDIT_DIR/networking/endpoints.txt" \
    $KUBECTL get endpoints -A

run_cmd "$AUDIT_DIR/networking/ingresses.txt" \
    $KUBECTL get ingress -A

run_cmd "$AUDIT_DIR/networking/networkpolicies.txt" \
    $KUBECTL get networkpolicy -A

########################
# STORAGE
########################

run_cmd "$AUDIT_DIR/storage/storageclasses.txt" \
    $KUBECTL get storageclass

run_cmd "$AUDIT_DIR/storage/pv.txt" \
    $KUBECTL get pv

run_cmd "$AUDIT_DIR/storage/pvc.txt" \
    $KUBECTL get pvc -A

########################
# RBAC
########################

run_cmd "$AUDIT_DIR/rbac/serviceaccounts.txt" \
    $KUBECTL get sa -A

run_cmd "$AUDIT_DIR/rbac/roles.txt" \
    $KUBECTL get roles -A

run_cmd "$AUDIT_DIR/rbac/clusterroles.txt" \
    $KUBECTL get clusterroles

run_cmd "$AUDIT_DIR/rbac/rolebindings.txt" \
    $KUBECTL get rolebindings -A

run_cmd "$AUDIT_DIR/rbac/clusterrolebindings.txt" \
    $KUBECTL get clusterrolebindings

run_cmd "$AUDIT_DIR/rbac/current_permissions.txt" \
    $KUBECTL auth can-i --list

########################
# SECRETS METADATA ONLY
########################

$KUBECTL get secrets -A -o json 2>/dev/null | jq -r '
.items[]
| [
    .metadata.namespace,
    .metadata.name,
    .type
  ]
| @tsv
' > "$AUDIT_DIR/security/secret_inventory.txt"

########################
# SECURITY CHECKS
########################

PODS_JSON="$AUDIT_DIR/security/pods.json"

$KUBECTL get pods -A -o json > "$PODS_JSON" 2>/dev/null || echo '{}' > "$PODS_JSON"

jq -r '
.items[]
| select(
    (.spec.containers[]? | .securityContext?.privileged == true)
    or
    (.spec.initContainers[]? | .securityContext?.privileged == true)
)
| "\(.metadata.namespace)/\(.metadata.name)"
' "$PODS_JSON" > "$AUDIT_DIR/security/privileged_pods.txt"

jq -r '
.items[]
| select(.spec.hostNetwork == true)
| "\(.metadata.namespace)/\(.metadata.name)"
' "$PODS_JSON" > "$AUDIT_DIR/security/hostnetwork_pods.txt"

jq -r '
.items[]
| select(.spec.hostPID == true)
| "\(.metadata.namespace)/\(.metadata.name)"
' "$PODS_JSON" > "$AUDIT_DIR/security/hostpid_pods.txt"

jq -r '
.items[]
| select(.spec.hostIPC == true)
| "\(.metadata.namespace)/\(.metadata.name)"
' "$PODS_JSON" > "$AUDIT_DIR/security/hostipc_pods.txt"

jq -r '
.items[]
| select(
    .spec.volumes[]? | has("hostPath")
)
| "\(.metadata.namespace)/\(.metadata.name)"
' "$PODS_JSON" > "$AUDIT_DIR/security/hostpath_pods.txt"

jq -r '
.items[]
| select(
    .spec.containers[]?
    | .securityContext?.allowPrivilegeEscalation == true
)
| "\(.metadata.namespace)/\(.metadata.name)"
' "$PODS_JSON" > "$AUDIT_DIR/security/allow_privilege_escalation.txt"

jq -r '
.items[]
| select(
    .spec.containers[]?
    | .securityContext?.runAsUser == 0
)
| "\(.metadata.namespace)/\(.metadata.name)"
' "$PODS_JSON" > "$AUDIT_DIR/security/run_as_root.txt"

jq -r '
.items[]
| select(
    .spec.containers[]?
    | (
        .securityContext.capabilities.add[]? == "SYS_ADMIN"
      )
)
| "\(.metadata.namespace)/\(.metadata.name)"
' "$PODS_JSON" > "$AUDIT_DIR/security/cap_sys_admin.txt"

jq -r '
.items[]
| select(.automountServiceAccountToken == true)
| "\(.metadata.namespace)/\(.metadata.name)"
' "$PODS_JSON" > "$AUDIT_DIR/security/automount_token.txt"

########################
# CLUSTER-ADMIN BINDINGS
########################

$KUBECTL get clusterrolebindings -o json 2>/dev/null | jq -r '
.items[]
| select(.roleRef.name=="cluster-admin")
| .metadata.name
' > "$AUDIT_DIR/security/cluster_admin_bindings.txt"

########################
# SUMMARY
########################

NODE_COUNT=$($KUBECTL get nodes --no-headers 2>/dev/null | wc -l)
POD_COUNT=$($KUBECTL get pods -A --no-headers 2>/dev/null | wc -l)

cat > "$AUDIT_DIR/executive_summary.txt" <<EOF
Kubernetes Read-Only Audit Summary
Generated: $(date)

Nodes: $NODE_COUNT
Pods: $POD_COUNT

Security Findings:
Privileged Pods: $(grep -c . "$AUDIT_DIR/security/privileged_pods.txt" 2>/dev/null || echo 0)
HostNetwork Pods: $(grep -c . "$AUDIT_DIR/security/hostnetwork_pods.txt" 2>/dev/null || echo 0)
HostPID Pods: $(grep -c . "$AUDIT_DIR/security/hostpid_pods.txt" 2>/dev/null || echo 0)
HostIPC Pods: $(grep -c . "$AUDIT_DIR/security/hostipc_pods.txt" 2>/dev/null || echo 0)
HostPath Pods: $(grep -c . "$AUDIT_DIR/security/hostpath_pods.txt" 2>/dev/null || echo 0)
AllowPrivilegeEscalation: $(grep -c . "$AUDIT_DIR/security/allow_privilege_escalation.txt" 2>/dev/null || echo 0)
RunAsRoot: $(grep -c . "$AUDIT_DIR/security/run_as_root.txt" 2>/dev/null || echo 0)
CAP_SYS_ADMIN: $(grep -c . "$AUDIT_DIR/security/cap_sys_admin.txt" 2>/dev/null || echo 0)
Cluster Admin Bindings: $(grep -c . "$AUDIT_DIR/security/cluster_admin_bindings.txt" 2>/dev/null || echo 0)

NOTE:
- Read-only audit
- No configuration changes
- No secret values extracted
- No exec into containers
EOF

echo
echo "[+] Audit completed"
echo "[+] Results saved in: $AUDIT_DIR"
echo "[+] Summary: $AUDIT_DIR/executive_summary.txt"
