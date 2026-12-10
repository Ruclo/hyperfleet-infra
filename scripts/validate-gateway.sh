#!/usr/bin/env bash
# Render the gateway releases of the e2e environments (no generated values
# needed) and check the invariants of the Kuadrant gateway:
#   - no Envoy Gateway or standalone Authorino resource is left
#   - one AuthPolicy per gateway, targeting its listener, issuing the wristband
#     the upstream validates (issuer = the Kuadrant Authorino OIDC endpoint of
#     the AuthConfig Kuadrant generates for the route's "idempotent" rule)
#   - the Desire Store gateway has its RateLimitPolicy
#   - the extension mechanism of this variant (EXTENSION) and no other
#   - the HTTPRoute restricts hostnames and never retries non-idempotent methods
# The template unit tests of the Envoy Gateway chart (validate-authorino.sh) are
# not ported.
set -euo pipefail

EXTENSION="${EXTENSION:-envoyfilter}"   # envoyfilter | wasmplugin | none
fail() { echo "ERROR: $*" >&2; exit 1; }
command -v helmfile >/dev/null || fail "helmfile is required"
command -v python3 >/dev/null || fail "python3 is required"

for env in e2e-kind e2e-gcp; do
    for mode in mock external; do
        out=$(mktemp)
        issuer=""
        [[ "$mode" == mock ]] || issuer=https://issuer.example.com
        HELMFILE_ENV=$env OIDC_ISSUER_MODE=$mode OIDC_ISSUER_URL=$issuer \
            NAMESPACE=hyperfleet-e2e TENANT_ISOLATION_ENABLED=true \
            helmfile -f helmfile/helmfile.yaml.gotmpl -e "$env" -l component=gateway template --skip-deps >"$out" 2>"$out.err" \
            || { cat "$out.err" >&2; fail "gateway releases failed to render ($env, $mode)"; }
        EXTENSION="$EXTENSION" python3 - "$out" "$env/$mode" <<'PY'
import hashlib, sys, yaml
path, label = sys.argv[1], sys.argv[2]
import os
ext = os.environ["EXTENSION"]
docs = [d for d in yaml.safe_load_all(open(path)) if d]
def fail(msg):
    sys.exit(f"ERROR ({label}): {msg}")
kinds = {}
for d in docs:
    kinds.setdefault(d["kind"], []).append(d)
for d in docs:
    if d.get("apiVersion", "").startswith(("gateway.envoyproxy.io", "operator.authorino.kuadrant.io")) or d["kind"] == "AuthConfig":
        fail(f"{d['kind']}/{d['metadata']['name']} belongs to the Envoy Gateway / standalone Authorino stack")
gws = {g["metadata"]["name"]: g for g in kinds.get("Gateway", [])}
if set(gws) != {"hyperfleet-gateway", "desire-store-gateway"}:
    fail(f"expected both gateways, got {sorted(gws)}")
for g in gws.values():
    if g["spec"]["gatewayClassName"] != "istio":
        fail(f"{g['metadata']['name']} is not on the istio GatewayClass")
policies = {p["spec"]["targetRef"]["name"]: p for p in kinds.get("AuthPolicy", [])}
for name in gws:
    p = policies.get(name) or fail(f"no AuthPolicy targets {name}")
    success = p["spec"]["rules"]["response"]["success"]
    wb = [h for h in list(success.get("headers", {}).values()) + list(success.get("filters", {}).values()) if "wristband" in h]
    if len(wb) != 1:
        fail(f"{name}: expected exactly one wristband header, got {len(wb)}")
    ns = "hyperfleet-e2e"
    want = hashlib.sha256(f"istio|{ns}/{name}|{ns}/{name}#http|{ns}/{name}|{ns}/{name}#idempotent".encode()).hexdigest()
    issuer = wb[0]["wristband"]["issuer"]
    if not issuer.endswith(f"/kuadrant-system/{want}/wristband"):
        fail(f"{name}: wristband issuer {issuer} is not the generated AuthConfig {want}")
    if name == "hyperfleet-gateway":
        auth = success["headers"].get("authorization", {})
        if "auth.response.wristband" not in auth.get("plain", {}).get("expression", "") or auth.get("priority", 0) <= wb[0].get("priority", 0):
            fail("the API gateway does not wrap the wristband as a Bearer authorization header after building it")
    if "kubernetesTokenReview" not in p["spec"]["rules"]["authentication"]["hyperfleet-components"]:
        fail(f"{name}: machine callers are not authenticated by TokenReview")
if not any(r["spec"]["targetRef"]["name"] == "desire-store-gateway" for r in kinds.get("RateLimitPolicy", [])):
    fail("the Desire Store gateway has no RateLimitPolicy")
for route in kinds.get("HTTPRoute", []):
    if not route["spec"].get("hostnames"):
        fail(f"HTTPRoute {route['metadata']['name']} matches every authority")
    for rule in route["spec"]["rules"]:
        if rule["name"] == "default" and "retry" in rule:
            fail(f"{route['metadata']['name']}: the non-idempotent rule is retried")
present = {"envoyfilter": bool(kinds.get("EnvoyFilter")), "wasmplugin": bool(kinds.get("WasmPlugin"))}
for mech, there in present.items():
    if there != (mech == ext):
        fail(f"{mech} {'present' if there else 'missing'} (variant extension: {ext})")
print(f"OK: {label}: {', '.join(f'{k}={len(v)}' for k, v in sorted(kinds.items()))}")
PY
        rm -f "$out" "$out.err"
    done
done
echo "OK: Kuadrant gateway templates valid"
