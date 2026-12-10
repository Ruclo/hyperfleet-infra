#!/usr/bin/env bash
# Make the cluster's Kuadrant Authorino trust a namespace's test-only mock OIDC
# issuer: copy its self-signed certificate into the Kuadrant namespace and mount
# it as Authorino's CA bundle. Run by Helmfile before a gateway release syncs in
# mock mode.
#
# Limitation: the Authorino is cluster-wide and the bundle replaces its system
# trust store, so it trusts exactly one mock issuer (the last namespace synced)
# and no public CA. Test clusters only.
set -euo pipefail

namespace="${1:?usage: $0 <namespace>}"
kuadrant_namespace="${KUADRANT_NAMESPACE:-kuadrant-system}"

crt=$(kubectl get secret hyperfleet-mock-oidc-tls --namespace "$namespace" -o jsonpath='{.data.tls\.crt}')
[[ -n "$crt" ]] || { echo "ERROR: hyperfleet-mock-oidc-tls in $namespace has no tls.crt" >&2; exit 1; }
# Both gateway releases run this hook in parallel: the loser of the create race
# gets AlreadyExists, and its retry updates the Secret instead.
manifest=$(kubectl create secret generic mock-oidc-ca --namespace "$kuadrant_namespace" \
    --from-literal=tls.crt="$(printf '%s' "$crt" | base64 -d)" --dry-run=client -o yaml)
for attempt in 1 2 3; do
    printf '%s\n' "$manifest" | kubectl apply -f - >/dev/null && break
    (( attempt < 3 )) || exit 1
    sleep 2
done
kubectl patch authorino authorino --namespace "$kuadrant_namespace" --type merge -p '{"spec":{"volumes":{"items":[{"name":"mock-oidc-ca","mountPath":"/etc/pki/ca-trust/extracted/pem","secrets":["mock-oidc-ca"],"items":[{"key":"tls.crt","path":"tls-ca-bundle.pem"}]}]}}}' >/dev/null
# The operator rolls the Deployment when the volumes change.
sleep 2
kubectl rollout status deployment/authorino --namespace "$kuadrant_namespace" --timeout=180s >/dev/null
echo "OK: Kuadrant Authorino trusts the mock issuer of $namespace"
