# Kubernetes admission, with Kyverno

## Shape
A Kyverno [`ValidatingPolicy`](https://kyverno.io/docs/policy-types/validating-policy/) (the older
`ClusterPolicy` is deprecated) calls a small checker in the cluster with
[`http.Post`](https://kyverno.io/docs/policy-types/cel-libraries/). The checker holds the machine
credential and calls `Verify`, so the credential stays out of the policy.

```
API server -> Kyverno -> checker -> approvals service
```

- The object names its approval in the annotation `approvals.io/approval-id`.
- Resource `k8s://<cluster>/namespaces/<ns>/<kind>/<name>`, action the admission operation.
- Parameters: image digests and replica count, read from the object. Not the whole object, which the
  cluster rewrites.
- Subject: the admission request's `userInfo.username`, such as the deploy tool's service account.
- Gate the workload (Deployment, StatefulSet), not its Pods. For a delete, read `oldObject`.

## Safety
- `failurePolicy: Fail`, a timeout well under the webhook's (10s by default, 30s at most), and TLS with a
  pinned CA (`http.Client(caBundle)`).
- Never gate `kube-system`, Kyverno, the checker or the approvals service: you would lock yourself out.
- Break-glass is a label only a named group may set (RBAC), and every use raises an alert.
- Only the checker may be called: restrict Kyverno's outbound calls with `--httpAllowlist`.

To confirm when building: how the legacy flags treat cluster-wide policies, as the docs contradict
themselves.

```gherkin
Scenario: An approved image is admitted
  Given an approval to update "pay/deployments/api" to image "sha256:aaa"
  When the deploy account applies image "sha256:aaa" naming that approval
  Then the change is admitted

Scenario: A different image is refused
  Given an approval to update "pay/deployments/api" to image "sha256:aaa"
  When the deploy account applies image "sha256:bbb" naming that approval
  Then the change is refused

Scenario: No approval
  When a protected deployment is changed with no approval id
  Then the change is refused

Scenario: The checker is down
  When a protected deployment is changed and the checker does not answer
  Then the change is refused
```
