"""access-scope-trailing-wildcard-admits-matching-namespace-and-forbids-its-neighbour."""

from __future__ import annotations

import base64
import json
import re
import ssl
import time
import urllib.error
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-scope-trailing-wildcard-admits-matching-namespace-and-forbids-its-neighbour"
GROUP = "access-entries"
SERVICES = ["eks"]

_TAG = {"sim2real": CHECK}
_VIEW_POLICY = "AmazonEKSViewPolicy"
_ROLE_ARN = re.compile(r"arn:aws[a-z-]*:iam::(\d{12}):role/(.+)")


def _gone_ok(undo, *not_found):
    """A teardown that treats only the given not-found codes as already deleted."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return _run


def _until(ctx, read, done, *, cap_s, every_s, what):
    """Poll ``read`` until ``done`` holds on its value; raise naming ``what`` on timeout."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 120.0))
    stop = time.monotonic() + cap
    value = None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not happen within {cap:.0f}s; last value {value!r}")
        time.sleep(every_s)


def _new_role(ctx, iam, prefix, trust, managed=()):
    """A tagged role with the given trust statement principal, removed at the end."""
    name = ctx.unique_name(prefix)[:64]
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": trust, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(doc),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop():
        for policy in managed:
            _gone_ok(lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity")()
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_gone_ok(_drop, "NoSuchEntity"))
    match = _ROLE_ARN.fullmatch(arn)
    assert match and match.group(1) == ctx.account and match.group(2) == name, (
        f"CreateRole answered an ARN of unexpected shape: {arn!r}"
    )
    for policy in managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    return name, arn


def _delete_cluster(ctx, eks, name):
    """Delete the cluster once it has left CREATING, then wait until a describe finds none."""

    def _status():
        try:
            return eks.describe_cluster(name=name)["cluster"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    status = _until(ctx, _status, lambda s: s != "CREATING", cap_s=1500, every_s=15, what="cluster leaving CREATING")
    if status is None:
        return
    if status != "DELETING":
        for attempt in range(10):
            try:
                eks.delete_cluster(name=name)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                # An update the service runs on the cluster refuses the delete until it finishes.
                if code != "ResourceInUseException" or attempt == 9:
                    raise
            # poll-interval: a cluster update runs for minutes, so the retries back off from 15 s.
            time.sleep(min(15.0 * 2**attempt, 120.0))
    _until(ctx, _status, lambda s: s is None, cap_s=1200, every_s=15, what="cluster deletion")


def _active_cluster(ctx, eks, role_arn):
    """A new API-authenticated cluster in the run's network, with no nodes, once ACTIVE."""
    name = ctx.unique_name("sim2real-wcns-")[:100]
    subnets = dict(ctx.network().subnets)
    request = {
        "name": name,
        "roleArn": role_arn,
        "accessConfig": {"authenticationMode": "API", "bootstrapClusterCreatorAdminPermissions": True},
        "tags": dict(_TAG),
    }
    for attempt in range(10):
        request["resourcesVpcConfig"] = {
            "subnetIds": [subnets[z] for z in sorted(subnets)],
            "endpointPublicAccess": True,
            "endpointPrivateAccess": False,
        }
        try:
            eks.create_cluster(**request)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "UnsupportedAvailabilityZoneException":
                valid = set(exc.response.get("validZones") or [])
                subnets = {z: s for z, s in subnets.items() if z in valid}
                assert len(subnets) >= 2, f"fewer than two network zones are valid for a cluster: {sorted(valid)!r}"
                continue
            # A role created moments ago may not be assumable by EKS yet.
            if code != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 20.0))
    # Holds the roles registered earlier: none is deleted while the cluster may still exist.
    ctx.on_cleanup(lambda: _delete_cluster(ctx, eks, name), holds_earlier=True)
    cluster = _until(
        ctx,
        lambda: eks.describe_cluster(name=name)["cluster"],
        lambda c: c["status"] in ("ACTIVE", "FAILED"),
        cap_s=1500,
        every_s=15,
        what="cluster becoming ACTIVE",
    )
    assert cluster["status"] == "ACTIVE", f"the cluster ended {cluster['status']!r}, expected ACTIVE"
    return name, cluster


def _tls(verify, ca_pem):
    """TLS settings trusting the cluster's own CA beside what the run trusts."""
    if verify is False:
        return ssl._create_unverified_context()
    context = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    context.load_verify_locations(cadata=ca_pem)
    return context


def _bearer(ctx, cluster, creds=None):
    """A Kubernetes bearer token: a presigned GetCallerIdentity bound to the cluster name."""
    sts = ctx.client("sts") if creds is None else ctx.client("sts", creds=creds)

    def _bind(request, **_):
        request.headers["x-k8s-aws-id"] = cluster

    sts.meta.events.register_first("before-sign.sts.GetCallerIdentity", _bind)
    try:
        url = sts.generate_presigned_url("get_caller_identity", Params={}, ExpiresIn=60, HttpMethod="GET")
    finally:
        sts.meta.events.unregister("before-sign.sts.GetCallerIdentity", _bind)
    return "k8s-aws-v1." + base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _kube(ctx, api, method, path, *, creds=None, body=None):
    """(status, decoded JSON) of one Kubernetes API request signed as ``creds``."""
    data = None if body is None else json.dumps(body).encode()
    headers = {"Authorization": "Bearer " + _bearer(ctx, api["cluster"], creds), "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    target, route = ctx.endpoint_route(api["endpoint"] + path)
    req = urllib.request.Request(target, data=data, method=method, headers={**headers, **route})
    try:
        with urllib.request.urlopen(req, timeout=30, context=api["tls"]) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as err:
        raw = err.read()
        try:
            return err.code, json.loads(raw or b"{}")
        except ValueError:
            return err.code, {"raw": raw[:300].decode(errors="replace")}


def _assumed(ctx, role_arn):
    """Session credentials for the role, retried while its trust is still propagating."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="reader")["Credentials"]
            return {
                "aws_access_key_id": got["AccessKeyId"],
                "aws_secret_access_key": got["SecretAccessKey"],
                "aws_session_token": got["SessionToken"],
            }
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 20.0))
    raise AssertionError("unreachable: the loop returns or raises")


def _partition(ctx):
    """The partition of the caller, read from its own ARN."""
    return ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
)
def run(ctx) -> None:
    """A namespace access scope ending in '*' lets the principal read every namespace that starts
    with the prefix, while the API server forbids a namespace that only nearly matches it.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/access-policies.html
    """
    iam = ctx.client("iam")
    eks = ctx.client("eks")
    partition = _partition(ctx)

    _, cluster_role = _new_role(
        ctx, iam, "sim2real-wcns-c-", {"Service": "eks.amazonaws.com"},
        (f"arn:{partition}:iam::aws:policy/AmazonEKSClusterPolicy",),
    )
    reader_name, reader_arn = _new_role(ctx, iam, "sim2real-wcns-r-", {"AWS": f"arn:{partition}:iam::{ctx.account}:root"})
    cluster, described = _active_cluster(ctx, eks, cluster_role)
    ca_pem = base64.b64decode(described["certificateAuthority"]["data"]).decode("ascii")
    assert ca_pem.startswith("-----BEGIN CERTIFICATE-----"), "certificateAuthority.data is not a PEM certificate"
    endpoint = described["endpoint"]
    assert re.fullmatch(r"https://[^/\s:]+(:[0-9]+)?", endpoint), (
        f"endpoint is not an https URL with a host: {len(endpoint)} chars, scheme {endpoint.split(':')[0]!r}"
    )
    api = {"cluster": cluster, "endpoint": endpoint, "tls": _tls(ctx.http_verify, ca_pem)}

    team = "s2r" + uuid.uuid4().hex[:8]
    inside, neighbour = f"{team}-dev", f"{team}x-dev"
    for ns in (inside, neighbour):
        status, body = _kube(ctx, api, "POST", "/api/v1/namespaces", body={"metadata": {"name": ns}})
        assert status == 201, f"creating namespace {ns!r} answered {status}: {body!r}"
        status, body = _kube(
            ctx, api, "POST", f"/api/v1/namespaces/{ns}/configmaps",
            body={"metadata": {"name": "marker"}, "data": {"ns": ns}},
        )
        assert status == 201, f"creating a configmap in {ns!r} answered {status}: {body!r}"

    username = reader_name
    entry = eks.create_access_entry(clusterName=cluster, principalArn=reader_arn, username=username, tags=dict(_TAG))
    ctx.on_cleanup(_gone_ok(
        lambda: eks.delete_access_entry(clusterName=cluster, principalArn=reader_arn), "ResourceNotFoundException"
    ))
    assert entry["accessEntry"]["username"] == username, f"the access entry carries {entry['accessEntry']['username']!r}"
    policy_arn = f"arn:{partition}:eks::aws:cluster-access-policy/{_VIEW_POLICY}"
    pattern = f"{team}-*"
    eks.associate_access_policy(
        clusterName=cluster, principalArn=reader_arn, policyArn=policy_arn,
        accessScope={"type": "namespace", "namespaces": [pattern]},
    )
    listed = eks.list_associated_access_policies(clusterName=cluster, principalArn=reader_arn)["associatedAccessPolicies"]
    scopes = [(p["policyArn"], p["accessScope"]["type"], p["accessScope"].get("namespaces")) for p in listed]
    assert scopes == [(policy_arn, "namespace", [pattern])], f"the associated scopes read back as {scopes!r}"

    creds = _assumed(ctx, reader_arn)
    inside_path = f"/api/v1/namespaces/{inside}/configmaps/marker"
    neighbour_path = f"/api/v1/namespaces/{neighbour}/configmaps/marker"
    status, body = _until(
        ctx, lambda: _kube(ctx, api, "GET", inside_path, creds=creds), lambda r: r[0] == 200,
        cap_s=300, every_s=2, what="the scoped reader reading the matching namespace",
    )
    assert body.get("data") == {"ns": inside}, f"the matching namespace served {body.get('data')!r}"

    status, body = _kube(ctx, api, "GET", neighbour_path, creds=creds)
    assert status == 403, f"reading the neighbouring namespace answered {status}, expected 403: {body!r}"
    got = (body.get("reason"), body.get("message"))
    want = (
        "Forbidden",
        f'configmaps "marker" is forbidden: User "{username}" cannot get resource "configmaps" '
        f'in API group "" in the namespace "{neighbour}"',
    )
    assert got == want, f"the refusal was {got!r}, expected {want!r}"
    status, body = _kube(ctx, api, "GET", inside_path, creds=creds)
    assert status == 200, f"the matching namespace stopped answering 200 after the refusal: {status} {body!r}"

    eks.associate_access_policy(
        clusterName=cluster, principalArn=reader_arn, policyArn=policy_arn,
        accessScope={"type": "namespace", "namespaces": [pattern, neighbour]},
    )
    status, body = _until(
        ctx, lambda: _kube(ctx, api, "GET", neighbour_path, creds=creds), lambda r: r[0] == 200,
        cap_s=300, every_s=2, what="the widened scope admitting the neighbouring namespace",
    )
    assert body.get("data") == {"ns": neighbour}, f"the neighbouring namespace served {body.get('data')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
