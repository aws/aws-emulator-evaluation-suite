"""api-mode-cluster-rejects-a-role-mapped-only-in-aws-auth."""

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

CHECK = "api-mode-cluster-rejects-a-role-mapped-only-in-aws-auth"
GROUP = "access-entries"
SERVICES = ["eks"]

_TAG = {"sim2real": CHECK}
_PREFIX = "sim2real-apim-"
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
    """A tagged role with the given trust principal, removed at the end."""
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


def _active_cluster(ctx, eks, role_arn, creator, *, bootstrap):
    """A new API-authenticated cluster in the run's network, created by ``creator``, once ACTIVE."""
    name = ctx.unique_name(_PREFIX)[:100]
    subnets = dict(ctx.network().subnets)
    request = {
        "name": name,
        "roleArn": role_arn,
        "accessConfig": {"authenticationMode": "API", "bootstrapClusterCreatorAdminPermissions": bootstrap},
        "tags": dict(_TAG),
    }
    for attempt in range(10):
        request["resourcesVpcConfig"] = {
            "subnetIds": [subnets[z] for z in sorted(subnets)],
            "endpointPublicAccess": True,
            "endpointPrivateAccess": False,
        }
        try:
            creator.create_cluster(**request)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "UnsupportedAvailabilityZoneException":
                valid = set(exc.response.get("validZones") or [])
                subnets = {z: s for z, s in subnets.items() if z in valid}
                assert len(subnets) >= 2, f"fewer than two network zones are valid for a cluster: {sorted(valid)!r}"
                continue
            # A role or grant created moments ago may not have propagated yet.
            if code not in ("InvalidParameterException", "AccessDeniedException") or attempt == 9:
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


def _entries(eks, cluster):
    """Every principal ARN the cluster lists an access entry for."""
    found, token = [], None
    while True:
        page = eks.list_access_entries(clusterName=cluster, **({"nextToken": token} if token else {}))
        found += page["accessEntries"]
        token = page.get("nextToken")
        if not token:
            return found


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


def _assumed(ctx, role_arn, session):
    """Session credentials for the role, retried while its trust is still propagating."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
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
    """In API authentication mode the API server ignores a role mapped only in the aws-auth
    ConfigMap; an access entry carrying the same Kubernetes group then admits it through RBAC.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/grant-k8s-access.html
    """
    iam = ctx.client("iam")
    eks = ctx.client("eks")
    partition = _partition(ctx)

    _, cluster_role = _new_role(
        ctx, iam, "sim2real-apim-c-", {"Service": "eks.amazonaws.com"},
        (f"arn:{partition}:iam::aws:policy/AmazonEKSClusterPolicy",),
    )
    mapped_name, mapped_arn = _new_role(ctx, iam, "sim2real-apim-m-", {"AWS": f"arn:{partition}:iam::{ctx.account}:root"})
    cluster, described = _active_cluster(ctx, eks, cluster_role, eks, bootstrap=True)
    assert described["accessConfig"]["authenticationMode"] == "API", (
        f"the cluster reports authenticationMode {described['accessConfig'].get('authenticationMode')!r}"
    )
    ca_pem = base64.b64decode(described["certificateAuthority"]["data"]).decode("ascii")
    assert ca_pem.startswith("-----BEGIN CERTIFICATE-----"), "certificateAuthority.data is not a PEM certificate"
    endpoint = described["endpoint"]
    assert re.fullmatch(r"https://[^/\s:]+(:[0-9]+)?", endpoint), (
        f"endpoint is not an https URL with a host: {len(endpoint)} chars, scheme {endpoint.split(':')[0]!r}"
    )
    api = {"cluster": cluster, "endpoint": endpoint, "tls": _tls(ctx.http_verify, ca_pem)}

    group = "s2r-readers-" + uuid.uuid4().hex[:8]
    status, body = _kube(ctx, api, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", body={
        "metadata": {"name": group},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "view"},
        "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": group}],
    })
    assert status == 201, f"creating the group's ClusterRoleBinding answered {status}: {body!r}"
    status, body = _kube(ctx, api, "POST", "/api/v1/namespaces/default/configmaps",
                         body={"metadata": {"name": "marker"}, "data": {"group": group}})
    assert status == 201, f"creating the marker configmap answered {status}: {body!r}"

    map_roles = f"- rolearn: {mapped_arn}\n  username: {mapped_name}\n  groups:\n    - {group}\n"
    auth_path = "/api/v1/namespaces/kube-system/configmaps/aws-auth"
    status, current = _kube(ctx, api, "GET", auth_path)
    if status == 404:
        status, body = _kube(ctx, api, "POST", "/api/v1/namespaces/kube-system/configmaps",
                             body={"metadata": {"name": "aws-auth"}, "data": {"mapRoles": map_roles}})
        assert status == 201, f"creating aws-auth answered {status}: {body!r}"
    else:
        assert status == 200, f"reading aws-auth answered {status}: {current!r}"
        current.setdefault("data", {})["mapRoles"] = current["data"].get("mapRoles", "") + map_roles
        status, body = _kube(ctx, api, "PUT", auth_path, body=current)
        assert status == 200, f"updating aws-auth answered {status}: {body!r}"
    status, stored = _kube(ctx, api, "GET", auth_path)
    assert status == 200 and mapped_arn in stored["data"]["mapRoles"], (
        f"aws-auth does not read back the mapping: {status} {stored.get('data')!r}"
    )

    assert mapped_arn not in _entries(eks, cluster), "the aws-auth mapping surfaced as an access entry"
    creds = _assumed(ctx, mapped_arn, "mapped")
    marker = "/api/v1/namespaces/default/configmaps/marker"
    # A deliberate fixed hold, not a measured latency: a server that read aws-auth would admit
    # the role within it, and the access-entry admission that follows bounds propagation.
    answers = []
    stop = time.monotonic() + 30.0
    while time.monotonic() < stop:
        status, body = _kube(ctx, api, "GET", marker, creds=creds)
        answers.append((status, body.get("reason"), body.get("message")))
        time.sleep(2)
    assert set(answers) == {(401, "Unauthorized", "Unauthorized")}, (
        f"the aws-auth-only role was answered {sorted(set(answers))!r}, expected only 401 Unauthorized"
    )

    eks.create_access_entry(
        clusterName=cluster, principalArn=mapped_arn, kubernetesGroups=[group], username=mapped_name, tags=dict(_TAG)
    )
    ctx.on_cleanup(_gone_ok(
        lambda: eks.delete_access_entry(clusterName=cluster, principalArn=mapped_arn), "ResourceNotFoundException"
    ))
    status, body = _until(
        ctx, lambda: _kube(ctx, api, "GET", marker, creds=creds), lambda r: r[0] == 200,
        cap_s=300, every_s=2, what="the access entry's group admitting the role",
    )
    assert body.get("data") == {"group": group}, f"the marker configmap read back as {body.get('data')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
