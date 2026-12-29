"""pod-identity-pod-session-tags-scope-object-keys-per-pod-rejected."""
from __future__ import annotations

import base64
import json
import re
import ssl
import subprocess
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "pod-identity-pod-session-tags-scope-object-keys-per-pod-rejected"
GROUP = "native-protocol"
SERVICES = ["eks-auth"]

_TAG = {"sim2real": "eks-auth-per-pod-keys"}
_AUDIENCE = "pods.eks.amazonaws.com"
# EKS refuses control-plane subnets in these zone ids.
_NO_EKS_ZONE_IDS = frozenset({"use1-az3", "usw1-az2", "usw2-az4", "cac1-az3", "cac1-az4"})
# AWS-published base image, pinned; the pod is never scheduled because the cluster has no nodes.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
# The permissions EKS documents for a cluster IAM role, granted inline.
_CLUSTER_ROLE_ACTIONS = [
    "autoscaling:DescribeAutoScalingGroups", "autoscaling:UpdateAutoScalingGroup",
    "ec2:AttachVolume", "ec2:AuthorizeSecurityGroupIngress", "ec2:CreateRoute",
    "ec2:CreateSecurityGroup", "ec2:CreateTags", "ec2:CreateVolume", "ec2:DeleteRoute",
    "ec2:DeleteSecurityGroup", "ec2:DeleteVolume", "ec2:DescribeInstances",
    "ec2:DescribeRouteTables", "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
    "ec2:DescribeVolumes", "ec2:DescribeVolumesModifications", "ec2:DescribeVpcs",
    "ec2:DescribeDhcpOptions", "ec2:DescribeNetworkInterfaces", "ec2:DescribeAvailabilityZones",
    "ec2:DetachVolume", "ec2:ModifyInstanceAttribute", "ec2:ModifyVolume",
    "ec2:RevokeSecurityGroupIngress", "ec2:DescribeAccountAttributes", "ec2:DescribeAddresses",
    "ec2:DescribeInternetGateways", "ec2:DescribeInstanceTopology",
    "elasticloadbalancing:Describe*", "kms:DescribeKey",
]


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn, desc):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"{desc} was expected to be refused but returned {result!r}")


def _until(read, done, *, budget_s, what):
    """Poll ``read`` until ``done`` holds, backing off from 2 s to 20 s; raise on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        last = read()
        if done(last):
            return last
        left = deadline - time.monotonic()
        if left <= 0:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last={last!r}")
        time.sleep(min(pause, left))
        pause = min(pause * 1.5, 20.0)


def _role(ctx, name, trust, policy):
    iam = ctx.client("iam")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="inline"), "NoSuchEntity"
    ))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), arn
    return arn


def _control_plane_subnets(ctx):
    ec2 = ctx.client("ec2")
    subnets = ec2.describe_subnets(
        Filters=[{"Name": "subnet-id", "Values": ctx.network().subnet_ids}]
    )["Subnets"]
    by_zone = {}
    for sn in sorted(subnets, key=lambda s: s["AvailabilityZone"]):
        if sn["AvailabilityZoneId"] not in _NO_EKS_ZONE_IDS:
            by_zone.setdefault(sn["AvailabilityZone"], sn["SubnetId"])
    assert len(by_zone) >= 2, f"EKS needs two supported zones; the network offers {sorted(by_zone)!r}"
    return [by_zone[z] for z in sorted(by_zone)][:2]


def _cluster_gone(eks, name, budget_s):
    def read():
        try:
            return eks.describe_cluster(name=name)["cluster"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "ABSENT"
            raise

    _until(read, lambda s: s == "ABSENT", budget_s=budget_s, what=f"deletion of cluster {name}")


def _delete_cluster(ctx, eks, name):
    try:
        eks.delete_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    left = ctx.time_left()
    left = 900.0 if left is None else left
    _cluster_gone(eks, name, max(60.0, left - 20))


def _cluster(ctx):
    """A uniquely named cluster with no nodes; returns (name, arn, API URL, CA PEM)."""
    eks = ctx.client("eks")
    role_arn = _role(
        ctx,
        ctx.unique_name("sim2real-ekspp-cl-")[:64],
        {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }]},
        {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": _CLUSTER_ROLE_ACTIONS, "Resource": "*",
        }]},
    )
    name = ctx.unique_name("sim2real-ekspp-")[:100]
    subnets = _control_plane_subnets(ctx)
    for attempt in range(10):
        try:
            eks.create_cluster(
                name=name,
                roleArn=role_arn,
                resourcesVpcConfig={
                    "subnetIds": subnets, "endpointPublicAccess": True,
                    "endpointPrivateAccess": False,
                },
                accessConfig={
                    "authenticationMode": "API",
                    "bootstrapClusterCreatorAdminPermissions": True,
                },
                tags=dict(_TAG),
            )
            break
        except ClientError as exc:
            # A role created moments ago is refused until EKS can see it.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(lambda: _delete_cluster(ctx, eks, name))
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    desc = _until(
        lambda: eks.describe_cluster(name=name)["cluster"],
        lambda c: c["status"] in ("ACTIVE", "FAILED"),
        budget_s=max(60.0, left - 400),
        what=f"cluster {name} reaching ACTIVE",
    )
    assert desc["status"] == "ACTIVE", f"cluster {name} ended {desc['status']!r}, expected ACTIVE"
    arn = desc["arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:eks:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(name)}", arn
    ), f"cluster ARN has an unexpected form: {arn!r}"
    ca_pem = base64.b64decode(desc["certificateAuthority"]["data"]).decode()
    return name, arn, ctx.endpoint_url(desc["endpoint"]), ca_pem


def _bearer(ctx, cluster):
    """The Kubernetes bearer token a customer gets from ``aws eks get-token``."""
    out = subprocess.run(
        ["aws", "eks", "get-token", "--cluster-name", cluster, "--region", ctx.region,
         "--output", "json"],
        env=ctx.subprocess_env(), capture_output=True, text=True, timeout=60,
    )
    assert out.returncode == 0, f"aws eks get-token failed: {out.stderr[-300:]!r}"
    return json.loads(out.stdout)["status"]["token"]


def _kube(ctx, api, ca_pem, cluster, method, path, body=None):
    """One Kubernetes API call; a fresh endpoint's DNS and access entry get a bounded settle."""
    tls = ssl.create_default_context(cadata=ca_pem)
    data = None if body is None else json.dumps(body).encode()
    for attempt in range(10):
        req = urllib.request.Request(api + path, data=data, method=method)
        req.add_header("Authorization", "Bearer " + _bearer(ctx, cluster))
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, context=tls, timeout=30) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            # 401 while the creator's access entry reaches the API server.
            if exc.code != 401 or attempt == 9:
                return exc.code, json.loads(exc.read() or b"{}")
        except urllib.error.URLError:
            if attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"{method} {path} never answered")


def _kube_create(ctx, api, ca_pem, cluster, path, body):
    status, doc = _kube(ctx, api, ca_pem, cluster, "POST", path, body)
    assert status == 201, f"POST {path} answered {status}: {str(doc)[:300]!r}"
    return doc


def _kube_delete(ctx, api, ca_pem, cluster, path):
    status, doc = _kube(ctx, api, ca_pem, cluster, "DELETE", path)
    assert status in (200, 202), f"DELETE {path} answered {status}: {str(doc)[:300]!r}"


def _pod_token(ctx, api, ca_pem, cluster, ns, sa, pod):
    """A projected ServiceAccount token for the pods audience, bound to ``pod``."""
    created = _kube_create(ctx, api, ca_pem, cluster, f"/api/v1/namespaces/{ns}/pods", {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": pod},
        "spec": {"serviceAccountName": sa,
                 "containers": [{"name": "main", "image": _IMAGE}]},
    })
    uid = created["metadata"]["uid"]
    assert re.fullmatch(r"[0-9a-f-]{36}", uid), f"pod uid has an unexpected form: {uid!r}"
    req = _kube_create(
        ctx, api, ca_pem, cluster, f"/api/v1/namespaces/{ns}/serviceaccounts/{sa}/token",
        {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
         "spec": {"audiences": [_AUDIENCE], "expirationSeconds": 3600,
                  "boundObjectRef": {"apiVersion": "v1", "kind": "Pod", "name": pod, "uid": uid}}},
    )
    token = req["status"]["token"]
    assert token.count(".") == 2, f"TokenRequest returned no JWT: {token[:40]!r}"
    return uid, token


def _exchange(ctx, cluster, token):
    """AssumeRoleForPodIdentity, retried while a new association or role trust propagates."""
    auth = ctx.client("eks-auth")
    for attempt in range(10):
        try:
            return auth.assume_role_for_pod_identity(clusterName=cluster, token=token)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("ResourceNotFoundException", "AccessDeniedException") or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _s3_with(ctx, creds):
    return ctx.client("s3", creds={
        "aws_access_key_id": creds["accessKeyId"],
        "aws_secret_access_key": creds["secretAccessKey"],
        "aws_session_token": creds["sessionToken"],
    })


def _read(s3, bucket, key):
    return s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Pod Identity tags each session with its pod's name and uid and the cluster's name and ARN:
    one role keyed on those tags lets each of two pods of one service account read only its own
    object, and refuses the other pod's.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/pod-id-abac.html
    """
    require_tools("aws")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ekspp-").lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # S3 refuses a us-east-1 LocationConstraint
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
        {"Key": k, "Value": v} for k, v in _TAG.items()
    ]})

    cluster, cluster_arn, api, ca_pem = _cluster(ctx)
    partition = cluster_arn.split(":")[1]
    ns = ctx.unique_name("sim2real-ns-").lower()[:63]
    sa = "reader"
    pods = ("pod-one", "pod-two")

    own_key = (
        "${aws:PrincipalTag/eks-cluster-name}/${aws:PrincipalTag/kubernetes-namespace}/"
        "${aws:PrincipalTag/kubernetes-service-account}/${aws:PrincipalTag/kubernetes-pod-name}/"
        "${aws:PrincipalTag/kubernetes-pod-uid}/*"
    )
    pod_role_name = ctx.unique_name("sim2real-ekspp-pod-")[:64]
    pod_role = _role(
        ctx,
        pod_role_name,
        {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": _AUDIENCE},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
        }]},
        {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:GetObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/{own_key}",
            "Condition": {"StringEquals": {"aws:PrincipalTag/eks-cluster-arn": cluster_arn}},
        }]},
    )

    eks = ctx.client("eks")
    assoc = eks.create_pod_identity_association(
        clusterName=cluster, namespace=ns, serviceAccount=sa, roleArn=pod_role, tags=dict(_TAG),
    )["association"]
    ctx.on_cleanup(_teardown(
        lambda a=assoc["associationId"]: eks.delete_pod_identity_association(
            clusterName=cluster, associationId=a),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"a-[0-9a-z]+", assoc["associationId"]), (
        f"associationId has an unexpected form: {assoc['associationId']!r}"
    )

    _kube_create(ctx, api, ca_pem, cluster, "/api/v1/namespaces",
                 {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}})
    ctx.on_cleanup(lambda: _kube_delete(ctx, api, ca_pem, cluster, f"/api/v1/namespaces/{ns}"))
    _kube_create(ctx, api, ca_pem, cluster, f"/api/v1/namespaces/{ns}/serviceaccounts",
                 {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": sa}})

    keys, sessions = {}, {}
    for pod in pods:
        uid, token = _pod_token(ctx, api, ca_pem, cluster, ns, sa, pod)
        keys[pod] = f"{cluster}/{ns}/{sa}/{pod}/{uid}/note.txt"
        s3.put_object(Bucket=bucket, Key=keys[pod], Body=f"for {pod}".encode())
        ctx.on_cleanup(_teardown(
            lambda k=keys[pod]: s3.delete_object(Bucket=bucket, Key=k), "NoSuchKey"
        ))
        resp = _exchange(ctx, cluster, token)
        assert resp["subject"] == {"namespace": ns, "serviceAccount": sa}, resp["subject"]
        assert resp["podIdentityAssociation"]["associationId"] == assoc["associationId"], (
            f"exchange named association {resp['podIdentityAssociation']!r}"
        )
        who = resp["assumedRoleUser"]["arn"]
        assert re.fullmatch(
            rf"arn:{partition}:sts::{ctx.account}:assumed-role/{re.escape(pod_role_name)}/eks-[^/]+",
            who,
        ), f"pod session identity has an unexpected form: {who!r}"
        sessions[pod] = (who, _s3_with(ctx, resp["credentials"]))

    for pod in pods:
        other = pods[1] if pod == pods[0] else pods[0]
        caller, pod_s3 = sessions[pod]
        body = _until(
            lambda c=pod_s3, k=keys[pod]: _attempt_read(c, bucket, k),
            lambda got: not isinstance(got, tuple),
            budget_s=120,
            what=f"{pod} reading its own object",
        )
        assert body == f"for {pod}", f"{pod} read {body!r} from its own key, expected 'for {pod}'"
        got = _refusal(lambda c=pod_s3, k=keys[other]: _read(c, bucket, k),
                       f"{pod} reading {other}'s object")
        assert got == (
            "AccessDenied",
            f"User: {caller} is not authorized to perform: s3:GetObject on resource: "
            f"\"arn:{partition}:s3:::{bucket}/{keys[other]}\" because no identity-based policy "
            "allows the s3:GetObject action",
        ), f"{pod} reading {other}'s object was refused with {got!r}"

    # The owner still reads both objects, so each refusal was the pod session's tags alone.
    for pod in pods:
        assert _read(s3, bucket, keys[pod]) == f"for {pod}", f"object of {pod} changed"


def _attempt_read(s3, bucket, key):
    """The object's body, or (code, message) while the session's grant is not yet visible."""
    try:
        return _read(s3, bucket, key)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AccessDenied":
            raise
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
