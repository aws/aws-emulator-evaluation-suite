"""delete-certificate-authority-repeated-token-returns-the-first-update."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-certificate-authority-repeated-token-returns-the-first-update"
GROUP = "rotation"
SERVICES = ["eks"]

_CA_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_UPDATE_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_ROLE_ARN = re.compile(r"arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@-]+")

def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s):
    """A monotonic deadline ``cap_s`` away, never past what the runner has left for the check."""
    left = ctx.time_left()
    span = cap_s if left is None else max(30.0, min(cap_s, left - 60.0))
    return time.monotonic() + span


def _role(ctx, iam, prefix, principal):
    """A new role the given service principal may assume, deleted at the end."""
    name = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": principal},
                "Action": ["sts:AssumeRole", "sts:TagSession"],
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert _ROLE_ARN.fullmatch(arn), f"CreateRole returned a role ARN of unexpected shape: {arn!r}"
    return name, arn


def _cluster_role(ctx, iam):
    """The cluster service role, carrying the service's canonical cluster policy."""
    name, arn = _role(ctx, iam, "sim2real-eksctl-", "eks.amazonaws.com")
    policy = f"arn:{arn.split(':')[1]}:iam::aws:policy/AmazonEKSClusterPolicy"
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(
        _teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy), "NoSuchEntity")
    )
    return arn


def _delete_cluster(ctx, eks, name):
    """Delete the cluster and wait until a read no longer finds it."""
    end = _deadline(ctx, 1500)
    delay = 1.0
    for attempt in range(10):
        try:
            eks.delete_cluster(name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
            # an update still running on the cluster holds the delete until it ends
            time.sleep(min(5 * 2**attempt, 60))
    while True:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"cluster {name} still exists after its delete deadline")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _active_cluster(ctx, eks, iam):
    """A new cluster in two zones of the run's network, with API access entries, once ACTIVE."""
    role_arn = _cluster_role(ctx, iam)
    net = ctx.network()
    zones = list(net.availability_zones)
    name = ctx.unique_name("sim2real-eks-")
    for attempt in range(10):
        try:
            eks.create_cluster(
                name=name,
                roleArn=role_arn,
                resourcesVpcConfig={"subnetIds": [net.subnets[z] for z in zones[:2]]},
                accessConfig={"authenticationMode": "API"},
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "UnsupportedAvailabilityZoneException" and attempt < 9:
                valid = set(exc.response.get("validZones") or [])
                zones = [z for z in zones if z in valid]
                assert len(zones) >= 2, f"fewer than two network zones are valid for a cluster: {valid!r}"
            elif code == "InvalidParameterException" and attempt < 9:
                # a role made moments ago is not yet assumable by the service; IAM offers no signal
                time.sleep(min(2**attempt, 20))
            else:
                raise
    ctx.on_cleanup(lambda: _delete_cluster(ctx, eks, name))
    end = _deadline(ctx, 1500)
    delay = 1.0
    while True:
        status = eks.describe_cluster(name=name)["cluster"]["status"]
        if status == "ACTIVE":
            return name
        if status == "FAILED":
            raise AssertionError(f"cluster {name} reached FAILED instead of ACTIVE")
        if time.monotonic() > end:
            raise AssertionError(f"cluster {name} was still {status!r} at its deadline")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _wait_update(ctx, eks, cluster, update_id):
    """Poll an update until it reaches a terminal status, and return that status."""
    end = _deadline(ctx, 1200)
    delay = 1.0
    while True:
        status = eks.describe_update(name=cluster, updateId=update_id)["update"]["status"]
        if status in ("Successful", "Failed", "Cancelled"):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"update {update_id} was still {status!r} at its deadline")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _wait_distributed(ctx, eks, cluster, ca_id):
    """Poll the certificate authority until its distribution reaches COMPLETE."""
    end = _deadline(ctx, 1200)
    delay = 1.0
    while True:
        ca = eks.describe_certificate_authority(clusterName=cluster, certificateAuthorityId=ca_id)
        status = ca["certificateAuthority"]["distributionStatus"]
        if status == "COMPLETE":
            return
        if status == "FAILED":
            raise AssertionError(f"distribution of the successor CA ended FAILED: {ca!r}")
        if time.monotonic() > end:
            raise AssertionError(f"distribution of the successor CA was still {status!r} at its deadline")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _ca_ids(eks, cluster):
    pages = eks.get_paginator("list_certificate_authorities").paginate(clusterName=cluster)
    return [ca["id"] for page in pages for ca in page["certificateAuthorities"]]


def _update_ids(eks, cluster):
    pages = eks.get_paginator("list_updates").paginate(name=cluster)
    return [u for page in pages for u in page["updateIds"]]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _expect_refusal(got, want):
    """Assert a (code, message) refusal, its run-specific ids already masked, equals the template."""
    assert got == want, f"the refusal was {got!r}, expected {want!r}"


@tags(
    "axis:happy-path",
    "cap:c1",
    "cap:c4",
    "concern:representation",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "plane:control",
)
def run(ctx) -> None:
    """DeleteCertificateAuthority repeated with the same client token returns the first call's update
    and starts no second one: the successor CA is removed once, and a new token then finds nothing.
    """
    eks = ctx.client("eks")
    iam = ctx.client("iam")
    cluster = _active_cluster(ctx, eks, iam)
    original = _ca_ids(eks, cluster)
    assert len(original) == 1, f"a new cluster should list one certificate authority, got {original!r}"

    created = eks.create_certificate_authority(clusterName=cluster, clientRequestToken=str(uuid.uuid4()))
    ca_id = created["certificateAuthority"]["id"]
    append_update = created["update"]["id"]
    ctx.on_cleanup(
        _teardown(
            lambda: eks.delete_certificate_authority(clusterName=cluster, certificateAuthorityId=ca_id),
            "ResourceNotFoundException",
        )
    )
    assert _CA_ID.fullmatch(ca_id), f"CreateCertificateAuthority returned an id of unexpected shape: {ca_id!r}"
    assert _UPDATE_ID.fullmatch(append_update), f"the append update id has an unexpected shape: {append_update!r}"
    assert _wait_update(ctx, eks, cluster, append_update) == "Successful", "appending the successor CA failed"
    _wait_distributed(ctx, eks, cluster, ca_id)

    token = str(uuid.uuid4())
    first = eks.delete_certificate_authority(
        clusterName=cluster, certificateAuthorityId=ca_id, clientRequestToken=token
    )
    second = eks.delete_certificate_authority(
        clusterName=cluster, certificateAuthorityId=ca_id, clientRequestToken=token
    )
    delete_update = first["update"]["id"]
    assert _UPDATE_ID.fullmatch(delete_update), f"the delete update id has an unexpected shape: {delete_update!r}"
    assert first["certificateAuthority"]["id"] == ca_id, f"the delete answered for {first['certificateAuthority']!r}"
    assert second["update"]["id"] == delete_update, (
        f"the repeated delete returned update {second['update']['id']!r}, not the first call's {delete_update!r}"
    )
    assert second["certificateAuthority"]["id"] == ca_id, (
        f"the repeated delete answered for {second['certificateAuthority']!r}"
    )
    assert second["update"]["type"] == first["update"]["type"], (
        f"update types differ: {first['update']['type']!r} then {second['update']['type']!r}"
    )

    assert _wait_update(ctx, eks, cluster, delete_update) == "Successful", "the successor CA delete failed"
    remaining = _ca_ids(eks, cluster)
    assert remaining == original, f"after the delete the cluster lists {remaining!r}, expected {original!r}"
    started = set(_update_ids(eks, cluster)) - {append_update}
    assert started == {delete_update}, (
        f"the two deletes started updates {sorted(started)!r}; only {delete_update!r} was expected"
    )

    missing = _refusal(
        lambda: eks.delete_certificate_authority(
            clusterName=cluster, certificateAuthorityId=ca_id, clientRequestToken=str(uuid.uuid4())
        )
    )
    code, message = missing
    masked = (code, message.replace(ca_id, "<ca-id>").replace(cluster, "<cluster>"))
    _expect_refusal(
        masked,
        ("ResourceNotFoundException", "Certificate authority <ca-id> not found for cluster <cluster>"),
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
