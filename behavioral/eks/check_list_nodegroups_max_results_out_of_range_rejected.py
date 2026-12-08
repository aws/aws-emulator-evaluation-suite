"""list-nodegroups-max-results-out-of-range-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-nodegroups-max-results-out-of-range-rejected"
GROUP = "limits"
SERVICES = ["eks"]

_RANGE_MESSAGE = "maxResults needs to be between 1 and 100"


def _refusal(fn):
    """(Code, Message) of the ClientError ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _seconds(ctx, fallback):
    """The wait budget: what the runner has left less a cleanup margin, else ``fallback``."""
    left = ctx.time_left()
    if left is None:
        return fallback
    return max(30.0, left - 60.0)


def _drop_role(iam, name):
    """Delete a role after removing its inline and attached policies."""
    try:
        for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=pol)
        for pol in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=name, PolicyArn=pol["PolicyArn"])
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _new_role(ctx, iam, prefix, service):
    """A role only ``service`` may assume, tagged and torn down with the check; returns (name, arn)."""
    name = ctx.unique_name(prefix)[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "eks"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _drop_role(iam, n))
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::\d{12}:role/" + re.escape(name), arn), arn
    return name, arn


def _remove_cluster(eks, name, budget_s=1500.0):
    """Delete the cluster once no operation holds it, then wait until it reads as not found."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        try:
            eks.delete_cluster(name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 120.0)
    pause = 2.0
    while True:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {name} still present {budget_s:.0f}s after DeleteCluster")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _live_cluster(ctx, eks, role_arn, prefix):
    """Create an API-authenticated cluster in two zones EKS accepts, wait for ACTIVE, return it."""
    net = ctx.network()
    zones = list(net.availability_zones)
    name = ctx.unique_name(prefix)[:100]
    request = {
        "name": name,
        "roleArn": role_arn,
        "accessConfig": {
            "authenticationMode": "API",
            "bootstrapClusterCreatorAdminPermissions": False,
        },
        "tags": {"sim2real": "eks"},
    }
    pause = 2.0
    created = None
    for _ in range(10):
        request["resourcesVpcConfig"] = {
            "subnetIds": [net.subnets[z] for z in zones[:2]],
            "endpointPublicAccess": True,
            "endpointPrivateAccess": False,
        }
        try:
            created = eks.create_cluster(**request)["cluster"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "UnsupportedAvailabilityZoneException":
                # The refusal names the zones that can host the control plane.
                valid = exc.response.get("validZones") or []
                zones = [z for z in zones if z in valid]
                assert len(zones) >= 2, f"fewer than two usable zones: {valid!r}"
                continue
            # A role created moments ago is refused until IAM propagates it.
            if err["Code"] != "InvalidParameterException" or "role" not in err.get("Message", ""):
                raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
    assert created is not None, f"CreateCluster for {name} never accepted the new role"
    ctx.on_cleanup(lambda n=name: _remove_cluster(eks, n))
    assert re.fullmatch(
        r"arn:aws[a-z-]*:eks:[a-z0-9-]+:\d{12}:cluster/" + re.escape(name), created["arn"]
    ), created["arn"]
    deadline = time.monotonic() + _seconds(ctx, 1500.0)
    pause = 2.0
    while True:
        cluster = eks.describe_cluster(name=name)["cluster"]
        if cluster["status"] in ("ACTIVE", "FAILED"):
            break
        assert time.monotonic() < deadline, f"cluster {name} not ACTIVE in time: {cluster['status']!r}"
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    assert cluster["status"] == "ACTIVE", f"cluster {name} ended {cluster['status']!r}"
    return cluster


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "plane:control",
)
def run(ctx) -> None:
    """ListNodegroups on a live cluster with no node groups answers an empty list at maxResults 1
    and 100, and refuses 0 and 101 with InvalidParameterException, leaving the cluster ACTIVE.
    """
    iam = ctx.client("iam")
    eks = ctx.client("eks")
    raw = ctx.client("eks", config=Config(parameter_validation=False))
    role, role_arn = _new_role(ctx, iam, "sim2real-behav-eksng-", "eks.amazonaws.com")
    iam.attach_role_policy(
        RoleName=role, PolicyArn="arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
    )
    name = _live_cluster(ctx, eks, role_arn, "sim2real-behav-eksng-")["name"]

    for size in (1, 100):
        page = eks.list_nodegroups(clusterName=name, maxResults=size)
        assert page["nodegroups"] == [], f"maxResults={size} listed {page['nodegroups']!r}"
        assert not page.get("nextToken"), f"maxResults={size} returned a token on an empty list"

    for size in (0, 101):
        code, message = _refusal(lambda s=size: raw.list_nodegroups(clusterName=name, maxResults=s))
        assert code == "InvalidParameterException", f"maxResults={size}: {code!r} {message!r}"
        assert message == _RANGE_MESSAGE, f"maxResults={size}: message {message!r}"

    after = eks.describe_cluster(name=name)["cluster"]
    assert after["status"] == "ACTIVE", f"cluster status after refusals: {after['status']!r}"
    listed = eks.list_nodegroups(clusterName=name, maxResults=100)["nodegroups"]
    assert listed == [], f"node groups after refusals: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
