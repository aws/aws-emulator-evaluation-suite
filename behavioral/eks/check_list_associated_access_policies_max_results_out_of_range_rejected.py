"""list-associated-access-policies-max-results-out-of-range-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-associated-access-policies-max-results-out-of-range-rejected"
GROUP = "limits"
SERVICES = ["eks"]


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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


def _policy_arns(eks, wanted):
    """The ARNs of the named AWS cluster access policies, read from ListAccessPolicies."""
    found = {}
    for page in eks.get_paginator("list_access_policies").paginate():
        for pol in page["accessPolicies"]:
            if pol["name"] in wanted:
                assert re.fullmatch(
                    r"arn:aws[a-z-]*:eks::aws:cluster-access-policy/" + re.escape(pol["name"]),
                    pol["arn"],
                ), f"access policy {pol['name']} has ARN {pol['arn']!r}"
                found[pol["name"]] = pol["arn"]
    assert set(found) == set(wanted), f"access policies listed: {sorted(found)!r}"
    return [found[n] for n in wanted]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "plane:control",
)
def run(ctx) -> None:
    """ListAssociatedAccessPolicies pages two associations at maxResults 1, lists both at 100, and
    refuses 0 and 101 with InvalidParameterException while the associations stay as they were.
    """
    iam = ctx.client("iam")
    eks = ctx.client("eks")
    raw = ctx.client("eks", config=Config(parameter_validation=False))
    role, role_arn = _new_role(ctx, iam, "sim2real-behav-eksap-", "eks.amazonaws.com")
    iam.attach_role_policy(
        RoleName=role, PolicyArn="arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
    )
    _, principal = _new_role(ctx, iam, "sim2real-behav-eksap-user-", "ec2.amazonaws.com")
    name = _live_cluster(ctx, eks, role_arn, "sim2real-behav-eksap-")["name"]

    eks.create_access_entry(clusterName=name, principalArn=principal, tags={"sim2real": "eks"})
    ctx.on_cleanup(
        _teardown(
            lambda: eks.delete_access_entry(clusterName=name, principalArn=principal),
            "ResourceNotFoundException",
        )
    )
    view, edit = _policy_arns(eks, ["AmazonEKSViewPolicy", "AmazonEKSEditPolicy"])
    eks.associate_access_policy(
        clusterName=name, principalArn=principal, policyArn=view, accessScope={"type": "cluster"}
    )
    eks.associate_access_policy(
        clusterName=name,
        principalArn=principal,
        policyArn=edit,
        accessScope={"type": "namespace", "namespaces": ["sim2real-apps"]},
    )

    first = eks.list_associated_access_policies(
        clusterName=name, principalArn=principal, maxResults=1
    )
    assert len(first["associatedAccessPolicies"]) == 1, f"page one: {first!r}"
    assert first.get("nextToken"), f"page one of two carried no nextToken: {first!r}"
    second = eks.list_associated_access_policies(
        clusterName=name, principalArn=principal, maxResults=1, nextToken=first["nextToken"]
    )
    paged = [p["policyArn"] for p in first["associatedAccessPolicies"]]
    paged += [p["policyArn"] for p in second["associatedAccessPolicies"]]
    assert sorted(paged) == sorted([view, edit]), f"two pages of one listed {paged!r}"

    whole = eks.list_associated_access_policies(
        clusterName=name, principalArn=principal, maxResults=100
    )
    listed = sorted(p["policyArn"] for p in whole["associatedAccessPolicies"])
    assert listed == sorted([view, edit]), f"maxResults=100 listed {listed!r}"
    assert not whole.get("nextToken"), f"maxResults=100 left a token: {whole!r}"

    for size in (0, 101):
        code, message = _refusal(
            lambda s=size: raw.list_associated_access_policies(
                clusterName=name, principalArn=principal, maxResults=s
            )
        )
        assert code == "InvalidParameterException", f"maxResults={size}: {code!r} {message!r}"
        assert message == "maxResults must be a number between 1 and 100.", (
            f"maxResults={size}: message {message!r}"
        )

    again = eks.list_associated_access_policies(clusterName=name, principalArn=principal)
    kept = sorted(p["policyArn"] for p in again["associatedAccessPolicies"])
    assert kept == sorted([view, edit]), f"associations after refusals: {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
