"""list-access-entries-unissued-next-token-rejected-beside-issued-pages."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-access-entries-unissued-next-token-rejected-beside-issued-pages"
GROUP = "access-entries"
SERVICES = ["eks"]
_PREFIX = "sim2real-eks-aepg-"

# Zone ids EKS refuses for cluster subnets (EKS User Guide, network requirements).
_NO_EKS_ZONE_IDS = frozenset({"use1-az3", "usw1-az2", "cac1-az3"})


def _until(ctx, cap_s: float) -> float:
    """A monotonic deadline cap_s away, or sooner when the runner has less time left."""
    left = ctx.time_left()
    span = cap_s if left is None else max(0.0, min(cap_s, left - 45.0))
    return time.monotonic() + span


def _gone(undo, *codes: str):
    """A cleanup running undo(); only the named not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _role(ctx, iam, prefix: str, service: str, managed: tuple[str, ...] = ()) -> tuple[str, str]:
    """A tagged role trusted by ``service``, deleted (after detaching) at cleanup."""
    name = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop() -> None:
        for pol in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=name, PolicyArn=pol["PolicyArn"])
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_gone(drop, "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected shape for role {name!r}"
    )
    partition = arn.split(":")[1]
    for policy in managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=f"arn:{partition}:iam::aws:policy/{policy}")
    return name, arn


def _two_subnets(ctx, ec2) -> list[str]:
    """Two shared-network subnets in distinct zones EKS accepts."""
    net = ctx.network()
    zones = ec2.describe_availability_zones(ZoneNames=list(net.availability_zones))["AvailabilityZones"]
    zone_id = {z["ZoneName"]: z["ZoneId"] for z in zones}
    picked = [net.subnets[z] for z in net.availability_zones if zone_id.get(z, "") not in _NO_EKS_ZONE_IDS]
    assert len(picked) >= 2, f"need subnets in two EKS-supported zones, found {len(picked)}: {zone_id!r}"
    return picked[:2]


def _delete_cluster(ctx, eks, name: str) -> None:
    """Delete cluster ``name`` once it has left CREATING, then wait until it is gone."""
    deadline = _until(ctx, 1700.0)
    pause = 2.0
    while True:
        try:
            status = eks.describe_cluster(name=name)["cluster"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("CREATING", "UPDATING"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {name} still {status!r}; it was not deleted")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    if status != "DELETING":
        _gone(lambda: eks.delete_cluster(name=name), "ResourceNotFoundException")()
    pause = 2.0
    while True:
        try:
            status = eks.describe_cluster(name=name)["cluster"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {name} still {status!r} after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _active_cluster(ctx, eks, ec2, role_arn: str) -> str:
    """Create an API-authenticated cluster, register its delete, and wait until it is ACTIVE."""
    name = ctx.unique_name(_PREFIX)
    body = {
        "name": name,
        "roleArn": role_arn,
        "resourcesVpcConfig": {
            "subnetIds": _two_subnets(ctx, ec2),
            "endpointPublicAccess": True,
            "endpointPrivateAccess": False,
        },
        "accessConfig": {"authenticationMode": "API", "bootstrapClusterCreatorAdminPermissions": False},
        "tags": {"sim2real": CHECK},
    }
    pause = 2.0
    for attempt in range(10):
        try:
            eks.create_cluster(**body)
            break
        except ClientError as exc:
            # A role created moments ago may not yet be assumable by EKS.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    ctx.on_cleanup(lambda n=name: _delete_cluster(ctx, eks, n))
    deadline = _until(ctx, 1500.0)
    pause = 2.0
    while True:
        status = eks.describe_cluster(name=name)["cluster"]["status"]
        if status == "ACTIVE":
            return name
        if status == "FAILED":
            raise AssertionError(f"cluster {name} reached FAILED instead of ACTIVE")
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {name} still {status!r}, not ACTIVE, when time ran out")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)



def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _unpaged(ctx, eks, cluster: str, expected: set[str]) -> list[str]:
    """One unpaged ListAccessEntries, polled until every principal the check added is listed."""
    deadline = _until(ctx, 60.0)
    pause = 1.0
    while True:
        page = eks.list_access_entries(clusterName=cluster, maxResults=100)
        assert "nextToken" not in page, "an unpaged list of a few entries still returned a nextToken"
        listed = page["accessEntries"]
        if expected <= set(listed):
            return listed
        if time.monotonic() > deadline:
            raise AssertionError(f"ListAccessEntries lists {len(expected - set(listed))} added principal(s) late")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _walk(eks, cluster: str) -> tuple[list[list[str]], list[str]]:
    """Every page of ListAccessEntries at maxResults=1, and the nextToken values it issued."""
    pages: list[list[str]] = []
    issued: list[str] = []
    token = None
    for _ in range(20):
        kwargs = {"clusterName": cluster, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = eks.list_access_entries(**kwargs)
        pages.append(page["accessEntries"])
        token = page.get("nextToken")
        if not token:
            return pages, issued
        issued.append(token)
    raise AssertionError("ListAccessEntries at maxResults=1 still issued a nextToken after 20 pages")


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
)
def run(ctx) -> None:
    """ListAccessEntries pages of one entry concatenate to the unpaged list with no entry twice,
    while a nextToken the service never issued is refused and leaves the listing unchanged.

    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_ListAccessEntries.html
    """
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    eks = ctx.client("eks")

    principals = [_role(ctx, iam, _PREFIX + f"p{i}-", "ec2.amazonaws.com")[1] for i in range(3)]
    _, cluster_role = _role(ctx, iam, _PREFIX + "c-", "eks.amazonaws.com", ("AmazonEKSClusterPolicy",))
    cluster = _active_cluster(ctx, eks, ec2, cluster_role)

    for principal in principals:
        eks.create_access_entry(clusterName=cluster, principalArn=principal, tags={"sim2real": CHECK})
        ctx.on_cleanup(
            _gone(
                lambda p=principal: eks.delete_access_entry(clusterName=cluster, principalArn=p),
                "ResourceNotFoundException",
            )
        )

    unpaged = _unpaged(ctx, eks, cluster, set(principals))
    pages, issued = _walk(eks, cluster)
    oversized = [len(p) for p in pages if len(p) > 1]
    assert not oversized, f"maxResults=1 pages held {oversized!r} entries"
    walked = [arn for page in pages for arn in page]
    assert len(walked) == len(set(walked)), (
        f"the paged walk returned {len(walked) - len(set(walked))} entry(ies) twice"
    )
    assert sorted(walked) == sorted(unpaged), (
        f"the paged walk returned {len(walked)} entries and the unpaged list {len(unpaged)}; "
        f"{len(set(walked) ^ set(unpaged))} differ"
    )
    assert issued, "a walk over three or more entries at maxResults=1 issued no nextToken"

    refused = _refusal(
        lambda: eks.list_access_entries(clusterName=cluster, maxResults=1, nextToken=_PREFIX + "never-issued")
    )
    assert refused == ("InvalidParameterException", "The specified nextToken is invalid: unrecognized format."), (
        f"an unissued nextToken was answered {refused!r}"
    )

    after = _unpaged(ctx, eks, cluster, set(principals))
    assert sorted(after) == sorted(unpaged), (
        f"the unpaged list changed across the refused call: {len(unpaged)} entries before, {len(after)} after"
    )
    resumed = eks.list_access_entries(clusterName=cluster, maxResults=1, nextToken=issued[0])
    assert resumed["accessEntries"] == pages[1], (
        f"resuming with the first issued nextToken returned {resumed['accessEntries']!r}, "
        f"not the second page {pages[1]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
