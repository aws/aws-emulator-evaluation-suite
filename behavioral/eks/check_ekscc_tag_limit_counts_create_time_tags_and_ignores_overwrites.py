"""ekscc-tag-limit-counts-create-time-tags-and-ignores-overwrites."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ekscc-tag-limit-counts-create-time-tags-and-ignores-overwrites"
GROUP = "variation-tag-timing"
SERVICES = ["eks"]

#: The fixed per-resource limit on user tags in the EKS TagMap shape.
_MAX_TAGS = 50


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """EKS's 50-tag limit applies to the cluster's resulting set: a TagResource adding one key more than
    the create-time tags leave room for is refused and changes nothing; overwrites do not count.
    """
    eks = ctx.client("eks")
    name = ctx.unique_name("sim2real-ekscc-tl-")
    at_create = {f"c{i:02d}": "create" for i in range(30)}
    at_create["sim2real"] = CHECK
    created = _cluster(ctx, eks, name, _role(ctx), _subnets(ctx), tags=at_create)
    arn = created["arn"]
    assert created.get("tags") == at_create, f"CreateCluster echoed tags {created.get('tags')!r}"

    def current() -> dict:
        return eks.list_tags_for_resource(resourceArn=arn)["tags"]

    room = _MAX_TAGS - len(at_create)
    over = {f"n{i:02d}": "later" for i in range(room + 1)}
    got = _error(lambda: eks.tag_resource(resourceArn=arn, tags=over))
    assert got == ("BadRequestException",
                   f"The resultant tag set must not have more than {_MAX_TAGS} user tags."), (
        f"adding {len(over)} keys to {len(at_create)} create-time tags returned {got!r}"
    )
    assert current() == at_create, f"the refused TagResource changed the tags: {current()!r}"

    # Overwrites of existing keys plus exactly the remaining room: the result is exactly 50.
    fill = {f"n{i:02d}": "later" for i in range(room)}
    rewrite = {f"c{i:02d}": "rewritten" for i in range(5)}
    eks.tag_resource(resourceArn=arn, tags={**fill, **rewrite})
    want = {**at_create, **fill, **rewrite}
    assert len(want) == _MAX_TAGS, len(want)
    assert current() == want, f"ListTagsForResource reports {current()!r}; expected {want!r}"

    eks.untag_resource(resourceArn=arn, tagKeys=["c29"])
    eks.tag_resource(resourceArn=arn, tags={"after-untag": "fits"})
    want = {k: v for k, v in want.items() if k != "c29"} | {"after-untag": "fits"}
    described = eks.describe_cluster(name=name)["cluster"]["tags"]
    assert described == want, f"DescribeCluster reports tags {described!r}; expected {want!r}"


_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_K8S_VERSION = "1.33"
_GONE_DEADLINE_S = 900
#: Zone IDs EKS documents as lacking control-plane capacity (UnsupportedAvailabilityZone).
_NO_EKS_AZS = {"use1-az3", "usw1-az2", "usw2-az4", "cac1-az3", "cac1-az4"}


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal fn() raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS refuses it")


def _role(ctx) -> str:
    """A cluster service role of our own, trusted by EKS and holding the cluster policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ekscc-role-")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
        "Action": "sts:AssumeRole"}]})
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY), "NoSuchEntity"))
    return arn


def _subnets(ctx) -> list[str]:
    """Two subnets of the run's shared network, in distinct AZs that host EKS control planes."""
    by_az = ctx.network().subnets
    ec2 = ctx.client("ec2")
    zone_ids = {
        z["ZoneName"]: z["ZoneId"]
        for z in ec2.describe_availability_zones(ZoneNames=list(by_az))["AvailabilityZones"]
    }
    subnets = [by_az[az] for az in sorted(by_az) if zone_ids[az] not in _NO_EKS_AZS]
    assert len(subnets) >= 2, f"the shared network has {len(subnets)} EKS-capable AZs; EKS needs two"
    return subnets[:2]


def _cluster(ctx, eks, name: str, role_arn: str, subnets: list[str], **extra) -> dict:
    """create_cluster with its teardown registered first; retries only the new role's propagation."""
    ctx.on_cleanup(lambda: _drop_cluster(eks, name))
    deadline = time.monotonic() + 120
    while True:
        try:
            return eks.create_cluster(name=name, version=_K8S_VERSION, roleArn=role_arn,
                                      resourcesVpcConfig={"subnetIds": subnets}, **extra)["cluster"]
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if (exc.response["Error"]["Code"] != "InvalidParameterException"
                    or "role" not in msg.lower() or time.monotonic() > deadline):
                raise
            time.sleep(5)


def _drop_cluster(eks, name: str) -> None:
    """Delete the cluster (accepted while CREATING) and wait until it no longer describes.

    A failed delete raises; ResourceInUseException (an update in flight) is retried."""
    deadline = time.monotonic() + _GONE_DEADLINE_S
    while True:
        try:
            eks.delete_cluster(name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
        time.sleep(10)
    while time.monotonic() < deadline:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(10)
    raise RuntimeError(f"eks cluster {name} still describes {_GONE_DEADLINE_S}s after delete")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
