"""eks-input-source-namespace-and-label-key-grammar."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eks-input-source-namespace-and-label-key-grammar"
GROUP = "input-sources"
SERVICES = ["resiliencehubv2"]

_CLUSTER_WAIT_S = 1200
_CLUSTER_DELETE_S = 600
_VIEW_POLICY = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_LABEL_KEY_REFUSAL = (
    "1 validation error detected: Value at 'resourceConfiguration.eks.labelSelector.matchLabels' "
    "failed to satisfy constraint: Map keys must satisfy constraint: [Member must have length less "
    "than or equal to 317, Member must have length greater than or equal to 1, Member must satisfy "
    "regular expression pattern: ([a-z0-9]([-a-z0-9.]*[a-z0-9])?/)?[A-Za-z0-9]([-A-Za-z0-9_.]*"
    "[A-Za-z0-9])?]"
)
_NO_UNION_MEMBER = "[instance failed to match exactly one schema (matched 0 out of 7)]"
_SOURCE_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _trust(principal: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 30.0))


def _retry_dependency(fn, attempts: int = 10) -> None:
    """Retry ``fn`` while a just-deleted holder still releases the resource, with backoff."""
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == attempts - 1:
                raise
        time.sleep(min(60, 5 * 2 ** attempt))


def _network(ctx, ec2) -> list[str]:
    """A VPC of the check's own with one subnet in each of two zones."""
    tag = [{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": CHECK},
                                             {"Key": "Name", "Value": ctx.unique_name("sim2real-behav-rhv2-")}]}]
    vpc = ec2.create_vpc(CidrBlock="10.68.0.0/16", TagSpecifications=tag)["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc)),
                             "InvalidVpcID.NotFound"))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                 {"Name": "state", "Values": ["available"]}])["AvailabilityZones"])[:2]
    subnets = []
    for i, zone in enumerate(zones):
        sid = ec2.create_subnet(VpcId=vpc, AvailabilityZone=zone, CidrBlock=f"10.68.{i}.0/24",
                                TagSpecifications=[{"ResourceType": "subnet", "Tags": [
                                    {"Key": "sim2real", "Value": CHECK}]}])["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=s)),
                                 "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    return subnets


def _cluster(ctx, eks, iam, subnets: list[str]) -> str:
    """An EKS cluster with API authentication and no node groups, ACTIVE; returns its ARN."""
    role = ctx.unique_name("sim2real-behav-rhv2-eks-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_trust("eks.amazonaws.com"))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_CLUSTER_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_CLUSTER_POLICY),
                             "NoSuchEntity"))
    name = ctx.unique_name("sim2real-behav-rhv2-")
    for attempt in range(10):
        try:
            cluster = eks.create_cluster(
                name=name, roleArn=role_arn, resourcesVpcConfig={"subnetIds": subnets},
                accessConfig={"authenticationMode": "API", "bootstrapClusterCreatorAdminPermissions": False},
                tags={"sim2real": CHECK})["cluster"]
            break
        except ClientError as exc:
            # A new role is not assumable by EKS until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(30, 3 * 2 ** attempt))

    def _delete_cluster() -> None:
        eks.delete_cluster(name=name)
        _poll_cluster(eks, name, None, _CLUSTER_DELETE_S)

    ctx.on_cleanup(_teardown(_delete_cluster, "ResourceNotFoundException"))
    cluster_shape = rf"arn:aws:eks:{re.escape(ctx.region)}:{re.escape(ctx.account)}:cluster/{re.escape(name)}"
    assert re.fullmatch(cluster_shape, cluster.get("arn") or ""), f"cluster ARN shape: {cluster.get('arn')!r}"
    _poll_cluster(eks, name, "ACTIVE", _wait_s(ctx, _CLUSTER_WAIT_S))
    return cluster["arn"]


def _poll_cluster(eks, name: str, until: str | None, budget_s: float) -> None:
    """Poll the cluster, backing off, until its status is ``until`` (None: until it is gone)."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        try:
            status = eks.describe_cluster(name=name)["cluster"]["status"]
        except ClientError as exc:
            if until is None and exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == until:
            return
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"cluster {name} is {status!r}, waiting for {until or 'deletion'!r}")
        time.sleep(delay)
        delay = min(30.0, delay * 2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy")
def run(ctx) -> None:
    """An EKS input source refuses an uppercase namespace and an uppercase label-key prefix, while
    the lowercase neighbour of each, on a live cluster the invoker role can read, is listed as sent.
    """
    rh = ctx.client("resiliencehubv2")
    iam = ctx.client("iam")
    eks = ctx.client("eks")
    ec2 = ctx.client("ec2")

    invoker = ctx.unique_name("sim2real-behav-rhv2-inv-")
    invoker_arn = iam.create_role(RoleName=invoker, AssumeRolePolicyDocument=_trust("resiliencehub.amazonaws.com"))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=invoker), "NoSuchEntity"))
    invoker_shape = rf"arn:aws:iam::{re.escape(ctx.account)}:role/{re.escape(invoker)}"
    assert re.fullmatch(invoker_shape, invoker_arn or ""), f"invoker role ARN shape: {invoker_arn!r}"

    subnets = _network(ctx, ec2)
    cluster_arn = _cluster(ctx, eks, iam, subnets)
    cluster_name = cluster_arn.rsplit("/", 1)[1]

    iam.put_role_policy(RoleName=invoker, PolicyName="read-cluster", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": [
            "eks:DescribeCluster", "eks:ListAccessEntries", "eks:DescribeAccessEntry",
            "eks:ListAssociatedAccessPolicies"], "Resource": [cluster_arn, f"{cluster_arn.replace(':cluster/', ':access-entry/')}/*"]}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=invoker, PolicyName="read-cluster"),
                             "NoSuchEntity"))
    eks.create_access_entry(clusterName=cluster_name, principalArn=invoker_arn)
    ctx.on_cleanup(_teardown(lambda: eks.delete_access_entry(clusterName=cluster_name, principalArn=invoker_arn),
                             "ResourceNotFoundException"))
    eks.associate_access_policy(clusterName=cluster_name, principalArn=invoker_arn,
                                policyArn=_VIEW_POLICY, accessScope={"type": "cluster"})

    service_arn = None
    service_name = ctx.unique_name("sim2real-behav-rhv2-")
    for attempt in range(10):
        try:
            service_arn = rh.create_service(
                name=service_name, regions=[ctx.region],
                permissionModel={"invokerRoleName": invoker})["service"]["serviceArn"]
            break
        except ClientError as exc:
            # The invoker role is assumable by the service only once IAM has propagated it.
            unassumable = (f"Cannot assume invoker role '{invoker}'. Ensure the role exists and its "
                           "trust policy allows access.")
            if exc.response["Error"].get("Message") != unassumable or attempt == 9:
                raise
            time.sleep(min(30, 3 * 2 ** attempt))
    ctx.on_cleanup(_teardown(lambda: rh.delete_service(serviceArn=service_arn), "ResourceNotFoundException"))
    arn_shape = (rf"arn:aws:resiliencehub:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
                 rf"service/{re.escape(service_name)}:[0-9a-z]+")
    assert re.fullmatch(arn_shape, service_arn or ""), f"service ARN shape: {service_arn!r}"

    def _add(eks_source: dict):
        return rh.create_input_source(serviceArn=service_arn, resourceConfiguration={"eks": eks_source})

    def _add_accepted(eks_source: dict) -> str:
        no_access = f"The invoker role does not have access to the EKS cluster: {cluster_arn}"
        for attempt in range(10):
            try:
                source_id = _add(eks_source)["inputSourceId"]
                assert isinstance(source_id, str) and _SOURCE_ID.fullmatch(source_id), (
                    f"input source id shape: {source_id!r}")
                return source_id
            except ClientError as exc:
                # The role's new policy and access entry reach the service only once IAM has propagated.
                if exc.response["Error"].get("Message") != no_access or attempt == 9:
                    raise
            time.sleep(min(30, 3 * 2 ** attempt))
        raise AssertionError("unreachable")

    def _listed() -> dict:
        pages = rh.get_paginator("list_input_sources").paginate(serviceArn=service_arn)
        return {s["inputSourceId"]: s for page in pages for s in page["inputSourceSummaries"]}

    bad_ns = _refusal(lambda: _add({"clusterArn": cluster_arn, "namespaces": ["Storefront"]}))
    assert bad_ns == ("ValidationException", _NO_UNION_MEMBER), f"uppercase namespace: {bad_ns!r}"
    bad_key = _refusal(lambda: _add({"clusterArn": cluster_arn, "namespaces": ["storefront"],
                                     "labelSelector": {"matchLabels": {"Example.com/tier": "web"}}}))
    assert bad_key == ("ValidationException", _LABEL_KEY_REFUSAL), f"uppercase label-key prefix: {bad_key!r}"
    assert _listed() == {}, f"a refused input source must not be listed, got {_listed()!r}"

    ns_id = _add_accepted({"clusterArn": cluster_arn, "namespaces": ["storefront"]})
    ctx.on_cleanup(_teardown(lambda: rh.delete_input_source(serviceArn=service_arn, inputSourceId=ns_id),
                             "ResourceNotFoundException"))
    key_id = _add_accepted({"clusterArn": cluster_arn, "namespaces": ["storefront"],
                            "labelSelector": {"matchLabels": {"example.com/tier": "web"}}})
    ctx.on_cleanup(_teardown(lambda: rh.delete_input_source(serviceArn=service_arn, inputSourceId=key_id),
                             "ResourceNotFoundException"))

    listed = _listed()
    assert set(listed) == {ns_id, key_id}, f"expected exactly the two accepted sources, got {listed!r}"
    for sid in (ns_id, key_id):
        got = listed[sid]
        assert got.get("type") == "EKS", f"source type: {got!r}"
        assert got["eks"]["clusterArn"] == cluster_arn and got["eks"]["namespaces"] == ["storefront"], (
            f"source cluster and namespaces: {got!r}")
    labels = listed[key_id]["eks"].get("labelSelector", {}).get("matchLabels")
    assert labels == {"example.com/tier": "web"}, f"the prefixed label key must round-trip, got {labels!r}"
    plain = listed[ns_id]["eks"].get("labelSelector", {}).get("matchLabels")
    assert not plain, f"a source sent without labels must list none, got {plain!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
