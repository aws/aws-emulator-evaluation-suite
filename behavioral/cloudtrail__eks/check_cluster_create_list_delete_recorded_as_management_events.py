"""cluster-create-list-delete-recorded-as-management-events."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-create-list-delete-recorded-as-management-events"
GROUP = "observability"
SERVICES = ["cloudtrail", "eks"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "eks.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession"],
    }],
}
_POLICY = "AmazonEKSClusterPolicy"
# The page size every ListClusters request of this check sends.
_LIST_PAGE = 67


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


def _left(ctx, cap_s: float, reserve_s: float = 30.0) -> float:
    """``cap_s`` bounded by the runner's remaining time less ``reserve_s``."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - reserve_s))


def _until(ctx, probe, done, cap_s: float, what: str):
    """Read ``probe()`` until ``done(value)``, backing off from 2 s to 30 s; raise on timeout."""
    deadline = time.monotonic() + _left(ctx, cap_s)
    pause, value = 2.0, None
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen within {cap_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(30.0, pause * 2)


def _retry_after(cap_s: float, fn):
    """Call ``fn`` after an exponentially growing pause, at most 10 times, while it is refused
    as a dependency still in use."""
    pause = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(pause, cap_s))
        pause *= 2
    return None


def _network(ctx, ec2) -> list[str]:
    """A private VPC with one subnet in each of two available zones."""
    def spec(kind):
        return [{"ResourceType": kind, "Tags": [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-ekstrail-")},
            {"Key": "sim2real", "Value": CHECK}]}]

    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: _retry_after(30, lambda: ec2.delete_vpc(VpcId=v)),
                             "InvalidVpcID.NotFound"))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"a cluster needs subnets in two zones; available: {zones!r}"
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.61.{i}.0/24", AvailabilityZone=zone,
                                TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(
            lambda s=sid: _retry_after(30, lambda: ec2.delete_subnet(SubnetId=s)),
            "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    return subnets


def _role(ctx, iam) -> str:
    """The cluster's own service role, trusted by EKS only."""
    name = ctx.unique_name("sim2real-xsvc-ekstrail-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    partition = arn.split(":")[1]
    policy = f"arn:{partition}:iam::aws:policy/{_POLICY}"
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(_teardown(
        lambda n=name, p=policy: iam.detach_role_policy(RoleName=n, PolicyArn=p), "NoSuchEntity"))
    return arn


def _create_cluster(eks, **kwargs):
    """CreateCluster, retried while the new role is not yet assumable by EKS."""
    pause = 2.0
    for attempt in range(10):
        try:
            return eks.create_cluster(**kwargs)["cluster"]
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = (err["Code"] == "InvalidParameterException"
                           and "could not be assumed" in err.get("Message", ""))
            if not propagating or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(20.0, pause * 2)
    return None


def _delete_cluster(ctx, eks, name: str) -> None:
    """Delete the cluster once it has left CREATING, and wait until EKS no longer knows it."""
    _until(ctx, lambda: _cluster_status(eks, name), lambda s: s != "CREATING", 1500,
           "cluster leaving CREATING")
    eks.delete_cluster(name=name)
    _until(ctx, lambda: _cluster_status(eks, name), lambda s: s is None, 1200, "cluster deletion")


def _listed(eks, request_ids: set) -> list[str]:
    """Every cluster name ListClusters returns, paged at this check's own page size; each
    request's id is added to ``request_ids``."""
    names, token = [], None
    while True:
        page = eks.list_clusters(maxResults=_LIST_PAGE, **({"nextToken": token} if token else {}))
        request_ids.add(page["ResponseMetadata"]["RequestId"])
        names.extend(page["clusters"])
        token = page.get("nextToken")
        if not token:
            return names


def _cluster_status(eks, name: str):
    try:
        return eks.describe_cluster(name=name)["cluster"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _events(trail, event_name: str, since, match):
    """CloudTrail events named ``event_name`` since ``since`` whose record satisfies ``match``."""
    found, token = [], None
    while True:
        kwargs = {"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": event_name}],
                  "StartTime": since}
        if token:
            kwargs["NextToken"] = token
        page = trail.lookup_events(**kwargs)
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if match(record):
                found.append(record)
        token = page.get("NextToken")
        if not token:
            return found


def _await_event(ctx, trail, event_name: str, since, match):
    """The first matching record, polled for within CloudTrail's delivery delay."""
    found = _until(ctx, lambda: _events(trail, event_name, since, match), bool, 1080,
                   f"a {event_name} event in the CloudTrail event history")
    return found[0]


def _summary(record) -> dict:
    return {
        "eventSource": record.get("eventSource"),
        "eventName": record.get("eventName"),
        "readOnly": record.get("readOnly"),
        "errorCode": record.get("errorCode"),
        "awsRegion": record.get("awsRegion"),
        "recipientAccountId": record.get("recipientAccountId"),
    }


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy", "plane:control")
def run(ctx) -> None:
    """CreateCluster, ListClusters and DeleteCluster on one cluster each reach the CloudTrail event
    history as eks management events naming the request, with readOnly set only on the list.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/logging-using-cloudtrail.html
    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html
    """
    eks = ctx.client("eks")
    trail = ctx.client("cloudtrail")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)

    subnets = _network(ctx, ec2)
    role_arn = _role(ctx, iam)
    name = ctx.unique_name("sim2real-xsvc-ekstrail-")
    created = _create_cluster(
        eks, name=name, roleArn=role_arn,
        resourcesVpcConfig={"subnetIds": subnets, "endpointPublicAccess": False,
                            "endpointPrivateAccess": True},
        accessConfig={"authenticationMode": "API"},
        bootstrapSelfManagedAddons=False,
        controlPlaneScalingConfig={"tier": "standard"},
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda n=name: _delete_cluster(ctx, eks, n),
                             "ResourceNotFoundException"))
    partition = role_arn.split(":")[1]
    arn = f"arn:{partition}:eks:{ctx.region}:{ctx.account}:cluster/{name}"
    assert re.fullmatch(re.escape(arn), created["arn"]), f"cluster ARN {created['arn']!r}"
    assert created["status"] in ("CREATING", "ACTIVE"), f"new cluster status {created['status']!r}"
    assert created.get("controlPlaneScalingConfig") == {"tier": "standard"}, (
        f"CreateCluster echoes the scaling tier: {created.get('controlPlaneScalingConfig')!r}"
    )

    list_ids: set = set()
    listed = _until(ctx, lambda: _listed(eks, list_ids), lambda names: name in names, 120,
                    "ListClusters listing the new cluster")
    assert name in listed, f"ListClusters omits the new cluster; listed {len(listed)} names"

    status = _until(ctx, lambda: _cluster_status(eks, name), lambda s: s in ("ACTIVE", "FAILED"),
                    1500, "cluster activation")
    assert status == "ACTIVE", f"cluster ended {status!r}"
    _delete_cluster(ctx, eks, name)

    base = {"eventSource": "eks.amazonaws.com", "errorCode": None, "awsRegion": ctx.region,
            "recipientAccountId": ctx.account}

    create = _await_event(ctx, trail, "CreateCluster", since,
                          lambda r: (r.get("requestParameters") or {}).get("name") == name)
    assert _summary(create) == {**base, "eventName": "CreateCluster", "readOnly": False}, (
        f"CreateCluster record: {_summary(create)!r}"
    )
    params = create["requestParameters"]
    assert (params.get("roleArn"), params.get("controlPlaneScalingConfig")) == (
        role_arn, {"tier": "standard"}), f"CreateCluster requestParameters: {params!r}"

    # Only a request this run sent matches: CloudTrail records each call's own request id.
    lst = _await_event(ctx, trail, "ListClusters", since,
                       lambda r: r.get("requestID") in list_ids)
    assert _summary(lst) == {**base, "eventName": "ListClusters", "readOnly": True}, (
        f"ListClusters record: {_summary(lst)!r}"
    )
    page_size = str((lst.get("requestParameters") or {}).get("maxResults"))
    assert page_size == str(_LIST_PAGE), f"ListClusters requestParameters.maxResults {page_size!r}"

    delete = _await_event(ctx, trail, "DeleteCluster", since,
                          lambda r: (r.get("requestParameters") or {}).get("name") == name)
    assert _summary(delete) == {**base, "eventName": "DeleteCluster", "readOnly": False}, (
        f"DeleteCluster record: {_summary(delete)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
