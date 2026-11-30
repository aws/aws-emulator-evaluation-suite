"""capacity-provider-small-pages-concatenate-to-the-unpaged-list."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "capacity-provider-small-pages-concatenate-to-the-unpaged-list"
GROUP = "managed-instances"
SERVICES = ["lambda"]

_OPERATOR_POLICY = "AWSLambdaManagedEC2ResourceOperator"
_PAGE = 2
_OWN = 3


def _operator_policy_document(ctx) -> str:
    """The statements of the AWS-managed AWSLambdaManagedEC2ResourceOperator policy, as an inline policy."""
    partition = "aws-cn" if ctx.region.startswith("cn-") else "aws-us-gov" if ctx.region.startswith("us-gov-") else "aws"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:RunInstances",
                    "ec2:CreateTags",
                    "ec2:AttachNetworkInterface"
                ],
                "Resource": [
                    "arn:aws:ec2:*:*:instance/*",
                    "arn:aws:ec2:*:*:network-interface/*",
                    "arn:aws:ec2:*:*:volume/*"
                ],
                "Condition": {
                    "StringEquals": {
                        "ec2:ManagedResourceOperator": "scaler.lambda.amazonaws.com"
                    }
                }
            },
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:DescribeAvailabilityZones",
                    "ec2:DescribeCapacityReservations",
                    "ec2:DescribeInstances",
                    "ec2:DescribeInstanceStatus",
                    "ec2:DescribeInstanceTypeOfferings",
                    "ec2:DescribeInstanceTypes",
                    "ec2:DescribeSecurityGroups",
                    "ec2:DescribeSubnets",
                    "ec2:DescribeVpcEncryptionControls"
                ],
                "Resource": "*"
            },
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:RunInstances",
                    "ec2:CreateNetworkInterface"
                ],
                "Resource": [
                    "arn:aws:ec2:*:*:subnet/*",
                    "arn:aws:ec2:*:*:security-group/*"
                ]
            },
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:RunInstances"
                ],
                "Resource": [
                    "arn:aws:ec2:*:*:image/*"
                ],
                "Condition": {
                    "StringEquals": {
                        "ec2:Owner": "amazon"
                    }
                }
            },
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup"
                ],
                "Resource": "arn:aws:logs:*:*:log-group:*"
            },
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogStream",
                    "logs:PutLogEvents"
                ],
                "Resource": "arn:aws:logs:*:*:log-group:*:log-stream:*"
            }
        ]
    }).replace("arn:aws:", f"arn:{partition}:")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ec2_tags(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                           {"Key": "sim2real", "Value": CHECK}]}]


def _network(ctx, ec2) -> tuple[list[str], str]:
    """A VPC of the check's own with two subnets in two zones and one security group."""
    label = ctx.unique_name("sim2real-cp-page-")
    vpc = ec2.create_vpc(CidrBlock="10.77.0.0/16",
                         TagSpecifications=_ec2_tags("vpc", label))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"the region must offer two available zones, found {zones!r}"
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.77.{i}.0/24", AvailabilityZone=zone,
                                TagSpecifications=_ec2_tags("subnet", label))["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    sg = ec2.create_security_group(GroupName=label, Description="sim2real capacity provider",
                                   VpcId=vpc,
                                   TagSpecifications=_ec2_tags("security-group", label))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg),
                             "InvalidGroup.NotFound"))
    return subnets, sg


def _operator_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-cp-page-op-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_OPERATOR_POLICY,
                        PolicyDocument=_operator_policy_document(ctx))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=_OPERATOR_POLICY), "NoSuchEntity"))
    return arn


def _gone(lam, name: str, budget_s: float = 240.0) -> None:
    """Delete the provider and wait until a read misses it, so its network and role outlive it."""
    _teardown(lambda: lam.delete_capacity_provider(CapacityProviderName=name),
              "ResourceNotFoundException")()
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = lam.get_capacity_provider(CapacityProviderName=name)["CapacityProvider"]["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"capacity provider {name} still {state!r} after {budget_s}s")
        time.sleep(2)


def _walk(lam, page_size: int | None) -> tuple[list[str], list[int]]:
    """Every ARN ListCapacityProviders returns in order, and each page's size."""
    arns: list[str] = []
    sizes: list[int] = []
    marker = None
    for _ in range(40):
        kw = {"MaxItems": page_size} if page_size else {}
        if marker:
            kw["Marker"] = marker
        page = lam.list_capacity_providers(**kw)
        items = page["CapacityProviders"]
        sizes.append(len(items))
        arns.extend(p["CapacityProviderArn"] for p in items)
        marker = page.get("NextMarker")
        if not marker:
            return arns, sizes
    raise AssertionError(f"ListCapacityProviders still paging after 40 pages of {page_size!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListCapacityProviders paged two at a time yields each of the caller's providers exactly once,
    in the same relative order as the unpaged listing, and no page exceeds MaxItems.
    """
    lam = ctx.client("lambda")
    subnets, sg = _network(ctx, ctx.client("ec2"))
    role_arn = _operator_role(ctx, ctx.client("iam"))

    own: dict[str, str] = {}
    for i in range(_OWN):
        name = ctx.unique_name(f"sim2real-cp-page-{i}-")
        for attempt in range(10):
            try:
                made = lam.create_capacity_provider(
                    CapacityProviderName=name,
                    VpcConfig={"SubnetIds": subnets, "SecurityGroupIds": [sg]},
                    PermissionsConfig={"CapacityProviderOperatorRoleArn": role_arn},
                    Tags={"sim2real": CHECK})
                break
            except ClientError as exc:
                # A fresh operator role is refused until IAM has propagated it.
                if exc.response["Error"]["Code"] == "InvalidParameterValueException" and attempt < 9:
                    time.sleep(min(2 ** attempt, 10))
                    continue
                raise
        ctx.on_cleanup(lambda n=name: _gone(lam, n))
        own[made["CapacityProvider"]["CapacityProviderArn"]] = name

    deadline = time.monotonic() + 180
    states = {}
    while time.monotonic() < deadline:
        states = {n: lam.get_capacity_provider(CapacityProviderName=n)["CapacityProvider"]["State"]
                  for n in own.values()}
        if all(s in ("Active", "Failed") for s in states.values()):
            break
        time.sleep(2)
    assert all(s == "Active" for s in states.values()), (
        f"every provider must become Active; states {sorted(states.values())!r}")

    deadline = time.monotonic() + 60
    whole, _ = _walk(lam, None)
    while not set(own) <= set(whole) and time.monotonic() < deadline:
        time.sleep(2)
        whole, _ = _walk(lam, None)
    assert set(own) <= set(whole), (
        f"the unpaged listing must hold all {_OWN} providers; it held "
        f"{len(set(own) & set(whole))}")

    paged, sizes = _walk(lam, _PAGE)
    assert max(sizes) <= _PAGE, f"a page exceeded MaxItems={_PAGE}: page sizes {sizes!r}"
    assert len(sizes) >= 2, f"{len(paged)} providers must need more than one page, got {sizes!r}"
    mine_paged = [a for a in paged if a in own]
    mine_whole = [a for a in whole if a in own]
    counts = sorted(mine_paged.count(a) for a in own)
    assert counts == [1] * _OWN, f"each own provider must appear once across pages: {counts!r}"
    assert mine_paged == mine_whole, (
        "own providers must keep the unpaged order across small pages: paged order "
        f"{[own[a] for a in mine_paged]!r}, unpaged {[own[a] for a in mine_whole]!r}")

    # Deletion finishes in the background; wait here so the network and role outlive it.
    for name in own.values():
        lam.delete_capacity_provider(CapacityProviderName=name)
    for name in own.values():
        _gone(lam, name)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
