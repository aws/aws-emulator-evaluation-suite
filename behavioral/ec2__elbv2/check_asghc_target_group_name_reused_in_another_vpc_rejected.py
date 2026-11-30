"""asghc-target-group-name-reused-in-another-vpc-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asghc-target-group-name-reused-in-another-vpc-rejected"
GROUP = "idempotency"
SERVICES = ["ec2", "elbv2"]

#: Teardown waits on dependents releasing: a target group still referenced, a VPC still holding
#: a just-deleted group's state.
_TEARDOWN_DEADLINE_S = 600

#: The stack's health check, verbatim: HTTP on :4000 at /health-check, 20 s / 10 s, 2 healthy,
#: 10 unhealthy.
_HC = {
    "HealthCheckEnabled": True,
    "HealthCheckProtocol": "HTTP",
    "HealthCheckPort": "4000",
    "HealthCheckPath": "/health-check",
    "HealthCheckIntervalSeconds": 20,
    "HealthCheckTimeoutSeconds": 10,
    "HealthyThresholdCount": 2,
    "UnhealthyThresholdCount": 10,
}


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A pinned target-group name is unique per account and Region, not per VPC: redeploying it into
    a second VPC is refused DuplicateTargetGroupName while the first group keeps the name, and once
    that group is deleted the identical create in the new VPC succeeds."""
    elb = ctx.client("elbv2")
    tok = ctx.unique_name("sim2real-asghc-")
    old_vpc = ctx.network().vpc_id
    new_vpc = _vpc(ctx, tok)
    arn = _target_group(ctx, tok, old_vpc)
    control = _target_group(ctx, f"{tok}-n", new_vpc)  # positive control: the new VPC takes a group
    assert _owners(ctx, f"{tok}-n") == [(control, new_vpc)], "the control group is not in the new VPC"
    ctx.on_cleanup(lambda: _delete_tg_named(ctx, tok))  # net BEFORE the attempt

    def recreate():
        return elb.create_target_group(Name=tok, Protocol="TCP", Port=44300, VpcId=new_vpc,
                                       TargetType="instance",
                                       Tags=[{"Key": "sim2real", "Value": "asghc"}], **_HC)

    want = ("DuplicateTargetGroupName",
            f"A target group with the same name '{tok}' exists, but with different settings")
    got = _error(recreate)
    assert got == want, f"the name reused in another VPC was answered {got!r}, expected {want!r}"
    assert _owners(ctx, tok) == [(arn, old_vpc)], (
        f"the name must still belong to the original group alone: {_owners(ctx, tok)!r}")

    elb.delete_target_group(TargetGroupArn=arn)
    gone = _error(lambda: elb.describe_target_groups(TargetGroupArns=[arn]))
    assert gone[0] == "TargetGroupNotFound", f"the deleted group still answers describe: {gone!r}"
    remodify = _error(lambda: elb.modify_target_group(TargetGroupArn=arn, HealthCheckPort="4001"))
    assert remodify[0] == "TargetGroupNotFound", f"modifying the dead arn got {remodify!r}"

    moved = recreate()["TargetGroups"][0]
    assert moved["TargetGroupArn"] != arn, f"the freed name returned the deleted group {arn!r}"
    assert _owners(ctx, tok) == [(moved["TargetGroupArn"], new_vpc)], (
        f"after the original was deleted the name should live in the new VPC: {_owners(ctx, tok)!r}")


def _owners(ctx, name: str) -> list[tuple[str, str]]:
    """(ARN, VPC) of every group carrying ``name``; [] when none does."""
    try:
        tgs = ctx.client("elbv2").describe_target_groups(Names=[name])["TargetGroups"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "TargetGroupNotFound":
            return []
        raise
    return [(t["TargetGroupArn"], t["VpcId"]) for t in tgs]


def _delete_tg_named(ctx, name: str) -> None:
    for arn, _vpc_id in _owners(ctx, name):
        _retry_teardown(lambda a=arn: ctx.client("elbv2").delete_target_group(TargetGroupArn=a),
                        f"target group {arn}", codes=("ResourceInUse",))


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _tagspec(kind: str, name: str) -> list[dict]:
    """Tag at create, in the same call, so a leaked EC2 resource stays identifiable by its tag."""
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "asghc"}]}]


def _retry_teardown(fn, what: str, *, codes=("DependencyViolation",), timeout_s=None) -> None:
    """Delete, retrying only while a dependent is still releasing.

    A failure raises; a NotFound is success because the resource is already gone.
    """
    deadline = time.monotonic() + (timeout_s or _TEARDOWN_DEADLINE_S)
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if code not in codes or time.monotonic() >= deadline:
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc
        time.sleep(5)


def _vpc(ctx, tok: str, cidr: str = "172.26.0.0/16") -> str:
    """The second deployment's VPC; a target group needs only its id."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


def _target_group(ctx, name: str, vpc: str, **overrides) -> str:
    """The stack's NLB target group: TCP 44300, instance targets, HTTP health check on :4000."""
    elb = ctx.client("elbv2")
    kw = dict(_HC)
    kw.update(overrides)
    arn = elb.create_target_group(Name=name, Protocol="TCP", Port=44300, VpcId=vpc,
                                  TargetType="instance",
                                  Tags=[{"Key": "sim2real", "Value": "asghc"}],
                                  **kw)["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: elb.delete_target_group(TargetGroupArn=arn),
                                           f"target group {arn}", codes=("ResourceInUse",)))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
