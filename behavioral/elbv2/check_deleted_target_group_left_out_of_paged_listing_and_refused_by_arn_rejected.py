"""deleted-target-group-left-out-of-paged-listing-and-refused-by-arn-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-target-group-left-out-of-paged-listing-and-refused-by-arn-rejected"
GROUP = "pagination"
SERVICES = ["elbv2"]

_TG_ARN = re.compile(r"^arn:aws[a-z-]*:elasticloadbalancing:[a-z0-9-]+:\d{12}:targetgroup/[A-Za-z0-9-]+/[0-9a-f]{16}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once one of three target groups is deleted, DescribeTargetGroups by its ARN is refused with
    TargetGroupNotFound while a surviving one still describes, and a PageSize 1 walk followed through
    every NextMarker lists each survivor once and the deleted group on no page.
    """
    elb = ctx.client("elbv2")
    groups = {}
    for _ in range(3):
        name = ctx.unique_name("sim2real-tgd-")
        arn = elb.create_target_group(
            Name=name, TargetType="lambda", Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["TargetGroups"][0]["TargetGroupArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: elb.delete_target_group(TargetGroupArn=a),
                                 "TargetGroupNotFound"))
        assert _TG_ARN.match(arn), f"CreateTargetGroup returned an ARN of unexpected shape: {arn!r}"
        groups[arn] = name
    gone, *kept = sorted(groups)

    elb.delete_target_group(TargetGroupArn=gone)

    live = elb.describe_target_groups(TargetGroupArns=[kept[0]])["TargetGroups"]
    assert [(g["TargetGroupArn"], g["TargetGroupName"]) for g in live] == [(kept[0], groups[kept[0]])], (
        f"a surviving target group described by its ARN read {live!r}"
    )
    got = _refused(lambda: elb.describe_target_groups(TargetGroupArns=[gone]))
    assert got == ("TargetGroupNotFound", "One or more target groups not found"), (
        f"describing the deleted target group by its ARN answered {got!r}"
    )

    # The unscoped listing spans the whole account: only the check's own entries are asserted.
    resp = elb.describe_target_groups(PageSize=1)
    listed = []
    while True:
        listed.extend(g["TargetGroupArn"] for g in resp["TargetGroups"] if g["TargetGroupArn"] in groups)
        if resp.get("NextMarker") is None:
            break
        left = ctx.time_left()
        if left is not None and left < 30:
            raise AssertionError(f"the listing had not ended after {len(listed)} own entries when the time budget ran out")
        resp = elb.describe_target_groups(PageSize=1, Marker=resp["NextMarker"])
    assert gone not in listed, "the deleted target group was still served on a page of the PageSize 1 walk"
    assert sorted(listed) == sorted(kept), (
        f"the PageSize 1 walk listed {len(listed)} own entries, expected each of the 2 survivors once"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
