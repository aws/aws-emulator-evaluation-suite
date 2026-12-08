"""describe-target-groups-page-size-one-continues-with-next-marker."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-target-groups-page-size-one-continues-with-next-marker"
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeTargetGroups with PageSize 1 returns one group and a NextMarker; following each marker
    back as Marker visits both created groups exactly once and ends on a page with no marker.
    """
    elb = ctx.client("elbv2")
    names = sorted(ctx.unique_name("sim2real-tgp-") for _ in range(2))
    arns = {}
    for name in names:
        made = elb.create_target_group(
            Name=name, TargetType="lambda",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["TargetGroups"][0]
        arn = made["TargetGroupArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: elb.delete_target_group(TargetGroupArn=a),
                                 "TargetGroupNotFound"))
        assert _TG_ARN.match(arn), f"CreateTargetGroup returned an ARN of unexpected shape: {arn!r}"
        assert made["TargetGroupName"] == name, f"created group is named {made['TargetGroupName']!r}"
        arns[name] = arn

    # The unscoped listing spans the whole account: only the check's own entries are asserted.
    resp = elb.describe_target_groups(PageSize=1)
    assert resp.get("NextMarker") is not None, (
        "PageSize 1 with at least two target groups present ended on its first page, with no NextMarker"
    )
    own_pages = []
    seen = set()
    while True:
        page = [(x["TargetGroupName"], x["TargetGroupArn"]) for x in resp["TargetGroups"] if x["TargetGroupName"] in arns]
        again = [entry for entry in page if entry in seen]
        assert not again, f"page {len(own_pages) + 1} returned an already listed entry again: {again!r}"
        seen.update(page)
        own_pages.append(page)
        if resp.get("NextMarker") is None:
            break
        left = ctx.time_left()
        if left is not None and left < 30:
            raise AssertionError(f"the listing had not ended after {len(own_pages)} pages when the time budget ran out")
        resp = elb.describe_target_groups(PageSize=1, Marker=resp["NextMarker"])
    crowded = [page for page in own_pages if len(page) > 1]
    assert not crowded, f"a PageSize 1 page held more than one created target group: {crowded!r}"
    found = sorted(entry for page in own_pages for entry in page)
    assert found == sorted(arns.items()), (
        f"following NextMarker to the last page found the created target groups as {found!r}, "
        f"expected each exactly once: {sorted(arns.items())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
