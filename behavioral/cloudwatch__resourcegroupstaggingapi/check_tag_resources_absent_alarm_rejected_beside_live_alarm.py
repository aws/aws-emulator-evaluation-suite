"""tag-resources-absent-alarm-rejected-beside-live-alarm."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resources-absent-alarm-rejected-beside-live-alarm"
GROUP = "tagging"
SERVICES = ["cloudwatch", "resourcegroupstaggingapi"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; a delete error other than ``not_found`` raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _tags_of(cw, arn: str) -> dict[str, str]:
    return {t["Key"]: t["Value"] for t in cw.list_tags_for_resource(ResourceARN=arn)["Tags"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """One TagResources call over a live alarm and an alarm ARN never created tags the live one and
    reports only the absent ARN in FailedResourcesMap; no alarm comes into being under that name.
    """
    cw = ctx.client("cloudwatch")
    rgt = ctx.client("resourcegroupstaggingapi")

    live = ctx.unique_name("sim2real-xsvc-live-")
    cw.put_metric_alarm(
        AlarmName=live,
        Namespace="Sim2real/AbsentPeer",
        MetricName="Backlog",
        Statistic="Sum",
        Period=60,
        EvaluationPeriods=1,
        Threshold=10.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold",
        ActionsEnabled=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[live]), "ResourceNotFound"))
    listed = cw.describe_alarms(AlarmNames=[live], AlarmTypes=["MetricAlarm"])["MetricAlarms"]
    assert len(listed) == 1, f"DescribeAlarms for the new alarm returned {len(listed)} alarms"
    live_arn = listed[0]["AlarmArn"]
    shape = rf"arn:([a-z-]+):cloudwatch:{re.escape(ctx.region)}:{ctx.account}:alarm:{re.escape(live)}"
    match = re.fullmatch(shape, live_arn)
    assert match, f"alarm ARN has an unexpected shape: {live_arn!r}"

    ghost = ctx.unique_name("sim2real-xsvc-ghost-")
    ghost_arn = f"arn:{match.group(1)}:cloudwatch:{ctx.region}:{ctx.account}:alarm:{ghost}"

    out = rgt.tag_resources(ResourceARNList=[live_arn, ghost_arn], Tags={"team": "ledger"})
    failed = out["FailedResourcesMap"]
    assert set(failed) == {ghost_arn}, (
        f"FailedResourcesMap names {len(failed)} ARN(s); the absent alarm listed: {ghost_arn in failed}"
    )
    assert failed[ghost_arn] == {"StatusCode": 404, "ErrorCode": "ResourceNotFoundException"}, (
        f"the absent alarm's failure entry was {failed[ghost_arn]!r}"
    )

    deadline = time.monotonic() + 60
    seen = _tags_of(cw, live_arn)
    while seen.get("team") != "ledger" and time.monotonic() < deadline:
        time.sleep(2)
        seen = _tags_of(cw, live_arn)
    assert seen == {"sim2real": CHECK, "team": "ledger"}, (
        f"the live alarm's own tag read after the batch was {seen!r}"
    )

    ghosts = cw.describe_alarms(AlarmNames=[ghost])["MetricAlarms"]
    assert ghosts == [], f"an alarm exists under the absent name after tagging: {len(ghosts)}"
    code, msg = _error(lambda: cw.list_tags_for_resource(ResourceARN=ghost_arn))
    # CloudWatch answers this refusal with a code and an empty message.
    assert (code, msg) == ("ResourceNotFoundException", ""), (
        f"CloudWatch's own tag read of the absent alarm gave {code!r} with message {msg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
