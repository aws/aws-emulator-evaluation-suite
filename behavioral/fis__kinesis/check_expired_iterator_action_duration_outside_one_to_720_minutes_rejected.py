"""expired-iterator-action-duration-outside-one-to-720-minutes-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "expired-iterator-action-duration-outside-one-to-720-minutes-rejected"
GROUP = "fault-injection"
SERVICES = ["fis", "kinesis"]

_ACTION = "aws:kinesis:stream-expired-iterator-exception"
_RANGE_MESSAGE = "'duration' must be within a range of 1 to 720 minutes."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on failure; only ``not_found`` codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> dict:
    """The Error block ``fn`` is refused with; an unexpected success raises, naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_stream(kin, name: str) -> None:
    kin.delete_stream(StreamName=name)
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _templates_marked(fis, marker: str) -> set:
    """Ids of every experiment template carrying this run's marker tag, across all pages."""
    found, token = set(), None
    while True:
        page = fis.list_experiment_templates(**({"nextToken": token} if token else {}))
        found |= {t["id"] for t in page["experimentTemplates"]
                  if t.get("tags", {}).get("run") == marker}
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The Kinesis expired-iterator action accepts a duration of 1 to 720 minutes inclusive;
    one second short of the floor or one minute past the ceiling is refused and stores nothing.

    Reference: https://docs.aws.amazon.com/fis/latest/userguide/fis-actions-reference.html
    """
    kin = ctx.client("kinesis")
    iam = ctx.client("iam")
    fis = ctx.client("fis")
    marker = ctx.unique_name("dur-")

    stream = ctx.unique_name("sim2real-xsvc-fisdur-")
    kin.create_stream(StreamName=stream, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: _drop_stream(kin, stream), "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 25})
    stream_arn = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]

    role = ctx.unique_name("sim2real-xsvc-fisdur-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "fis.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "kinesis:InjectApiError", "Resource": "*",
         "Condition": {"ForAllValues:StringEquals": {
             "kinesis:FisActionId": [_ACTION], "kinesis:FisTargetArns": [stream_arn]}}},
        {"Effect": "Allow", "Action": "kinesis:DescribeStreamSummary", "Resource": stream_arn},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="inject", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="inject"), "NoSuchEntity"))

    def template(duration: str):
        return fis.create_experiment_template(
            clientToken=ctx.unique_name("tok-"), description=f"sim2real duration {duration}",
            roleArn=role_arn, stopConditions=[{"source": "none"}],
            tags={"sim2real": CHECK, "run": marker},
            targets={"Streams": {"resourceType": "aws:kinesis:stream",
                                 "resourceArns": [stream_arn], "selectionMode": "ALL"}},
            actions={"expire": {"actionId": _ACTION,
                                "parameters": {"duration": duration, "percentage": "100"},
                                "targets": {"KinesisStreams": "Streams"}}},
        )["experimentTemplate"]

    accepted = {}
    for duration in ("PT1M", "PT12H"):
        made = template(duration)
        ctx.on_cleanup(_teardown(
            lambda t=made["id"]: fis.delete_experiment_template(id=t), "ResourceNotFoundException"))
        stored = fis.get_experiment_template(id=made["id"])["experimentTemplate"]
        kept = stored["actions"]["expire"]["parameters"]["duration"]
        assert kept == duration, f"a template made with duration {duration!r} reads back {kept!r}"
        accepted[duration] = made["id"]

    for duration in ("PT59S", "PT12H1M"):
        err = _error(lambda d=duration: template(d))
        assert err["Code"] == "ValidationException", f"duration {duration!r} was refused with {err!r}"
        assert err["Message"] == _RANGE_MESSAGE, (
            f"duration {duration!r} was refused saying {err['Message']!r}")

    # The listing is eventually consistent: poll until both accepted templates are listed.
    end = time.monotonic() + max(5.0, min(60.0, ctx.time_left() - 20.0))
    while (listed := _templates_marked(fis, marker)) != set(accepted.values()):
        if time.monotonic() > end:
            raise AssertionError(
                f"templates listed for this run were {sorted(listed)!r}, "
                f"expected only the two accepted ones {sorted(accepted.values())!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
