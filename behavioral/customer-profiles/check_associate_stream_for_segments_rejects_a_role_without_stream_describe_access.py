"""associate-stream-for-segments-rejects-a-role-without-stream-describe-access."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-stream-for-segments-rejects-a-role-without-stream-describe-access"
GROUP = "validation"
SERVICES = ["customer-profiles"]

_POLICY = "segment-delivery"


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
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call answered {result!r}")


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done(answer)``; read first, then at most 2 s between reads."""
    deadline = time.monotonic() + budget_s
    answer = read()
    while not done(answer):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last answer {answer!r}")
        time.sleep(2)
        answer = read()
    return answer


def _neutral(message: str | None, names: dict[str, str]) -> str | None:
    """``message`` with each run-specific name replaced by its placeholder, so the fixed wording compares exactly."""
    for placeholder, value in names.items():
        message = message.replace(value, placeholder) if message is not None else None
    return message


def _grant(iam, role: str, stream_arn: str, actions: list[str]) -> None:
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": stream_arn}],
    }
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps(doc))


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateStreamForSegments refuses a role that may write to the stream but not describe it,
    leaves the domain with no segment stream, and accepts the same call once describe is granted.
    """
    cp = ctx.client("customer-profiles")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")

    stream = ctx.unique_name("sim2real-behav-cpnod-")
    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags={"sim2real": CHECK})

    def drop_stream() -> None:
        try:
            kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(drop_stream)
    kinesis.get_waiter("stream_exists").wait(StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]

    role = ctx.unique_name("sim2real-behav-cpnod-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "profile.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    _grant(iam, role, stream_arn, ["kinesis:PutRecord", "kinesis:PutRecords"])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY), "NoSuchEntity"))

    domain = ctx.unique_name("sim2real-behav-cpnod-")
    cp.create_domain(DomainName=domain, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    def stop_if_associated() -> None:
        try:
            state = cp.get_stream_for_segments(DomainName=domain).get("State")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state != "STOPPED":
            cp.disassociate_stream_for_segments(DomainName=domain)
            _poll(lambda: cp.get_stream_for_segments(DomainName=domain),
                  lambda r: r.get("State") == "STOPPED", 30, "segment stream STOPPED")

    ctx.on_cleanup(stop_if_associated)

    # A just-created role is not yet assumable; wait that out so the refusal is the permission one.
    def still_unassumable(answer) -> bool:
        return (answer[1] or "").startswith("Unable to assume the provided DestinationRoleArn ")

    refused = _poll(
        lambda: _refusal(lambda: cp.associate_stream_for_segments(
            DomainName=domain, DestinationArn=stream_arn, DestinationRoleArn=role_arn
        )),
        lambda answer: not still_unassumable(answer),
        min(60.0, ctx.time_left() / 3), "a refusal past the role's assumability",
    )
    code, message = refused
    assert message is not None, f"the {code!r} refusal of a role without describe access carried no message"
    denied = (code, _neutral(message, {"<role>": role_arn, "<stream>": stream_arn}))
    assert denied == (
        "AccessDeniedException",
        "The provided role <role> does not have permission to access the Kinesis Data Stream <stream>.",
    ), f"a role without describe access on the stream was answered {denied!r}"

    code, message = _refusal(lambda: cp.get_stream_for_segments(DomainName=domain))
    absent = (code, _neutral(message, {"<domain>": domain}))
    assert absent == (
        "ResourceNotFoundException", "No segment event stream found for domain <domain>"
    ), f"after the refused association the domain's segment stream reads {absent!r}"

    _grant(iam, role, stream_arn, [
        "kinesis:PutRecord", "kinesis:PutRecords", "kinesis:DescribeStream", "kinesis:DescribeStreamSummary",
    ])
    for attempt in range(8):  # the widened policy propagates with no condition to poll
        try:
            cp.associate_stream_for_segments(
                DomainName=domain, DestinationArn=stream_arn, DestinationRoleArn=role_arn
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))

    live = _poll(lambda: cp.get_stream_for_segments(DomainName=domain),
                 lambda r: r.get("State") in ("RUNNING", "UNHEALTHY", "STOPPED"), 120, "a resting stream state")
    assert (live["State"], live["DestinationArn"], live["DestinationRoleArn"]) == ("RUNNING", stream_arn, role_arn), (
        f"once describe was granted the stream reads State {live.get('State')!r}, "
        f"DestinationArn match {live.get('DestinationArn') == stream_arn!r}, "
        f"DestinationRoleArn match {live.get('DestinationRoleArn') == role_arn!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
