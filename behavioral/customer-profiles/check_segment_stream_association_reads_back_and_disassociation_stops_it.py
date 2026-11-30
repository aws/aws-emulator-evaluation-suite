"""segment-stream-association-reads-back-and-disassociation-stops-it."""
from __future__ import annotations

import json
import time
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "segment-stream-association-reads-back-and-disassociation-stops-it"
GROUP = "state"
SERVICES = ["customer-profiles"]

_TERMINAL = ("RUNNING", "UNHEALTHY", "STOPPED")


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


def _wait_for(read, done, budget_s: float, what: str):
    """Read until ``done(answer)``; read first, then at most 2 s between reads."""
    deadline = time.monotonic() + budget_s
    answer = read()
    while not done(answer):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last answer {answer!r}")
        time.sleep(2)
        answer = read()
    return answer


def _make_stream(ctx, kinesis) -> str:
    name = ctx.unique_name("sim2real-behav-cpseg-")
    kinesis.create_stream(StreamName=name, ShardCount=1, Tags={"sim2real": CHECK})

    def drop() -> None:
        try:
            kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(drop)
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]


def _make_role(ctx, iam, stream_arn: str) -> str:
    name = ctx.unique_name("sim2real-behav-cpseg-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "profile.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["kinesis:PutRecord", "kinesis:PutRecords", "kinesis:DescribeStream",
                       "kinesis:DescribeStreamSummary"],
            "Resource": stream_arn,
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="segment-events", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="segment-events"), "NoSuchEntity"
    ))
    return arn


def _associate(cp, domain: str, stream_arn: str, role_arn: str):
    """Associate, waiting out IAM propagation of a just-created role with a bounded retry."""
    for attempt in range(8):
        try:
            return cp.associate_stream_for_segments(
                DomainName=domain, DestinationArn=stream_arn, DestinationRoleArn=role_arn
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDeniedException", "BadRequestException") or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A domain's segment stream reads back the Kinesis stream and role it was associated with,
    and disassociating it leaves the stream STOPPED, still naming the same domain, stream and role,
    with a disassociation time at or after association.
    """
    cp = ctx.client("customer-profiles")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")

    stream_arn = _make_stream(ctx, kinesis)
    role_arn = _make_role(ctx, iam, stream_arn)

    domain = ctx.unique_name("sim2real-behav-cpseg-")
    cp.create_domain(DomainName=domain, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    code, message = _refusal(lambda: cp.get_stream_for_segments(DomainName=domain))
    before = (code, message.replace(domain, "<domain>") if message is not None else None)
    assert before == (
        "ResourceNotFoundException", "No segment event stream found for domain <domain>"
    ), f"a domain with no segment stream answered {before!r}"

    _associate(cp, domain, stream_arn, role_arn)

    def stop_if_running() -> None:
        try:
            state = cp.get_stream_for_segments(DomainName=domain).get("State")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state != "STOPPED":
            cp.disassociate_stream_for_segments(DomainName=domain)
            _wait_for(lambda: cp.get_stream_for_segments(DomainName=domain),
                      lambda r: r.get("State") == "STOPPED", 30, "segment stream STOPPED")

    ctx.on_cleanup(stop_if_running)

    live = _wait_for(lambda: cp.get_stream_for_segments(DomainName=domain),
                     lambda r: r.get("State") in _TERMINAL, 120, "a resting segment stream state")
    assert live["State"] == "RUNNING", f"an associated healthy stream reads State {live.get('State')!r}"
    assert live["DomainName"] == domain, f"stream reads DomainName {live.get('DomainName')!r}"
    assert live["DestinationArn"] == stream_arn, (
        f"stream reads DestinationArn {live.get('DestinationArn')!r}, not the associated stream"
    )
    assert live["DestinationRoleArn"] == role_arn, (
        f"stream reads DestinationRoleArn {live.get('DestinationRoleArn')!r}, not the associated role"
    )
    assert "AssociatedAt" in live and "DisassociatedAt" not in live, (
        f"a running stream reads AssociatedAt/DisassociatedAt presence "
        f"{'AssociatedAt' in live!r}/{'DisassociatedAt' in live!r}"
    )

    cp.disassociate_stream_for_segments(DomainName=domain)
    gone = _wait_for(lambda: cp.get_stream_for_segments(DomainName=domain),
                     lambda r: r.get("State") in ("UNHEALTHY", "STOPPED"), 120, "a stopped segment stream")
    assert gone["State"] == "STOPPED", f"a disassociated stream reads State {gone.get('State')!r}"
    assert gone["DomainName"] == domain, f"a disassociated stream reads DomainName {gone.get('DomainName')!r}"
    assert gone["DestinationArn"] == stream_arn, (
        f"a disassociated stream reads DestinationArn {gone.get('DestinationArn')!r}"
    )
    assert gone["DestinationRoleArn"] == role_arn, (
        f"a disassociated stream reads DestinationRoleArn {gone.get('DestinationRoleArn')!r}, not the associated role"
    )
    assert isinstance(live["AssociatedAt"], datetime) and isinstance(gone.get("DisassociatedAt"), datetime), (
        f"AssociatedAt/DisassociatedAt read as {type(live['AssociatedAt']).__name__}/"
        f"{type(gone.get('DisassociatedAt')).__name__}, not timestamps"
    )
    assert gone["DisassociatedAt"] >= live["AssociatedAt"], (
        f"DisassociatedAt {gone.get('DisassociatedAt')!r} precedes AssociatedAt {live['AssociatedAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
