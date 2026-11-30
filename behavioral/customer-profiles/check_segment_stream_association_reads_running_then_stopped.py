"""segment-stream-association-reads-running-then-stopped."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "segment-stream-association-reads-running-then-stopped"
GROUP = "segment-streams"
SERVICES = ["customer-profiles"]


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


def _teardown(undo, *gone_codes):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _associate(cp, domain, stream_arn, role_arn):
    """Associate, retrying only while the new role's permissions are still propagating."""
    for attempt in range(8):
        try:
            return cp.associate_stream_for_segments(
                DomainName=domain, DestinationArn=stream_arn, DestinationRoleArn=role_arn
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
        time.sleep(min(2 * 2**attempt, 16))
    return cp.associate_stream_for_segments(DomainName=domain, DestinationArn=stream_arn, DestinationRoleArn=role_arn)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A domain reads no segment stream until one is associated, then RUNNING on that stream and role;
    a second association is refused while it is active, and disassociation leaves it STOPPED.
    """
    cp = ctx.client("customer-profiles")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    domain = ctx.unique_name("sim2real-cp-segstream-")
    stream = ctx.unique_name("sim2real-cp-segevents-")
    role = ctx.unique_name("sim2real-cp-segwriter-")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=2, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: kinesis.delete_stream(StreamName=stream), "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]

    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "profile.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    writer = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "kinesis:PutRecord",
                    "kinesis:PutRecords",
                    "kinesis:DescribeStream",
                    "kinesis:DescribeStreamSummary",
                    "kinesis:ListShards",
                ],
                "Resource": stream_arn,
            }
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="segment-events", PolicyDocument=json.dumps(writer))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="segment-events"), "NoSuchEntity")
    )

    code, message = _refusal(lambda: cp.get_stream_for_segments(DomainName=domain))
    assert code == "ResourceNotFoundException", f"a domain with no associated stream answered {code!r}"
    assert message.removesuffix(domain) == "No segment event stream found for domain ", (
        f"the not-found answer for a domain with no stream reads {message!r}, not one naming that domain"
    )

    _associate(cp, domain, stream_arn, role_arn)
    ctx.on_cleanup(
        _teardown(lambda: cp.disassociate_stream_for_segments(DomainName=domain), "ResourceNotFoundException")
    )

    live = cp.get_stream_for_segments(DomainName=domain)
    assert live["State"] == "RUNNING", f"the associated stream reads {live['State']!r}, not RUNNING"
    assert (live["DomainName"], live["DestinationArn"], live["DestinationRoleArn"]) == (domain, stream_arn, role_arn), (
        "the association reads back a different domain, stream or role than was associated"
    )
    assert live["AssociatedSegments"] == [], f"no segment was subscribed, yet {live['AssociatedSegments']!r} is listed"
    assert "DisassociatedAt" not in live, "an active association already carries a DisassociatedAt"

    again = _refusal(lambda: cp.associate_stream_for_segments(
        DomainName=domain, DestinationArn=stream_arn, DestinationRoleArn=role_arn
    ))
    assert again == ("BadRequestException", "Domain already has an active stream association"), (
        f"a second association while one is active answered {again!r}"
    )

    gone = cp.disassociate_stream_for_segments(DomainName=domain)
    assert gone["Message"] == "Stream disassociated successfully", f"disassociation answered {gone!r}"
    after = cp.get_stream_for_segments(DomainName=domain)
    assert after["State"] == "STOPPED", f"the disassociated stream reads {after['State']!r}, not STOPPED"
    assert after["DestinationArn"] == stream_arn, "the stopped association no longer names its stream"
    assert after["DisassociatedAt"] >= after["AssociatedAt"], (
        f"DisassociatedAt {after['DisassociatedAt']!r} precedes AssociatedAt {after['AssociatedAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
