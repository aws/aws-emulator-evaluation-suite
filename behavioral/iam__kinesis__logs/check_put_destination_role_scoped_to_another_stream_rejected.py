"""put-destination-role-scoped-to-another-stream-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-destination-role-scoped-to-another-stream-rejected"
GROUP = "destination-delivery-role"
SERVICES = ["iam", "kinesis", "logs"]

_TAG = {"Key": "sim2real", "Value": "put-destination-role-scope"}
_UNDELIVERABLE = (
    "Could not deliver test message to specified destination. Check if the destination is valid."
)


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _drop_stream(kinesis, name: str) -> None:
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=False)
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _grant_put_record(iam, role: str, stream_arn: str) -> None:
    iam.put_role_policy(
        RoleName=role,
        PolicyName="deliver",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord",
                           "Resource": stream_arn}],
        }),
    )


def _put_until_accepted(logs, name: str, target: str, role_arn: str) -> dict:
    """PutDestination, retried while a freshly written role or policy is still propagating."""
    for attempt in range(10):
        try:
            return logs.put_destination(destinationName=name, targetArn=target, roleArn=role_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _destinations(logs, prefix: str) -> list[dict]:
    found = []
    for page in logs.get_paginator("describe_destinations").paginate(DestinationNamePrefix=prefix):
        found.extend(d for d in page["destinations"] if d["destinationName"] == prefix)
    return found


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutDestination test-delivers through its role, so a role whose kinesis:PutRecord grant names
    another stream is refused and stores nothing; once the grant names the target the call succeeds.
    """
    iam = ctx.client("iam")
    kinesis = ctx.client("kinesis")
    logs = ctx.client("logs")

    stream = ctx.unique_name("sim2real-dst-scope-")
    trusted = ctx.unique_name("sim2real-dst-ok-")
    scoped = ctx.unique_name("sim2real-dst-other-")
    dest_ok = ctx.unique_name("sim2real-dst-ctl-")
    dest_bad = ctx.unique_name("sim2real-dst-neg-")

    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    })
    roles = {}
    for name in (trusted, scoped):
        roles[name] = iam.create_role(
            RoleName=name, AssumeRolePolicyDocument=trust, Tags=[_TAG]
        )["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda n=name: _drop_role(iam, n), "NoSuchEntity"))

    kinesis.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={_TAG["Key"]: _TAG["Value"]},
    )
    ctx.on_cleanup(_teardown(lambda: _drop_stream(kinesis, stream), "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"][
        "StreamARN"
    ]
    other_arn = f"arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/{stream}-elsewhere"

    _grant_put_record(iam, trusted, stream_arn)
    _grant_put_record(iam, scoped, other_arn)

    # Control: the role granted PutRecord on this very stream is accepted.
    made = _put_until_accepted(logs, dest_ok, stream_arn, roles[trusted])
    ctx.on_cleanup(_teardown(lambda: logs.delete_destination(destinationName=dest_ok),
                             "ResourceNotFoundException"))
    assert made["destination"]["targetArn"] == stream_arn, (
        f"control destination targets {made['destination'].get('targetArn')!r}, not the stream"
    )

    # Break one thing: the second role's grant names a different stream. The delete is registered
    # first so a target that wrongly accepts the call leaves nothing behind.
    ctx.on_cleanup(_teardown(lambda: logs.delete_destination(destinationName=dest_bad),
                             "ResourceNotFoundException"))
    got = _refusal(lambda: logs.put_destination(
        destinationName=dest_bad, targetArn=stream_arn, roleArn=roles[scoped]
    ))
    assert got == ("InvalidParameterException", _UNDELIVERABLE), (
        f"PutDestination through a role scoped to another stream answered {got!r}"
    )
    left = _destinations(logs, dest_bad)
    assert left == [], f"a refused PutDestination left {len(left)} destination(s) behind"

    # Restore: grant the same role PutRecord on the target, then the identical call succeeds.
    _grant_put_record(iam, scoped, stream_arn)
    _put_until_accepted(logs, dest_bad, stream_arn, roles[scoped])
    stored = _destinations(logs, dest_bad)
    assert len(stored) == 1, f"DescribeDestinations lists {len(stored)} destination(s), expected 1"
    assert stored[0]["targetArn"] == stream_arn and stored[0]["roleArn"] == roles[scoped], (
        "the stored destination does not name the stream and the re-granted role: "
        f"target matches={stored[0]['targetArn'] == stream_arn}, "
        f"role matches={stored[0]['roleArn'] == roles[scoped]}"
    )
    assert stored[0]["arn"] == (
        f"arn:aws:logs:{ctx.region}:{ctx.account}:destination:{dest_bad}"
    ), "the destination ARN is not arn:aws:logs:<region>:<account>:destination:<name>"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
