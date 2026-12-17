"""put-rule-arn-as-policy-resource-admits-its-rule-and-denies-a-sibling."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-rule-arn-as-policy-resource-admits-its-rule-and-denies-a-sibling"
GROUP = "permissions"
SERVICES = ["events", "iam", "sts"]

_SESSION = "rule-arn-reader"
# A just-minted session token or just-written policy is not honoured everywhere at once.
_NOT_YET = {"AccessDeniedException", "UnrecognizedClientException"}
_PATTERN = json.dumps({"source": ["sim2real.rule-arn-scope"]})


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


def _allow_describe(iam, role: str, rule_arns: list[str]) -> None:
    """Replace the role's one inline policy with events:DescribeRule on exactly ``rule_arns``."""
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "events:DescribeRule", "Resource": rule_arns}]}
    iam.put_role_policy(RoleName=role, PolicyName="describe-rules", PolicyDocument=json.dumps(doc))


def _session_client(ctx, role_arn: str):
    """An EventBridge client for a session of ``role_arn``, retrying only trust propagation."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            cred = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    return ctx.client("events", creds={
        "aws_access_key_id": cred["AccessKeyId"],
        "aws_secret_access_key": cred["SecretAccessKey"],
        "aws_session_token": cred["SessionToken"],
    })


def _once_effective(call):
    """``call()`` after a new session and its policy take effect; waits only through those codes."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call()`` raises; a success raises instead."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The RuleArn PutRule returns is the resource IAM authorizes: a policy naming it admits that
    rule and refuses a sibling rule on the same bus until the sibling's own returned ARN is added.
    """
    events = ctx.client("events")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bus = ctx.unique_name("sim2real-xsvc-arnbus")
    bus_arn = events.create_event_bus(Name=bus, Tags=tag)["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    partition = bus_arn.split(":")[1]

    owned, sibling = ctx.unique_name("sim2real-xsvc-owned"), ctx.unique_name("sim2real-xsvc-sibling")
    owned_arn = events.put_rule(Name=owned, EventBusName=bus, EventPattern=_PATTERN,
                                State="DISABLED", Tags=tag)["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=owned, EventBusName=bus),
                             "ResourceNotFoundException"))
    sibling_arn = events.put_rule(Name=sibling, EventBusName=bus, EventPattern=_PATTERN,
                                  State="DISABLED", Tags=tag)["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=sibling, EventBusName=bus),
                             "ResourceNotFoundException"))

    prefix = f"arn:{partition}:events:{ctx.region}:{ctx.account}:rule/{bus}/"
    assert owned_arn == prefix + owned, f"PutRule returned {owned_arn!r}, not the bus-qualified rule ARN"
    assert sibling_arn == prefix + sibling, f"PutRule returned {sibling_arn!r} for the sibling rule"

    role = ctx.unique_name("sim2real-xsvc-rulearn")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    _allow_describe(iam, role, [owned_arn])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="describe-rules"),
                             "NoSuchEntity"))

    reader = _session_client(ctx, role_arn)
    seen = _once_effective(lambda: reader.describe_rule(Name=owned, EventBusName=bus))
    assert seen["Arn"] == owned_arn, f"DescribeRule through the policy gave Arn {seen['Arn']!r}"
    assert seen["EventBusName"] == bus, f"DescribeRule gave EventBusName {seen['EventBusName']!r}"

    got = _refused(lambda: reader.describe_rule(Name=sibling, EventBusName=bus))
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"
    assert got == (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: events:DescribeRule on resource: "
        f"{sibling_arn} because no identity-based policy allows the events:DescribeRule action",
    ), f"DescribeRule of the sibling rule outside the policy gave {got!r}"

    still = events.describe_rule(Name=sibling, EventBusName=bus)
    assert still["Arn"] == sibling_arn, f"the sibling rule read by its owner gave {still['Arn']!r}"

    _allow_describe(iam, role, [owned_arn, sibling_arn])
    admitted = _once_effective(lambda: reader.describe_rule(Name=sibling, EventBusName=bus))
    assert admitted["Arn"] == sibling_arn, (
        f"once its returned ARN is in the policy the sibling read gave {admitted['Arn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
