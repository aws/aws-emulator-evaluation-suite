"""automated-reasoning-policy-cmk-without-caller-kms-permission-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automated-reasoning-policy-cmk-without-caller-kms-permission-rejected"
GROUP = "encryption"
SERVICES = ["bedrock", "kms"]

_TAG = [{"key": "sim2real", "value": CHECK}]

_BEDROCK_ACTIONS = [
    "bedrock:CreateAutomatedReasoningPolicy",
    "bedrock:GetAutomatedReasoningPolicy",
    "bedrock:DeleteAutomatedReasoningPolicy",
    "bedrock:TagResource",
]


def _definition() -> dict:
    return {
        "version": "1.0",
        "types": [],
        "variables": [
            {"name": "seatsBooked", "type": "INT", "description": "Seats reserved on a flight."},
            {"name": "overbooked", "type": "BOOL", "description": "Whether a flight is overbooked."},
        ],
        "rules": [
            {
                "id": "S20000000001",
                "expression": "(=> (> seatsBooked 180) overbooked)",
                "alternateExpression": "More than 180 booked seats means the flight is overbooked.",
            },
        ],
    }


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _delete_policy_and_wait(bedrock, policy_arn: str) -> None:
    """Delete the policy, then poll until a read reports it gone."""
    try:
        bedrock.delete_automated_reasoning_policy(policyArn=policy_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 60
    while True:
        try:
            bedrock.get_automated_reasoning_policy(policyArn=policy_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("policy still readable 60 s after its delete")
        time.sleep(2)


def _with_backoff(fn, *retry_codes: str, attempts: int = 8):
    """Call ``fn``, retrying only ``retry_codes`` (IAM propagation) with exponential backoff."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in retry_codes or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16)
    raise AssertionError("unreachable")


def _policy_names(bedrock) -> set:
    names = set()
    for page in bedrock.get_paginator("list_automated_reasoning_policies").paginate():
        names.update(p["name"] for p in page["automatedReasoningPolicySummaries"])
    return names


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """Bedrock uses a policy's customer key with the caller's own permissions: a caller allowed
    to create policies but not to use the key is refused, and granting it the key admits the call.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/create-automated-reasoning-policy.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    bedrock = ctx.client("bedrock")

    key = kms.create_key(
        Description="sim2real automated reasoning policy key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(lambda k=key_id: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))

    role = ctx.unique_name("sim2real-xsvc-arcaller-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="bedrock-policies",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": _BEDROCK_ACTIONS, "Resource": "*"}],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="bedrock-policies"),
            "NoSuchEntity",
        )
    )

    session = _with_backoff(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="arpolicy")["Credentials"],
        "AccessDenied",
    )
    caller = ctx.client(
        "bedrock",
        creds={
            "aws_access_key_id": session["AccessKeyId"],
            "aws_secret_access_key": session["SecretAccessKey"],
            "aws_session_token": session["SessionToken"],
        },
    )

    # Positive control: the same caller creates a policy under the service-owned key.
    control = _with_backoff(
        lambda: caller.create_automated_reasoning_policy(
            name=ctx.unique_name("sim2real-xsvc-arctl-"), policyDefinition=_definition(), tags=_TAG
        ),
        "AccessDeniedException",
        "UnrecognizedClientException",
    )
    ctx.on_cleanup(lambda p=control["policyArn"]: _delete_policy_and_wait(bedrock, p))

    name = ctx.unique_name("sim2real-xsvc-arpol-")

    def create_with_key():
        return caller.create_automated_reasoning_policy(
            name=name, policyDefinition=_definition(), kmsKeyId=key_arn, tags=_TAG
        )

    got = _refusal(create_with_key)
    assert got == (
        "AccessDeniedException",
        "The role you provided doesn't have permissions to access the KMS key you provided. "
        "Check your permissions and try again.",
    ), f"refusal was {got!r}"
    assert name not in _policy_names(bedrock), "a refused create still left a policy behind"

    iam.put_role_policy(
        RoleName=role,
        PolicyName="key-use",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"],
                        "Resource": key_arn,
                    }
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="key-use"),
            "NoSuchEntity",
        )
    )

    created = _with_backoff(create_with_key, "AccessDeniedException")
    policy_arn = created["policyArn"]
    ctx.on_cleanup(lambda p=policy_arn: _delete_policy_and_wait(bedrock, p))
    read = bedrock.get_automated_reasoning_policy(policyArn=policy_arn)
    assert read.get("kmsKeyArn") == key_arn, (
        f"admitted policy reports kmsKeyArn {read.get('kmsKeyArn')!r}, expected the granted key"
    )
    assert read["name"] == name, f"admitted policy is named {read['name']!r}, expected {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
