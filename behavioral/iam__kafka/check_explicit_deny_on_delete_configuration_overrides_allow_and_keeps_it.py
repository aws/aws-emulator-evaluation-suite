"""explicit-deny-on-delete-configuration-overrides-allow-and-keeps-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "explicit-deny-on-delete-configuration-overrides-allow-and-keeps-it"
GROUP = "authorization"
SERVICES = ["iam", "kafka"]

_PROPERTIES = b"default.replication.factor=2\n"


def _undo(delete, *gone_codes):
    """Cleanup calling ``delete()``; only the resource's own not-found codes count as done."""

    def run_delete() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_delete


def _drop_configuration(kafka, arn):
    """Cleanup deleting configuration ``arn``; one already gone is done, any other refusal raises."""

    def run_delete() -> None:
        try:
            kafka.delete_configuration(Arn=arn)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "NotFoundException":
                return
            if (err["Code"], err.get("Message")) == ("BadRequestException",
                                                     "Configuration ARN does not exist."):
                return
            raise

    return run_delete


def _refused(call):
    """``(code, message)`` the call is refused with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _once_visible(call):
    """``call()``, repeated while IAM has not yet made a fresh grant or role effective."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "AccessDeniedException") \
                    or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 16))
    raise AssertionError("unreachable")


def _caller_role(ctx, iam, label, statements):
    """A role this account may assume, holding ``statements`` inline; deletes registered."""
    name = ctx.unique_name(f"sim2real-xsvc-mskcfg-{label}-")[:64]
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}]}
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(name)}", role_arn), (
        f"role ARN has an unexpected form: {role_arn!r}")
    iam.put_role_policy(RoleName=name, PolicyName="kafka-access", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_undo(lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="kafka-access"),
                         "NoSuchEntity"))
    return role_arn


def _kafka_as(ctx, role_arn, session):
    """A Kafka client acting as ``role_arn`` under ``session``."""
    sts = ctx.client("sts")
    creds = _once_visible(lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session))
    c = creds["Credentials"]
    return ctx.client("kafka", creds={"aws_access_key_id": c["AccessKeyId"],
                                      "aws_secret_access_key": c["SecretAccessKey"],
                                      "aws_session_token": c["SessionToken"]})


def _gone(kafka, arn, budget_s=120.0):
    """The first ``(code, message)`` DescribeConfiguration refuses a deleted ``arn`` with."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = kafka.describe_configuration(Arn=arn)["State"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"configuration still {state!r} {budget_s:.0f}s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An explicit Deny on kafka:DeleteConfiguration for one ARN overrides an Allow on every ARN:
    the delete is refused and the configuration stays ACTIVE, while a twin role without the Deny deletes it.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
    """
    kafka = ctx.client("kafka")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-mskdeny-")
    arn = kafka.create_configuration(Name=name, ServerProperties=_PROPERTIES)["Arn"]
    ctx.on_cleanup(_drop_configuration(kafka, arn))
    assert re.fullmatch(
        rf"arn:[^:]+:kafka:{re.escape(ctx.region)}:{ctx.account}:configuration/"
        rf"{re.escape(name)}/[0-9a-f-]+", arn), f"configuration ARN has an unexpected form: {arn!r}"

    allow = {"Effect": "Allow", "Action": ["kafka:DescribeConfiguration", "kafka:DeleteConfiguration"],
             "Resource": "*"}
    deny = {"Effect": "Deny", "Action": "kafka:DeleteConfiguration", "Resource": arn}
    role = _caller_role(ctx, iam, "deny", [allow, deny])
    # A twin made at the same moment that holds the same Allow and no Deny.
    twin = _caller_role(ctx, iam, "allow", [allow])
    session = "msk-deny-caller"
    as_role = _kafka_as(ctx, role, session)
    as_twin = _kafka_as(ctx, twin, session)

    # The Allow is effective (the describe passes) before the Deny's refusal is read.
    seen = _once_visible(lambda: as_role.describe_configuration(Arn=arn))
    assert seen["Arn"] == arn, f"describe as the role returned {seen['Arn']!r}, expected {arn!r}"

    got = _refused(lambda: as_role.delete_configuration(Arn=arn))
    caller = role.replace(":iam::", ":sts::", 1).replace(":role/", ":assumed-role/", 1)
    want = ("AccessDeniedException",
            f"User: {caller}/{session} is not authorized to perform: kafka:DeleteConfiguration "
            f"on resource: {arn} with an explicit deny in an identity-based policy")
    assert got == want, f"denied delete: expected {want!r}, got {got!r}"
    state = kafka.describe_configuration(Arn=arn)["State"]
    assert state == "ACTIVE", f"configuration state after the denied delete {state!r}, expected 'ACTIVE'"

    # The twin without the Deny sends the identical delete, and the configuration goes away.
    deleted = _once_visible(lambda: as_twin.delete_configuration(Arn=arn))
    assert (deleted["Arn"], deleted["State"]) == (arn, "DELETING"), f"delete answered {deleted!r}"
    missing = _gone(kafka, arn)
    want_missing = ("BadRequestException", "Configuration ARN does not exist.")
    assert missing == want_missing, f"read after delete: expected {want_missing!r}, got {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
