"""describe-configuration-granted-on-one-arn-denied-on-its-sibling."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-configuration-granted-on-one-arn-denied-on-its-sibling"
GROUP = "authorization"
SERVICES = ["iam", "kafka"]

_PROPERTIES = b"num.partitions=2\n"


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


def _configuration(ctx, kafka, label):
    """A new configuration of this check's own; its delete is registered at once."""
    name = ctx.unique_name(f"sim2real-xsvc-mskscope-{label}-")
    arn = kafka.create_configuration(Name=name, ServerProperties=_PROPERTIES)["Arn"]
    ctx.on_cleanup(_drop_configuration(kafka, arn))
    assert re.fullmatch(
        rf"arn:[^:]+:kafka:{re.escape(ctx.region)}:{ctx.account}:configuration/"
        rf"{re.escape(name)}/[0-9a-f-]+", arn), f"configuration ARN has an unexpected form: {arn!r}"
    return arn


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """kafka:DescribeConfiguration granted on one configuration ARN authorizes only that one: its
    sibling is refused, while a twin role whose grant names both reads the sibling.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_kafka.html
    """
    kafka = ctx.client("kafka")
    iam = ctx.client("iam")
    granted = _configuration(ctx, kafka, "granted")
    sibling = _configuration(ctx, kafka, "sibling")

    def grant(*arns):
        return [{"Effect": "Allow", "Action": "kafka:DescribeConfiguration", "Resource": list(arns)}]

    role = _caller_role(ctx, iam, "scope", grant(granted))
    # A twin made at the same moment whose grant names both configurations.
    twin = _caller_role(ctx, iam, "both", grant(granted, sibling))
    session = "msk-scope-caller"
    as_role = _kafka_as(ctx, role, session)
    as_twin = _kafka_as(ctx, twin, session)

    seen = _once_visible(lambda: as_role.describe_configuration(Arn=granted))
    assert seen["Arn"] == granted, f"granted describe returned {seen['Arn']!r}, expected {granted!r}"

    got = _refused(lambda: as_role.describe_configuration(Arn=sibling))
    caller = role.replace(":iam::", ":sts::", 1).replace(":role/", ":assumed-role/", 1)
    want = ("AccessDeniedException",
            f"User: {caller}/{session} is not authorized to perform: kafka:DescribeConfiguration "
            f"on resource: {sibling} because no identity-based policy allows the "
            "kafka:DescribeConfiguration action")
    assert got == want, f"sibling describe: expected {want!r}, got {got!r}"

    # The refusal is authorization alone: the sibling exists and the caller's own account reads it.
    state = kafka.describe_configuration(Arn=sibling)["State"]
    assert state == "ACTIVE", f"sibling configuration state {state!r}, expected 'ACTIVE'"

    # The twin whose grant also names the sibling sends the identical call and it is answered.
    now = _once_visible(lambda: as_twin.describe_configuration(Arn=sibling))
    assert now["Arn"] == sibling, f"twin's describe returned {now['Arn']!r}, expected {sibling!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
