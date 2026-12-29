"""update-configuration-without-the-action-denied-and-revision-unchanged."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-without-the-action-denied-and-revision-unchanged"
GROUP = "authorization"
SERVICES = ["iam", "kafka"]

_FIRST = b"auto.create.topics.enable=false\nlog.retention.hours=24\n"
_SECOND = b"auto.create.topics.enable=false\nlog.retention.hours=48\n"
_READS = ["kafka:DescribeConfiguration", "kafka:DescribeConfigurationRevision",
          "kafka:ListConfigurationRevisions"]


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


def _revisions(kafka, arn):
    """Every revision number of configuration ``arn``, across all pages."""
    numbers, token = [], None
    while True:
        page = kafka.list_configuration_revisions(Arn=arn, **({"NextToken": token} if token else {}))
        numbers += [r["Revision"] for r in page.get("Revisions", [])]
        token = page.get("NextToken")
        if not token:
            return numbers


def _settled(read, want, budget_s=60.0):
    """``read()`` repeated until it equals ``want`` or the budget ends; returns the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role holding only read actions on an MSK configuration is refused UpdateConfiguration and
    no revision is added; a twin role that also holds the action adds revision 2.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_kafka.html
    """
    kafka = ctx.client("kafka")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-mskcfg-")
    created = kafka.create_configuration(Name=name, ServerProperties=_FIRST,
                                         Description="update authorization subject")
    arn = created["Arn"]
    ctx.on_cleanup(_drop_configuration(kafka, arn))
    partition = arn.split(":")[1]
    assert re.fullmatch(
        rf"arn:{partition}:kafka:{re.escape(ctx.region)}:{ctx.account}:configuration/"
        rf"{re.escape(name)}/[0-9a-f-]+", arn), f"configuration ARN has an unexpected form: {arn!r}"
    assert created["LatestRevision"]["Revision"] == 1, f"new configuration: {created['LatestRevision']!r}"

    reader = _caller_role(ctx, iam, "read", [{"Effect": "Allow", "Action": _READS, "Resource": arn}])
    writer = _caller_role(ctx, iam, "write", [
        {"Effect": "Allow", "Action": _READS + ["kafka:UpdateConfiguration"], "Resource": arn}])
    session = "msk-config-caller"
    as_reader = _kafka_as(ctx, reader, session)
    as_writer = _kafka_as(ctx, writer, session)

    # Positive control for the reader: its grant is effective before its refusal is read.
    seen = _once_visible(lambda: as_reader.describe_configuration(Arn=arn))
    assert seen["Arn"] == arn, f"reader described {seen['Arn']!r}, expected {arn!r}"

    got = _refused(lambda: as_reader.update_configuration(Arn=arn, ServerProperties=_SECOND))
    caller = reader.replace(":iam::", ":sts::", 1).replace(":role/", ":assumed-role/", 1)
    want = ("AccessDeniedException",
            f"User: {caller}/{session} is not authorized to perform: kafka:UpdateConfiguration "
            f"on resource: {arn} because no identity-based policy allows the "
            "kafka:UpdateConfiguration action")
    assert got == want, f"reader's UpdateConfiguration: expected {want!r}, got {got!r}"

    # The refused update left the configuration at its first revision.
    after = kafka.describe_configuration(Arn=arn)["LatestRevision"]["Revision"]
    assert after == 1, f"LatestRevision after the refused update: {after!r}, expected 1"
    kept = _revisions(kafka, arn)
    assert kept == [1], f"revisions after the refusal: {kept!r}, expected [1]"

    # The twin that holds kafka:UpdateConfiguration sends the identical request and it lands.
    updated = _once_visible(lambda: as_writer.update_configuration(Arn=arn, ServerProperties=_SECOND))
    assert (updated["Arn"], updated["LatestRevision"]["Revision"]) == (arn, 2), (
        f"writer's update answered {updated!r}")
    listed = _settled(lambda: sorted(_revisions(kafka, arn)), [1, 2])
    assert listed == [1, 2], f"revisions after the writer's update: {listed!r}"
    second = kafka.describe_configuration_revision(Arn=arn, Revision=2)["ServerProperties"]
    first = kafka.describe_configuration_revision(Arn=arn, Revision=1)["ServerProperties"]
    assert (first, second) == (_FIRST, _SECOND), f"revision contents: {(first, second)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
