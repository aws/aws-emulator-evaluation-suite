"""topic-policy-statement-over-200-principals-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-policy-statement-over-200-principals-rejected"
GROUP = "topic-access-policy"
SERVICES = ["sns"]

PRINCIPAL_CAP = 200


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


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; returning normally is a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _one_statement(topic_arn: str, principals: list[str]) -> str:
    """A topic policy whose single Publish statement names ``principals`` as AWS principals."""
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "SessionPublishers",
                "Effect": "Allow",
                "Principal": {"AWS": principals},
                "Action": "sns:Publish",
                "Resource": topic_arn,
            }
        ],
    }
    return json.dumps(doc, separators=(",", ":"))


def _stored_principals(sns, topic_arn: str):
    policy = json.loads(sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]["Policy"])
    return policy["Statement"][0]["Principal"]["AWS"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """One topic policy statement names at most 200 distinct principals: 200 are stored, 201 are
    refused and leave the stored policy as it was, and repeated copies of one principal count once.
    """
    sns = ctx.client("sns")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-sns-prin-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": ctx.account}, "Action": "sts:AssumeRole"}],
    }
    created = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    partition = created["Arn"].split(":")[1]
    owner = f"arn:{partition}:iam::{ctx.account}:root"

    topic = ctx.unique_name("sim2real-sns-prin-t-")
    topic_arn = sns.create_topic(Name=topic, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=topic_arn: sns.delete_topic(TopicArn=a), "NotFound"))

    sessions = [
        f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/publisher-{n:03d}"
        for n in range(PRINCIPAL_CAP + 1)
    ]

    # A just-created role can be unknown to the topic policy validator for a few seconds.
    at_cap = _one_statement(topic_arn, sessions[:PRINCIPAL_CAP])
    for attempt in range(10):
        try:
            sns.set_topic_attributes(TopicArn=topic_arn, AttributeName="Policy", AttributeValue=at_cap)
            break
        except ClientError as exc:
            not_yet = exc.response["Error"]["Message"] == "Invalid parameter: Policy Error: PrincipalNotFound"
            if not not_yet or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))

    stored = _stored_principals(sns, topic_arn)
    assert sorted(stored) == sorted(sessions[:PRINCIPAL_CAP]), (
        f"a {PRINCIPAL_CAP}-principal statement was stored with {len(stored)} principal(s), "
        f"{len(set(stored) & set(sessions[:PRINCIPAL_CAP]))} of them the ones sent"
    )

    over = _one_statement(topic_arn, sessions)
    got = _refused(
        lambda: sns.set_topic_attributes(TopicArn=topic_arn, AttributeName="Policy", AttributeValue=over)
    )
    assert got == ("InvalidParameter", "Invalid parameter: Policy statement with too many principals!"), (
        f"a statement naming {PRINCIPAL_CAP + 1} principals gave {got!r}"
    )
    after = _stored_principals(sns, topic_arn)
    assert sorted(after) == sorted(stored), (
        f"the refused policy replaced the stored one: it now names {len(after)} principal(s), "
        f"expected the {len(stored)} stored before"
    )

    repeated = _one_statement(topic_arn, [owner] * (PRINCIPAL_CAP + 1))
    sns.set_topic_attributes(TopicArn=topic_arn, AttributeName="Policy", AttributeValue=repeated)
    collapsed = _stored_principals(sns, topic_arn)
    assert collapsed == owner, (
        f"{PRINCIPAL_CAP + 1} copies of the owner principal were stored as "
        f"{type(collapsed).__name__} of length {len(collapsed)}, expected the single owner principal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
