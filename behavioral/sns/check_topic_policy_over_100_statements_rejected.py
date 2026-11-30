"""topic-policy-over-100-statements-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-policy-over-100-statements-rejected"
GROUP = "topic-access-policy"
SERVICES = ["sns"]

STATEMENT_LIMIT = 100


def _drop_topic(sns, arn):
    """DeleteTopic for ``arn``; any error other than the topic being gone raises."""

    def undo() -> None:
        try:
            sns.delete_topic(TopicArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFound":
                raise

    return undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {outcome!r}")


def _policy(topic_arn: str, principal: str, count: int) -> str:
    """A topic policy of ``count`` distinct Allow statements, each naming one action."""
    actions = ["sns:Publish", "sns:Subscribe", "sns:GetTopicAttributes", "sns:ListSubscriptionsByTopic"]
    body = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": f"Grant{n:03d}",
                "Effect": "Allow",
                "Principal": {"AWS": principal},
                "Action": actions[n % len(actions)],
                "Resource": topic_arn,
            }
            for n in range(count)
        ],
    }
    return json.dumps(body, separators=(",", ":"))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A topic policy may hold at most 100 statements: 100 is stored, 101 is refused and the
    stored policy stays the 100-statement one.
    """
    sns = ctx.client("sns")
    name = ctx.unique_name("sim2real-sns-stmt-")
    arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_drop_topic(sns, arn))
    partition = arn.split(":")[1]
    principal = f"arn:{partition}:iam::{ctx.account}:root"

    at_limit = _policy(arn, principal, STATEMENT_LIMIT)
    sns.set_topic_attributes(TopicArn=arn, AttributeName="Policy", AttributeValue=at_limit)
    stored = json.loads(sns.get_topic_attributes(TopicArn=arn)["Attributes"]["Policy"])
    assert len(stored["Statement"]) == STATEMENT_LIMIT, (
        f"a {STATEMENT_LIMIT}-statement policy was stored with {len(stored['Statement'])} statements"
    )

    over = _policy(arn, principal, STATEMENT_LIMIT + 1)
    got = _refusal(
        lambda: sns.set_topic_attributes(TopicArn=arn, AttributeName="Policy", AttributeValue=over)
    )
    assert got == ("InvalidParameter", "Invalid parameter: Policy contains too many statements!"), (
        f"a {STATEMENT_LIMIT + 1}-statement policy: unexpected refusal {got!r}"
    )

    after = json.loads(sns.get_topic_attributes(TopicArn=arn)["Attributes"]["Policy"])
    assert after == stored, (
        f"the refused policy changed the stored one: it now has {len(after.get('Statement', []))} statements"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
