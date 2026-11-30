"""put-resource-policy-over-51200-characters-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-resource-policy-over-51200-characters-rejected"
GROUP = "resource-policy"
SERVICES = ["logs"]

_LIMIT = 51200
_FORMER = 5120
_OVER_MESSAGE = (
    "1 validation error detected: Value at 'policyDocument' failed to satisfy constraint: "
    f"Member must have length less than or equal to {_LIMIT}"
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


def _policy_of_length(account: str, group_arn: str, length: int) -> str:
    """A delivery grant on one log group, its statement id padded so the document is ``length`` chars."""

    def render(sid: str) -> str:
        return json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": sid,
                "Effect": "Allow",
                "Principal": {"Service": "delivery.logs.amazonaws.com"},
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"{group_arn}:log-stream:*",
                "Condition": {"StringEquals": {"aws:SourceAccount": account}},
            }],
        }, separators=(",", ":"))

    base = len(render(""))
    doc = render("S" * (length - base))
    assert len(doc) == length, f"built a {len(doc)}-character document, wanted {length}"
    return doc


def _named(logs, name: str) -> list:
    """The account-scoped resource policies called ``name``."""
    found, token = [], None
    while True:
        kw = {"nextToken": token} if token else {}
        resp = logs.describe_resource_policies(**kw)
        found += [p for p in resp.get("resourcePolicies", []) if p["policyName"] == name]
        token = resp.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control",
      "resource:account-singleton:logs-resource-policy")
def run(ctx) -> None:
    """An account resource policy past 5120 characters and one of exactly 51200 are stored verbatim;
    one character more is refused and leaves the stored document unchanged.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutResourcePolicy.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-rplimit-")
    policy = ctx.unique_name("sim2real-behav-rplimit-")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    listed = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
    mine = [g["arn"] for g in listed if g["logGroupName"] == group]
    assert len(mine) == 1 and mine[0].endswith(":*"), f"log group listed {len(mine)} time(s)"
    group_arn = mine[0][: -len(":*")]

    past_former = _policy_of_length(ctx.account, group_arn, _FORMER + 1)
    logs.put_resource_policy(policyName=policy, policyDocument=past_former)
    ctx.on_cleanup(_teardown(lambda: logs.delete_resource_policy(policyName=policy),
                             "ResourceNotFoundException"))
    first = _named(logs, policy)
    assert len(first) == 1 and first[0]["policyDocument"] == past_former, (
        f"a {_FORMER + 1}-character document was not stored verbatim: {len(first)} found"
    )

    at_limit = _policy_of_length(ctx.account, group_arn, _LIMIT)
    logs.put_resource_policy(policyName=policy, policyDocument=at_limit)
    stored = _named(logs, policy)
    assert len(stored) == 1, f"expected one policy named as written, found {len(stored)}"
    assert stored[0]["policyDocument"] == at_limit, (
        f"stored document has {len(stored[0]['policyDocument'])} characters, not the {_LIMIT} written"
    )

    over = _policy_of_length(ctx.account, group_arn, _LIMIT + 1)
    try:
        logs.put_resource_policy(policyName=policy, policyDocument=over)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"a {_LIMIT + 1}-character policy document was accepted")
    assert got == ("InvalidParameterException", _OVER_MESSAGE), f"refusal was {got!r}"

    after = _named(logs, policy)
    assert len(after) == 1 and after[0]["policyDocument"] == at_limit, (
        f"the refused write changed the stored policy: {len(after)} found, "
        f"lengths {[len(p['policyDocument']) for p in after]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
