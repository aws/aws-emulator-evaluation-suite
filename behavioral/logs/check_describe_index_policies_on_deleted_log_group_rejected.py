"""describe-index-policies-on-deleted-log-group-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'describe-index-policies-on-deleted-log-group-rejected'
GROUP = 'index-policies'
SERVICES = ['logs']


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _policy_fields(logs, group: str) -> list:
    """The indexed field names DescribeIndexPolicies reports for ``group``'s own policy."""
    policies = logs.describe_index_policies(logGroupIdentifiers=[group])["indexPolicies"]
    return [json.loads(p["policyDocument"]).get("Fields") for p in policies]


def _await_fields(logs, group: str, want: list) -> list:
    """Poll DescribeIndexPolicies until ``group`` reports exactly ``want``."""
    deadline = time.monotonic() + 60
    seen = None
    while time.monotonic() < deadline:
        seen = _policy_fields(logs, group)
        if seen == want:
            return seen
        time.sleep(2)
    raise AssertionError(f"index policies of the group never became {want!r}; last read {seen!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting an index policy leaves its log group describable with no policy, while describing
    the policies of a deleted log group is refused as not found.
    """
    logs = ctx.client("logs")
    kept = ctx.unique_name("sim2real-idxpol-kept-")
    doomed = ctx.unique_name("sim2real-idxpol-gone-")
    document = json.dumps({"Fields": ["orderId", "region"]})
    for group in (kept, doomed):
        logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                                 "ResourceNotFoundException"))
        logs.put_index_policy(logGroupIdentifier=group, policyDocument=document)
        ctx.on_cleanup(_teardown(lambda g=group: logs.delete_index_policy(logGroupIdentifier=g),
                                 "ResourceNotFoundException"))

    for group in (kept, doomed):
        _await_fields(logs, group, [["orderId", "region"]])

    logs.delete_index_policy(logGroupIdentifier=kept)
    _await_fields(logs, kept, [])

    logs.delete_log_group(logGroupName=doomed)
    listed = logs.describe_log_groups(logGroupNamePrefix=doomed)["logGroups"]
    assert all(g["logGroupName"] != doomed for g in listed), (
        f"the deleted log group is still listed: {[g['logGroupName'] for g in listed]!r}"
    )

    code, message = _refusal(lambda: logs.describe_index_policies(logGroupIdentifiers=[doomed]))
    assert (code, message) == ("ResourceNotFoundException", "Log group cannot be found."), (
        f"describing the index policies of a deleted log group returned {(code, message)!r}"
    )

    assert _policy_fields(logs, kept) == [], (
        "control: the live group whose policy was deleted must still describe, with no policy"
    )

    # The same name created again is a new log group: it describes, and inherits no policy.
    logs.create_log_group(logGroupName=doomed, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=doomed),
                             "ResourceNotFoundException"))
    reborn = _policy_fields(logs, doomed)
    assert reborn == [], f"a log group recreated under the same name reported policies {reborn!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
