"""deploy-logs-metric-filter-move-to-missing-log-group-rejected-rolls-back."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-logs-metric-filter-move-to-missing-log-group-rejected-rolls-back"
GROUP = "deploy"
SERVICES = ["cloudformation", "logs"]

_DONE = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}
_PATTERN = '"checkout failed"'


def _body(home: str, filter_name: str, attach_to, extra_group: str | None = None) -> str:
    """A home log group, an optional extra one, and a named filter on ``attach_to``."""
    resources = {
        "Home": {"Type": "AWS::Logs::LogGroup",
                 "Properties": {"LogGroupName": home, "RetentionInDays": 1}},
        "Watcher": {
            "Type": "AWS::Logs::MetricFilter",
            "Properties": {
                "LogGroupName": attach_to,
                "FilterName": filter_name,
                "FilterPattern": _PATTERN,
                "MetricTransformations": [{
                    "MetricName": "CheckoutFailures", "MetricNamespace": f"sim2real/{home}",
                    "MetricValue": "1", "DefaultValue": 0,
                }],
            },
        },
    }
    if extra_group:
        resources["Extra"] = {"Type": "AWS::Logs::LogGroup",
                              "Properties": {"LogGroupName": extra_group, "RetentionInDays": 1}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _wait_stack(cfn, stack_id: str, tries: int = 90) -> str:
    """The stack's status once it is no longer in progress; raises if it never gets there."""
    status = ""
    for _ in range(tries):
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _DONE:
            return status
        time.sleep(5)
    raise AssertionError(f"stack still {status!r} at the end of the wait")


def _remove_stack(cfn, stack_id: str) -> None:
    """DeleteStack by id, then require DELETE_COMPLETE."""
    try:
        cfn.delete_stack(StackName=stack_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
        return
    end = _wait_stack(cfn, stack_id)
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"teardown of the stack ended {end!r}")


def _named_filters(logs, group: str, name: str) -> list[str]:
    """Patterns of the group's filters named exactly ``name``, every page read."""
    out = []
    for page in logs.get_paginator("describe_metric_filters").paginate(
            logGroupName=group, filterNamePrefix=name):
        out.extend(f["filterPattern"] for f in page["metricFilters"] if f["filterName"] == name)
    return out


def _group_exists(logs, name: str) -> bool:
    """Whether DescribeLogGroups lists a group named exactly ``name``."""
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
        if any(g["logGroupName"] == name for g in page["logGroups"]):
            return True
    return False


def _failed_resources(cfn, stack_id: str) -> list[tuple[str, str]]:
    """(logical id, status) of every *_FAILED stack event, oldest first."""
    rows = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        rows.extend((e["LogicalResourceId"], e["ResourceStatus"]) for e in page["StackEvents"]
                    if e["ResourceStatus"].endswith("_FAILED"))
    return list(reversed(rows))


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Moving a named metric filter onto a log group that does not exist fails the replacement and
    rolls back with the filter still on its original group; once the group exists the move works.
    """
    cfn = ctx.client("cloudformation")
    logs = ctx.client("logs")
    stack = ctx.unique_name("sim2real-xsvc-mfmiss-")
    home = f"{stack}-home"
    absent = f"{stack}-later"
    filter_name = f"{stack}-watch"

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_body(home, filter_name, {"Ref": "Home"}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid))
    first = _wait_stack(cfn, stack_id)
    assert first == "CREATE_COMPLETE", f"the starting stack ended {first!r}"
    assert _named_filters(logs, home, filter_name) == [_PATTERN], (
        f"the filter must start on {home!r}: {_named_filters(logs, home, filter_name)!r}"
    )

    # The one broken thing: the new LogGroupName names a group nothing has created.
    cfn.update_stack(StackName=stack_id, TemplateBody=_body(home, filter_name, absent))
    broken = _wait_stack(cfn, stack_id)
    assert broken == "UPDATE_ROLLBACK_COMPLETE", f"the move onto a missing group ended {broken!r}"
    failed = _failed_resources(cfn, stack_id)
    assert failed and {lid for lid, _ in failed} == {"Watcher"}, (
        f"only the filter may fail during the move; failed events {failed!r}"
    )
    assert _named_filters(logs, home, filter_name) == [_PATTERN], (
        f"after rollback the filter must still be on {home!r}: "
        f"{_named_filters(logs, home, filter_name)!r}"
    )
    assert not _group_exists(logs, absent), f"the failed move must not have created {absent!r}"

    # Restore: the same filter properties succeed once the target group is part of the stack.
    cfn.update_stack(StackName=stack_id,
                     TemplateBody=_body(home, filter_name, {"Ref": "Extra"}, extra_group=absent))
    fixed = _wait_stack(cfn, stack_id)
    assert fixed == "UPDATE_COMPLETE", f"the move onto the created group ended {fixed!r}"
    assert _named_filters(logs, absent, filter_name) == [_PATTERN], (
        f"the filter must now be on {absent!r}: {_named_filters(logs, absent, filter_name)!r}"
    )
    assert _named_filters(logs, home, filter_name) == [], (
        f"the filter must have left {home!r}: {_named_filters(logs, home, filter_name)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
