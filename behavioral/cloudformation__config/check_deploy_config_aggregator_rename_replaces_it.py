"""deploy-config-aggregator-rename-replaces-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-config-aggregator-rename-replaces-it"
GROUP = "deploy"
SERVICES = ["cloudformation", "config"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_LABEL = {"Key": "sim2real-aggregator", "Value": "rename"}


_NO_AGGREGATOR = (
    "NoSuchConfigurationAggregatorException",
    "The configuration aggregator does not exist. Check the configuration aggregator name "
    "and try again.",
)


def _aggregator_template(name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Agg": {
                "Type": "AWS::Config::ConfigurationAggregator",
                "Properties": {
                    "ConfigurationAggregatorName": name,
                    "AccountAggregationSources": [{
                        "AccountIds": [{"Ref": "AWS::AccountId"}],
                        "AwsRegions": [{"Ref": "AWS::Region"}],
                    }],
                    "Tags": [_LABEL],
                },
            },
        },
        "Outputs": {
            "AggRef": {"Value": {"Ref": "Agg"}},
            "AggArn": {"Value": {"Fn::GetAtt": ["Agg", "ConfigurationAggregatorArn"]}},
        },
    })


def _update_preview(cf, stack_id: str, template: str, name: str) -> dict:
    """Create an UPDATE change set and poll it (2 s, bounded) until it is ready or FAILED."""
    change_set_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName=name, ChangeSetType="UPDATE", TemplateBody=template,
    )["Id"]
    deadline = time.monotonic() + 120.0
    while True:
        change_set = cf.describe_change_set(ChangeSetName=change_set_id)
        if change_set["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return change_set
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {change_set['Status']!r} after 120s")
        time.sleep(2)


def _listed_names(config, *names: str) -> list[str]:
    """The aggregator names among ``names`` that an unfiltered, paginated listing returns."""
    pages = config.get_paginator("describe_configuration_aggregators").paginate()
    return sorted(
        a["ConfigurationAggregatorName"] for page in pages
        for a in page["ConfigurationAggregators"] if a["ConfigurationAggregatorName"] in names
    )


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Renaming a stack's ConfigurationAggregator replaces it: a new ARN under the new name.

    The change set marks the name as always recreating; Config then knows only the new name,
    with the same sources and tags, and the old name answers not-found.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-config-configurationaggregator.html
    """
    cf = ctx.client("cloudformation")
    config = ctx.client("config")
    stack = ctx.unique_name("sim2real-aggname-")
    old_name = ctx.unique_name("sim2real-aggname-a-")
    new_name = ctx.unique_name("sim2real-aggname-b-")

    stack_id = create_stack(ctx, cf, stack, _aggregator_template(old_name))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    before = stack_outputs(cf, stack_id)
    assert before["AggRef"] == old_name, f"Ref {before['AggRef']!r}, expected {old_name!r}"
    listed = until(lambda: _listed_names(config, old_name, new_name), bool)
    assert listed == [old_name], f"listing holds {listed!r}, expected only {old_name!r}"
    original = config.describe_configuration_aggregators(
        ConfigurationAggregatorNames=[old_name]
    )["ConfigurationAggregators"][0]
    assert original["ConfigurationAggregatorArn"] == before["AggArn"], (
        "GetAtt ConfigurationAggregatorArn differs from Config's ARN for the aggregator"
    )

    preview = _update_preview(cf, stack_id, _aggregator_template(new_name), "sim2real-rename")
    assert preview["Status"] == "CREATE_COMPLETE", (
        f"change set ended {preview['Status']!r}: {preview.get('StatusReason')!r}"
    )
    rows = [
        (c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
         c["ResourceChange"].get("Replacement"),
         sorted((d["Target"]["Attribute"], d["Target"].get("Name"),
                 d["Target"].get("RequiresRecreation")) for d in c["ResourceChange"]["Details"]))
        for c in preview["Changes"]
    ]
    want = [("Agg", "Modify", "True", [("Properties", "ConfigurationAggregatorName", "Always")])]
    assert rows == want, f"change set rows {rows!r}, expected {want!r}"

    cf.execute_change_set(ChangeSetName=preview["ChangeSetId"])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"rename ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Agg')!r}"
    )
    after = stack_outputs(cf, stack_id)
    assert after["AggRef"] == new_name, f"Ref {after['AggRef']!r}, expected {new_name!r}"
    assert after["AggArn"] != before["AggArn"], "a replaced aggregator must carry a new ARN"

    listed = until(lambda: _listed_names(config, old_name, new_name), lambda r: r == [new_name])
    assert listed == [new_name], f"listing holds {listed!r}, expected only {new_name!r}"
    expect_error(
        lambda: config.describe_configuration_aggregators(ConfigurationAggregatorNames=[old_name]),
        *_NO_AGGREGATOR,
    )
    renamed = config.describe_configuration_aggregators(
        ConfigurationAggregatorNames=[new_name]
    )["ConfigurationAggregators"][0]
    assert renamed["ConfigurationAggregatorArn"] == after["AggArn"], (
        "GetAtt ConfigurationAggregatorArn differs from Config's ARN for the renamed aggregator"
    )
    assert renamed["AccountAggregationSources"] == original["AccountAggregationSources"], (
        "the replacement must aggregate the same sources: AwsRegions "
        f"{renamed['AccountAggregationSources'][0].get('AwsRegions')!r} vs "
        f"{original['AccountAggregationSources'][0].get('AwsRegions')!r}"
    )
    new_tags = {
        t["Key"]: t["Value"]
        for t in config.list_tags_for_resource(ResourceArn=after["AggArn"])["Tags"]
        if not t["Key"].startswith("aws:")
    }
    assert new_tags == {"sim2real": stack, _LABEL["Key"]: _LABEL["Value"]}, (
        f"tags on the renamed aggregator {new_tags!r}"
    )

    delete_stack(cf, stack_id)
    expect_error(
        lambda: config.describe_configuration_aggregators(ConfigurationAggregatorNames=[new_name]),
        *_NO_AGGREGATOR,
    )
    listed = _listed_names(config, old_name, new_name)
    assert listed == [], f"after the stack delete the listing still holds {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
