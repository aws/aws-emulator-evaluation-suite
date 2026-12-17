"""execute-change-set-deploys-tables-and-parameters-that-read-back."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "execute-change-set-deploys-tables-and-parameters-that-read-back"
GROUP = "deploy"
SERVICES = ["cloudformation", "dynamodb", "ssm"]

_TABLES = 5
_PARAMS = 30
_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})


def _budget_s(ctx, cap, floor=60.0):
    """A wait bound: ``cap`` seconds, cut to what the runner leaves, never below ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - 30.0))


def _template(stack):
    """Five on-demand tables and thirty String parameters, each holding Ref of one table."""
    res = {}
    for t in range(_TABLES):
        res[f"Table{t}"] = {"Type": "AWS::DynamoDB::Table", "Properties": {
            "TableName": f"{stack}-t{t}",
            "BillingMode": "PAY_PER_REQUEST",
            "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
        }}
    for p in range(_PARAMS):
        res[f"Param{p:02d}"] = {"Type": "AWS::SSM::Parameter", "Properties": {
            "Name": f"{stack}-p{p:02d}",
            "Type": "String",
            "Value": {"Ref": f"Table{p % _TABLES}"},
        }}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": res})


def _poll(read, done, budget_s, what):
    """Call ``read()`` until ``done(value)``, backing off from 2 s; return the value."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {value!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _stack_status(cf, stack_id):
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _delete_stack(ctx, cf, stack_id):
    """Delete by StackId once nothing is in flight; raise unless DELETE_COMPLETE."""
    status = _stack_status(cf, stack_id)
    if status == "DELETE_COMPLETE":
        return
    if status != "REVIEW_IN_PROGRESS":
        _poll(lambda: _stack_status(cf, stack_id), _SETTLED.__contains__,
              _budget_s(ctx, 600.0, floor=30.0), "stack before delete")
    cf.delete_stack(StackName=stack_id)
    status = _poll(lambda: _stack_status(cf, stack_id),
                   {"DELETE_COMPLETE", "DELETE_FAILED"}.__contains__,
                   _budget_s(ctx, 600.0, floor=30.0), "stack delete")
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _readable(ssm, names):
    """The subset of ``names`` GetParameters returns, ten at a time."""
    found = set()
    for i in range(0, len(names), 10):
        found |= {p["Name"] for p in ssm.get_parameters(Names=names[i:i + 10])["Parameters"]}
    return found


def _resources(cf, stack_id):
    return [r for page in cf.get_paginator("list_stack_resources").paginate(StackName=stack_id)
            for r in page["StackResourceSummaries"]]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "plane:control",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Executing a CREATE change set of 5 tables and 30 parameters reaches CREATE_COMPLETE.

    Every listed parameter then reads, through SSM, the name of its live on-demand table.
    """
    cf = ctx.client("cloudformation")
    ddb = ctx.client("dynamodb")
    ssm = ctx.client("ssm")
    stack = ctx.unique_name("sim2real-xsvc-cs35-")

    made = {}
    ctx.on_cleanup(lambda: made.get("stack") and _delete_stack(ctx, cf, made["stack"]))
    resp = cf.create_change_set(
        StackName=stack, ChangeSetName="create-all", ChangeSetType="CREATE",
        TemplateBody=_template(stack), Tags=[{"Key": "sim2real", "Value": stack}])
    made["stack"] = resp["StackId"]
    assert f":stack/{stack}/" in resp["StackId"] and ":changeSet/create-all/" in resp["Id"], (
        f"CreateChangeSet ids {resp!r}")
    cs = _poll(lambda: cf.describe_change_set(ChangeSetName=resp["Id"]),
               lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"),
               _budget_s(ctx, 180.0), "change set")
    assert (cs["Status"], cs["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"change set {cs['Status']!r}/{cs['ExecutionStatus']!r}")
    actions = sorted((c["ResourceChange"]["Action"], c["ResourceChange"]["ResourceType"])
                     for c in cf.describe_change_set(ChangeSetName=resp["Id"])["Changes"])
    assert actions == sorted([("Add", "AWS::DynamoDB::Table")] * _TABLES
                             + [("Add", "AWS::SSM::Parameter")] * _PARAMS), f"{actions!r}"

    cf.execute_change_set(ChangeSetName=resp["Id"])
    status = _poll(lambda: _stack_status(cf, made["stack"]), _SETTLED.__contains__,
                   _budget_s(ctx, 600.0), "stack create")
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"
    done = cf.describe_change_set(ChangeSetName=resp["Id"])["ExecutionStatus"]
    assert done == "EXECUTE_COMPLETE", f"ExecutionStatus after create: {done!r}"

    listed = _resources(cf, made["stack"])
    by_id = {r["LogicalResourceId"]: r for r in listed}
    assert len(listed) == _TABLES + _PARAMS, f"ListStackResources listed {len(listed)}"
    for t in range(_TABLES):
        row = by_id[f"Table{t}"]
        assert row["PhysicalResourceId"] == f"{stack}-t{t}", f"table {t}: {row!r}"
        table = ddb.describe_table(TableName=row["PhysicalResourceId"])["Table"]
        got = (table["TableStatus"], table["BillingModeSummary"]["BillingMode"])
        assert got == ("ACTIVE", "PAY_PER_REQUEST"), f"table {t} reads {got!r}"
    pids = {p: by_id[f"Param{p:02d}"]["PhysicalResourceId"] for p in range(_PARAMS)}
    # SSM reads converge after the create; poll until every listed parameter is readable.
    unread = _poll(lambda: sorted(set(pids.values()) - _readable(ssm, list(pids.values()))),
                   lambda m: not m, _budget_s(ctx, 120.0, floor=30.0), "unreadable parameters")
    assert unread == [], f"unreadable parameters {unread!r}"
    for p, pid in pids.items():
        row = by_id[f"Param{p:02d}"]
        assert (row["ResourceType"], row["ResourceStatus"]) == (
            "AWS::SSM::Parameter", "CREATE_COMPLETE"), f"param {p}: {row!r}"
        value = ssm.get_parameter(Name=pid)["Parameter"]
        want = by_id[f"Table{p % _TABLES}"]["PhysicalResourceId"]
        assert (value["Name"], value["Type"], value["Value"]) == (
            f"{stack}-p{p:02d}", "String", want), f"param {p} reads {value!r}"

    _delete_stack(ctx, cf, made["stack"])
    names = [f"{stack}-p{p:02d}" for p in range(_PARAMS)]
    missing = []
    for i in range(0, _PARAMS, 10):
        missing += ssm.get_parameters(Names=names[i:i + 10])["InvalidParameters"]
    assert sorted(missing) == names, f"after delete {len(missing)} of {_PARAMS} params are gone"
    own = {f"{stack}-t{t}" for t in range(_TABLES)}
    left = _poll(lambda: own & {n for page in ddb.get_paginator("list_tables").paginate()
                               for n in page["TableNames"]},
                 lambda found: not found, _budget_s(ctx, 120.0, floor=30.0), "tables listed")
    assert left == set(), f"tables still listed after stack delete: {sorted(left)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
