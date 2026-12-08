"""deploy-rds-db-proxy-endpoint-double-hyphen-name-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-rds-db-proxy-endpoint-double-hyphen-name-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "rds"]

# CloudFormation helpers

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack delete
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


# ---- Check-specific: the template, then run(). ----

_STACK_WAIT_S = 1800.0  # the proxy and each endpoint provision for several minutes

# The handler's refusal, masked; the rejected name itself is masked as <name>.
_REFUSED = (
    "1 validation error detected: Value '<name>' at 'dBProxyEndpointName' failed to satisfy "
    "constraint: Member must satisfy regular expression pattern: [a-zA-Z](?:-?[a-zA-Z0-9]+)* "
    "(Service: Rds, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "GeneralServiceException",
)


def _resources(proxy, secret, endpoints):
    """Network, credentials, role and proxy, plus one READ_WRITE endpoint per (logical id, name)."""
    label = [{"Key": "sim2real-proxy", "Value": proxy}]
    subnets = [{"Ref": "SubnetA"}, {"Ref": "SubnetB"}]
    res = {
        "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {
            "CidrBlock": "10.86.0.0/16", "Tags": label}},
        "SubnetA": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": "10.86.1.0/24", "Tags": label,
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
        "SubnetB": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": "10.86.2.0/24", "Tags": label,
            "AvailabilityZone": {"Fn::Select": [1, {"Fn::GetAZs": ""}]}}},
        "Sg": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "GroupDescription": "sim2real proxy sg", "Tags": label}},
        "Secret": {"Type": "AWS::SecretsManager::Secret", "Properties": {
            "Name": secret, "Description": "sim2real proxy login",
            "GenerateSecretString": {
                "SecretStringTemplate": json.dumps({"username": "proxywriter"}),
                "GenerateStringKey": "password", "ExcludePunctuation": True}}},
        "Role": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "rds.amazonaws.com"},
                "Action": "sts:AssumeRole"}]},
            "Policies": [{"PolicyName": "proxy-secret-read", "PolicyDocument": {
                "Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
                    "Resource": {"Ref": "Secret"}}]}}]}},
        "Proxy": {"Type": "AWS::RDS::DBProxy", "Properties": {
            "DBProxyName": proxy, "EngineFamily": "MYSQL", "RequireTLS": True,
            "RoleArn": {"Fn::GetAtt": ["Role", "Arn"]},
            "Auth": [{"AuthScheme": "SECRETS", "IAMAuth": "DISABLED",
                      "SecretArn": {"Ref": "Secret"}}],
            "VpcSubnetIds": subnets, "VpcSecurityGroupIds": [{"Ref": "Sg"}], "Tags": label}},
    }
    for logical, name in endpoints:
        res[logical] = {"Type": "AWS::RDS::DBProxyEndpoint", "Properties": {
            "DBProxyName": {"Ref": "Proxy"}, "DBProxyEndpointName": name,
            "TargetRole": "READ_WRITE", "VpcSubnetIds": subnets,
            "VpcSecurityGroupIds": [{"Ref": "Sg"}]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": res,
                       "Outputs": {"VpcRef": {"Value": {"Ref": "Vpc"}}}})


def _endpoint_names(rds, proxy):
    """Name -> (ARN, CreatedDate, Status) of every user-defined endpoint of the proxy."""
    rows = paginate(rds, "describe_db_proxy_endpoints", "DBProxyEndpoints", DBProxyName=proxy)
    return {r["DBProxyEndpointName"]: (r["DBProxyEndpointArn"], r["CreatedDate"], r["Status"])
            for r in rows if not r.get("IsDefault")}


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack update adding a proxy endpoint whose name has two consecutive hyphens fails.

    RDS refuses that endpoint, the update rolls back with no such endpoint, and the stack's valid
    endpoint on the same proxy stays available and unchanged.
    """
    cf = ctx.client("cloudformation")
    rds = ctx.client("rds")
    stack = ctx.unique_name("sim2real-xsvc-pxn-")
    proxy = ctx.unique_name("sim2real-xsvc-pxyn-")
    secret = ctx.unique_name("sim2real-xsvc-pxsn-")
    valid = ctx.unique_name("sim2real-xsvc-ok-")
    # The legal neighbour of the refused name differs only in its doubled hyphen.
    refused = valid.replace("-ok-", "-ok--")

    stack_id = create_stack(ctx, cf, stack, _resources(proxy, secret, [("Good", valid)]),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_STACK_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    before = until(lambda: _endpoint_names(rds, proxy),
                   lambda eps: eps.get(valid, (None, None, None))[2] == "available")
    assert sorted(before) == [valid], f"control proxy lists endpoints {sorted(before)!r}"

    cf.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_IAM"],
                    TemplateBody=_resources(proxy, secret, [("Good", valid), ("Bad", refused)]))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_WAIT_S)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"update adding the bad endpoint ended {status!r}"
    rows = validation_rows(cf, stack_id)
    assert rows == [], f"refused by early validation, not by RDS: {rows!r}"
    got = handler_reason(failed_reason(stack_events(cf, stack_id), "Bad"), ctx.account, refused)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"

    # Effect absent, control intact: the proxy still lists only the valid endpoint, unchanged.
    after = until(lambda: _endpoint_names(rds, proxy),
                  lambda eps: eps.get(valid, (None, None, None))[2] == "available")
    assert after == before, f"after the rollback the proxy lists {after!r}, before {before!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
