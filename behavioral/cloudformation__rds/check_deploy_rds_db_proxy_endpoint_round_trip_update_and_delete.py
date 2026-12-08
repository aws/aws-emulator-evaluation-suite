"""deploy-rds-db-proxy-endpoint-round-trip-update-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-rds-db-proxy-endpoint-round-trip-update-and-delete"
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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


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


def expect_error(fn, code, message, *names, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``, each run name masked as ``<name>``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for name in sorted(names, key=len, reverse=True):
            text = text.replace(name, "<name>")
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_CREATE_WAIT_S = 1800.0  # a proxy and its endpoint each provision for several minutes
_UPDATE_WAIT_S = 1200.0


def _proxy_estate(proxy, secret):
    """A private two-AZ network, a generated secret, a role RDS assumes and the proxy itself."""
    tag = [{"Key": "sim2real-proxy", "Value": proxy}]
    return {
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {
            "CidrBlock": "10.84.0.0/16", "Tags": tag}},
        "SubnetOne": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.84.10.0/24", "Tags": tag,
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
        "SubnetTwo": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.84.20.0/24", "Tags": tag,
            "AvailabilityZone": {"Fn::Select": [1, {"Fn::GetAZs": ""}]}}},
        "ProxyGroup": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "VpcId": {"Ref": "Net"}, "GroupDescription": "sim2real proxy group", "Tags": tag}},
        "EndpointGroup": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "VpcId": {"Ref": "Net"}, "GroupDescription": "sim2real endpoint group", "Tags": tag}},
        "Creds": {"Type": "AWS::SecretsManager::Secret", "Properties": {
            "Name": secret, "Description": "sim2real proxy credentials",
            "GenerateSecretString": {
                "SecretStringTemplate": json.dumps({"username": "proxyreader"}),
                "GenerateStringKey": "password", "ExcludePunctuation": True,
                "PasswordLength": 24}}},
        "ProxyRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "rds.amazonaws.com"},
                "Action": "sts:AssumeRole"}]},
            "Policies": [{"PolicyName": "read-proxy-secret", "PolicyDocument": {
                "Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
                    "Resource": {"Ref": "Creds"}}]}}]}},
        "Proxy": {"Type": "AWS::RDS::DBProxy", "Properties": {
            "DBProxyName": proxy, "EngineFamily": "POSTGRESQL", "RequireTLS": True,
            "RoleArn": {"Fn::GetAtt": ["ProxyRole", "Arn"]},
            "Auth": [{"AuthScheme": "SECRETS", "IAMAuth": "DISABLED",
                      "SecretArn": {"Ref": "Creds"}}],
            "VpcSubnetIds": [{"Ref": "SubnetOne"}, {"Ref": "SubnetTwo"}],
            "VpcSecurityGroupIds": [{"Ref": "ProxyGroup"}], "Tags": tag}},
    }


def _template(proxy, secret, endpoint, group, label, with_endpoint=True):
    resources = _proxy_estate(proxy, secret)
    outputs = {
        "NetId": {"Value": {"Ref": "Net"}},
        "SubnetOneId": {"Value": {"Ref": "SubnetOne"}},
        "SubnetTwoId": {"Value": {"Ref": "SubnetTwo"}},
        "ProxyGroupId": {"Value": {"Ref": "ProxyGroup"}},
        "EndpointGroupId": {"Value": {"Ref": "EndpointGroup"}},
        "ProxyRef": {"Value": {"Ref": "Proxy"}},
    }
    if with_endpoint:
        resources["Reader"] = {"Type": "AWS::RDS::DBProxyEndpoint", "Properties": {
            "DBProxyName": {"Ref": "Proxy"}, "DBProxyEndpointName": endpoint,
            "TargetRole": "READ_ONLY",
            "VpcSubnetIds": [{"Ref": "SubnetOne"}, {"Ref": "SubnetTwo"}],
            "VpcSecurityGroupIds": [{"Ref": group}],
            "Tags": [{"Key": "sim2real-endpoint", "Value": label}]}}
        outputs.update({
            "ReaderRef": {"Value": {"Ref": "Reader"}},
            "ReaderArn": {"Value": {"Fn::GetAtt": ["Reader", "DBProxyEndpointArn"]}},
            "ReaderHost": {"Value": {"Fn::GetAtt": ["Reader", "Endpoint"]}},
            "ReaderVpc": {"Value": {"Fn::GetAtt": ["Reader", "VpcId"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _custom_endpoints(rds, proxy):
    """The proxy's user-defined endpoints, every page, keyed by name."""
    rows = paginate(rds, "describe_db_proxy_endpoints", "DBProxyEndpoints", DBProxyName=proxy)
    return {e["DBProxyEndpointName"]: e for e in rows if not e.get("IsDefault")}


def _own_tags(rds, arn):
    listed = rds.list_tags_for_resource(ResourceName=arn)["TagList"]
    return {t["Key"]: t["Value"] for t in listed if not t["Key"].startswith("aws:")}


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's proxy endpoint reads back via RDS with its properties, tags, Ref, Arn, host, VPC.

    An in-place update moves its security group and tag on the same endpoint; dropping it removes
    it while the proxy still answers, and the stack delete removes the proxy.
    """
    cf = ctx.client("cloudformation")
    rds = ctx.client("rds")
    stack = ctx.unique_name("sim2real-xsvc-pxe-")
    proxy = ctx.unique_name("sim2real-xsvc-pxy-")
    secret = ctx.unique_name("sim2real-xsvc-pxs-")
    endpoint = ctx.unique_name("sim2real-xsvc-rdr-")

    stack_id = create_stack(ctx, cf, stack,
                            _template(proxy, secret, endpoint, "EndpointGroup", "first"),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_CREATE_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    assert (out["ReaderRef"], out["ProxyRef"]) == (endpoint, proxy), (
        f"Ref values {out['ReaderRef']!r}, {out['ProxyRef']!r}; expected {endpoint!r}, {proxy!r}"
    )

    # Ref against the proxy's own endpoint listing, polled until the endpoint settles available.
    listed = until(lambda: _custom_endpoints(rds, proxy),
                   lambda eps: eps.get(endpoint, {}).get("Status") == "available")
    assert sorted(listed) == [endpoint], f"proxy lists custom endpoints {sorted(listed)!r}"
    ep = listed[endpoint]
    arn_prefix = f"arn:{partition}:rds:{ctx.region}:{ctx.account}:db-proxy-endpoint:"
    assert ep["DBProxyEndpointArn"] == out["ReaderArn"], (
        f"RDS ARN {ep['DBProxyEndpointArn']!r} != GetAtt {out['ReaderArn']!r}"
    )
    assert ep["DBProxyEndpointArn"].startswith(arn_prefix), (
        f"endpoint ARN does not have the db-proxy-endpoint form: {ep['DBProxyEndpointArn']!r}"
    )
    assert (ep["Endpoint"], ep["VpcId"]) == (out["ReaderHost"], out["ReaderVpc"]), (
        f"RDS host/VPC {(ep['Endpoint'], ep['VpcId'])!r}, GetAtt "
        f"{(out['ReaderHost'], out['ReaderVpc'])!r}"
    )
    assert ep["VpcId"] == out["NetId"], f"endpoint VPC {ep['VpcId']!r} is not the stack's VPC"
    assert ep["IsDefault"] is False, f"custom endpoint reads IsDefault {ep['IsDefault']!r}"
    got = {"DBProxyName": ep["DBProxyName"], "TargetRole": ep["TargetRole"],
           "VpcSubnetIds": sorted(ep["VpcSubnetIds"]),
           "VpcSecurityGroupIds": ep["VpcSecurityGroupIds"]}
    want = {"DBProxyName": proxy, "TargetRole": "READ_ONLY",
            "VpcSubnetIds": sorted([out["SubnetOneId"], out["SubnetTwoId"]]),
            "VpcSecurityGroupIds": [out["EndpointGroupId"]]}
    assert got == want, f"endpoint reads {got!r}, template declares {want!r}"
    first_tags = _own_tags(rds, ep["DBProxyEndpointArn"])
    assert first_tags == {"sim2real": stack, "sim2real-endpoint": "first"}, (
        f"endpoint tags {first_tags!r}"
    )
    # The custom endpoint is its own address, distinct from the proxy's default endpoint.
    proxy_row = rds.describe_db_proxies(DBProxyName=proxy)["DBProxies"][0]
    assert proxy_row["Endpoint"] != ep["Endpoint"], (
        f"custom endpoint shares the proxy's default address {proxy_row['Endpoint']!r}"
    )

    # In place: the security group and tag change, the ARN and creation time do not.
    cf.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_IAM"],
                    TemplateBody=_template(proxy, secret, endpoint, "ProxyGroup", "second"))
    status = wait_stack(cf, stack_id, timeout_s=_UPDATE_WAIT_S)
    assert status == "UPDATE_COMPLETE", f"endpoint update ended {status!r}"
    moved = until(lambda: _custom_endpoints(rds, proxy).get(endpoint, {}),
                  lambda e: e.get("VpcSecurityGroupIds") == [out["ProxyGroupId"]]
                  and e.get("Status") == "available")
    same = (moved["DBProxyEndpointArn"], moved["CreatedDate"], moved["Endpoint"])
    assert same == (ep["DBProxyEndpointArn"], ep["CreatedDate"], ep["Endpoint"]), (
        f"update replaced the endpoint: now {same!r}"
    )
    second_tags = until(lambda: _own_tags(rds, ep["DBProxyEndpointArn"]),
                        lambda t: t.get("sim2real-endpoint") == "second")
    assert second_tags == {"sim2real": stack, "sim2real-endpoint": "second"}, (
        f"endpoint tags after update {second_tags!r}"
    )

    # Child first: an update that drops the endpoint removes it while its proxy still answers.
    cf.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_IAM"],
                    TemplateBody=_template(proxy, secret, endpoint, "ProxyGroup", "second",
                                           with_endpoint=False))
    status = wait_stack(cf, stack_id, timeout_s=_UPDATE_WAIT_S)
    assert status == "UPDATE_COMPLETE", f"endpoint-dropping update ended {status!r}"
    gone = ("DBProxyEndpointNotFoundFault", "DBProxyEndpoint '<name>' not found.", endpoint)
    until_raises(lambda: rds.describe_db_proxy_endpoints(DBProxyEndpointName=endpoint),
                 timeout_s=600.0)
    expect_error(lambda: rds.describe_db_proxy_endpoints(DBProxyEndpointName=endpoint), *gone)
    expect_error(lambda: rds.delete_db_proxy_endpoint(DBProxyEndpointName=endpoint), *gone)
    remaining = until(lambda: _custom_endpoints(rds, proxy), lambda eps: endpoint not in eps)
    assert remaining == {}, f"proxy still lists custom endpoints {sorted(remaining)!r}"
    alive = rds.describe_db_proxies(DBProxyName=proxy)["DBProxies"][0]["Status"]
    assert alive == "available", f"proxy reads {alive!r} after its endpoint was dropped"

    delete_stack(cf, stack_id)
    until_raises(lambda: rds.describe_db_proxies(DBProxyName=proxy), timeout_s=600.0)
    expect_error(lambda: rds.describe_db_proxies(DBProxyName=proxy),
                 "DBProxyNotFoundFault", "DBProxy '<name>' not found.", proxy)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
