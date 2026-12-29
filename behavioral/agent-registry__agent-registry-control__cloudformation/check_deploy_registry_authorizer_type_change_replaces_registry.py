"""deploy-registry-authorizer-type-change-replaces-registry."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-registry-authorizer-type-change-replaces-registry"
GROUP = "deploy"
SERVICES = ["agent-registry", "agent-registry-control", "cloudformation"]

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


def _registry_template(registry_name, jwt=None):
    """One registry: AWS_IAM, or CUSTOM_JWT with ``jwt`` = (discovery URL, app client id)."""
    props = {"Name": registry_name, "AuthorizerType": "AWS_IAM"}
    if jwt is not None:
        props["AuthorizerType"] = "CUSTOM_JWT"
        props["DiscoveryConfiguration"] = {"AuthorizerConfiguration": {"CustomJWTAuthorizer": {
            "DiscoveryUrl": jwt[0], "AllowedClients": [jwt[1]]}}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Index": {"Type": "AWS::AgentRegistry::Registry", "Properties": props}},
        "Outputs": {
            "IndexArn": {"Value": {"Ref": "Index"}},
            "IndexId": {"Value": {"Fn::GetAtt": ["Index", "RegistryId"]}},
        },
    })


def _named(arc, name):
    """registryArn of every registry ListRegistries returns under ``name``."""
    return sorted(r["registryArn"] for r in paginate(arc, "list_registries", "registries")
                  if r["name"] == name)


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _bearer_search(ctx, endpoint, token, registry_id):
    """(HTTP status, JSON body) of SearchDiscoverableRegistryRecords sent with a bearer token."""
    request = urllib.request.Request(
        f"{endpoint}/discoverable-records-search", method="POST",
        data=json.dumps({"searchQuery": "agent", "registryIds": [registry_id]}).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(request, timeout=30,
                                    context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _drop_pool(idp, pool_id):
    def undo():
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane",
      "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Switching a stack registry from AWS_IAM to CUSTOM_JWT replaces it: the new registry refuses
    a SigV4 search with AccessDeniedException and serves a bearer token of its allowed client.
    """
    cfn = ctx.client("cloudformation")
    arc = ctx.client("agent-registry-control")
    ar = ctx.client("agent-registry")
    idp = ctx.client("cognito-idp")
    stack = ctx.unique_name("sim2real-xsvc-arjwt-")
    registry_name = ctx.unique_name("sim2real-xsvc-arjwt-reg-")

    # The pool's cleanup runs after the stack's, so no live registry trusts a deleted issuer.
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-arjwt-pool-"),
        UserPoolTags={"sim2real": stack}, DeletionProtection="INACTIVE",
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), f"pool id {pool_id!r}"
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-registry-consumer",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[a-z0-9]{1,128}", client_id), f"app client id {client_id!r}"
    user, password = "registry-reader", f"Rr-{ctx.unique_name('')[-12:]}-9a!"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=password,
                                Permanent=True)
    token = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": password},
    )["AuthenticationResult"]["AccessToken"]
    assert token.count(".") == 2, "the access token is not a three-part JWT"
    discovery = (f"https://cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"
                 "/.well-known/openid-configuration")

    stack_id = create_stack(ctx, cfn, stack, _registry_template(registry_name))
    status = wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}")
    first = stack_outputs(cfn, stack_id)
    partition = stack_id.split(":")[1]
    assert first["IndexArn"] == (f"arn:{partition}:agent-registry:{ctx.region}:{ctx.account}"
                                 f":registry/{first['IndexId']}"), f"outputs {first!r}"
    before = arc.get_registry(registryId=first["IndexId"])["discoveryConfiguration"]
    assert before == {"authorizerType": "AWS_IAM"}, f"initial discovery config {before!r}"
    found = ar.search_discoverable_registry_records(
        searchQuery="agent", registryIds=[first["IndexId"]])["registryRecords"]
    assert found == [], f"SigV4 search of the empty IAM registry returned {found!r}"

    # AuthorizerType is create-only: the change must build a new registry under the same name.
    cfn.update_stack(StackName=stack_id, TemplateBody=_registry_template(
        registry_name, (discovery, client_id)))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"authorizer update ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}")
    second = stack_outputs(cfn, stack_id)
    assert second["IndexId"] != first["IndexId"], (
        f"the registry kept its id {first['IndexId']!r} across an authorizer change")
    assert second["IndexArn"] == (f"arn:{partition}:agent-registry:{ctx.region}:{ctx.account}"
                                  f":registry/{second['IndexId']}"), f"outputs {second!r}"
    after = arc.get_registry(registryId=second["IndexId"])
    got = (after["name"], after["discoveryConfiguration"])
    want = (registry_name, {"authorizerType": "CUSTOM_JWT", "authorizerConfiguration": {
        "customJWTAuthorizer": {"discoveryUrl": discovery, "allowedClients": [client_id]}}})
    assert got == want, f"replacement registry reads {got!r}, expected {want!r}"
    listed = until(lambda: _named(arc, registry_name), lambda arns: arns == [second["IndexArn"]])
    assert listed == [second["IndexArn"]], f"ListRegistries under the name: {listed!r}"
    expect_error(lambda: arc.get_registry(registryId=first["IndexId"]),
                 "ResourceNotFoundException", f"Registry with ARN {first['IndexId']} not found.")

    # The replacement enforces its own authorizer on the discovery plane.
    expect_error(lambda: ar.search_discoverable_registry_records(
        searchQuery="agent", registryIds=[second["IndexId"]]), "AccessDeniedException",
        "Access denied: the authentication type does not match the registry's authorizer "
        "configuration")
    endpoint = ctx.service_url(f"https://agent-registry.{ctx.region}.api.aws")
    code, body = _bearer_search(ctx, endpoint, token, second["IndexId"])
    assert (code, body.get("registryRecords")) == (200, []), (
        f"bearer search of the JWT registry answered {code}: {body!r}")

    delete_stack(cfn, stack_id)
    until_raises(lambda: arc.get_registry(registryId=second["IndexId"]))
    expect_error(lambda: arc.get_registry(registryId=second["IndexId"]),
                 "ResourceNotFoundException", f"Registry with ARN {second['IndexId']} not found.")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
