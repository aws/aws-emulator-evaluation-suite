"""deploy-aps-resource-policy-grants-query-to-policyless-role-denied-without."""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import ReadOnlyCredentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-aps-resource-policy-grants-query-to-policyless-role-denied-without"
GROUP = "deploy"
SERVICES = ["amp", "cloudformation"]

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


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


# ---- Check-specific: the template, then run(). ----

_SESSION = "sim2real-cfnaps-reader"


def _template(role_arn):
    doc = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": role_arn},
                       "Action": "aps:QueryMetrics", "Resource": "${Shared.Arn}"}],
    })
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Shared": {"Type": "AWS::APS::Workspace", "Properties": {}},
            "Private": {"Type": "AWS::APS::Workspace", "Properties": {}},
            "Grant": {"Type": "AWS::APS::ResourcePolicy", "Properties": {
                "WorkspaceArn": {"Fn::GetAtt": ["Shared", "Arn"]},
                "PolicyDocument": {"Fn::Sub": doc},
            }},
        },
        "Outputs": {
            "SharedId": {"Value": {"Fn::GetAtt": ["Shared", "WorkspaceId"]}},
            "SharedEndpoint": {"Value": {"Fn::GetAtt": ["Shared", "PrometheusEndpoint"]}},
            "PrivateId": {"Value": {"Fn::GetAtt": ["Private", "WorkspaceId"]}},
            "PrivateEndpoint": {"Value": {"Fn::GetAtt": ["Private", "PrometheusEndpoint"]}},
        },
    })


def _delete_role(iam, name):
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _assume(ctx, sts, role_arn):
    """AssumeRole, retrying only the AccessDenied a fresh role's trust policy answers at first."""
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION,
                                   DurationSeconds=900)["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _query(ctx, creds, endpoint):
    """Signed GET <endpoint>api/v1/query?query=vector(5) as ``creds``; (status, body text)."""
    req = AWSRequest(method="GET", url=endpoint.rstrip("/") + "/api/v1/query",
                     params={"query": "vector(5)"})
    SigV4Auth(creds, "aps", ctx.region).add_auth(req)
    prepared = req.prepare()
    target, route = ctx.endpoint_route(prepared.url)
    http_req = urllib.request.Request(target, method="GET", headers=dict(prepared.headers, **route))
    try:
        with urllib.request.urlopen(http_req, timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


_WS_ID = re.compile(r"ws-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:deploy",
      "concern:negative-classes", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A CloudFormation AMP resource policy lets a role with no identity policy query its workspace.

    The same role is refused on a sibling workspace from the same stack that carries no policy.
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-cfnaps-reader-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{sts.get_caller_identity()['Arn'].split(':')[1]}:iam::"
                             f"{ctx.account}:root"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": role}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role))
    # A role that can be assumed is one IAM has propagated, so a policy may name it.
    _assume(ctx, sts, role_arn)

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnaps-grant-"), _template(role_arn))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    events = stack_events(cf, stack_id)
    reasons = [(e["LogicalResourceId"], e.get("ResourceStatusReason")) for e in events
               if e["ResourceStatus"] == "CREATE_FAILED"]
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}: {reasons!r}"
    out = stack_outputs(cf, stack_id)
    shaped = [bool(_WS_ID.fullmatch(out[k])) for k in ("SharedId", "PrivateId")]
    assert shaped == [True, True] and out["SharedId"] != out["PrivateId"], (
        f"GetAtt WorkspaceId values are not two distinct ws-<uuid> ids: {shaped!r}"
    )
    for key in ("Shared", "Private"):
        assert out[f"{key}Endpoint"].endswith(f"/workspaces/{out[key + 'Id']}/"), (
            f"{key} PrometheusEndpoint does not end in /workspaces/<its id>/"
        )

    # Fresh 15-minute credentials for the queries, minted once the stack is up.
    raw = _assume(ctx, sts, role_arn)
    creds = ReadOnlyCredentials(raw["AccessKeyId"], raw["SecretAccessKey"], raw["SessionToken"])

    # The granted workspace answers the role once the policy is in force.
    code, body = until(lambda: _query(ctx, creds, out["SharedEndpoint"]),
                       lambda r: r[0] == 200, timeout_s=180.0)
    parsed = json.loads(body)
    values = [r["value"][1] for r in parsed["data"]["result"]]
    assert (parsed["status"], values) == ("success", ["5"]), f"granted query answered {body!r}"

    # The sibling without a policy refuses the identical request.
    code, body = _query(ctx, creds, out["PrivateEndpoint"])
    partition = stack_id.split(":")[1]
    want = (
        f"User: arn:{partition}:sts::<account>:assumed-role/<name>/{_SESSION} is not authorized "
        f"to perform: aps:QueryMetrics on resource: arn:{partition}:aps:{ctx.region}:<account>:"
        f"workspace/<name> because no identity-based policy allows the aps:QueryMetrics action"
    )
    assert code == 403, f"the policyless workspace answered HTTP {code}: {body!r}"
    message = masked(json.loads(body)["Message"], ctx.account, role, out["PrivateId"])
    assert message == want, f"denial {message!r}, expected {want!r}"

    # Still granted after the refusal: the denial is the missing policy, not the role or session.
    code, body = _query(ctx, creds, out["SharedEndpoint"])
    assert code == 200, f"granted workspace then answered HTTP {code}: {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
