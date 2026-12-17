"""deploy-sam-api-event-long-ids-generate-one-bounded-permission-sid."""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-sam-api-event-long-ids-generate-one-bounded-permission-sid"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

# Fixed literals so both lengths are exact on every target: 42 and 41 characters.
_FN_ID = "InventoryReconciliationNightlyBatchWorker1"
_EVENT_ID = "InventoryReconciliationNightlyBatchRoute1"
_PATH = "/reconcile"
_SRC = "def handler(event, context):\n    return {'statusCode': 200, 'body': 'reconciled'}\n"


def _template() -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Transform": "AWS::Serverless-2016-10-31",
        "Globals": {"Api": {"EndpointConfiguration": "REGIONAL",
                            "Auth": {"DefaultAuthorizer": "AWS_IAM"}}},
        "Resources": {
            "RunRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            _FN_ID: {"Type": "AWS::Serverless::Function", "Properties": {
                "InlineCode": _SRC, "Handler": "index.handler", "Runtime": "python3.12",
                "Role": {"Fn::GetAtt": ["RunRole", "Arn"]},
                "Events": {_EVENT_ID: {"Type": "Api", "Properties": {
                    "Path": _PATH, "Method": "get"}}},
            }},
        },
    })


def _budget(ctx, floor_s: float) -> float:
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - 90.0)


def _settle(cf, stack_id: str, budget_s: float) -> str:
    """Poll DescribeStacks until the stack leaves every *_IN_PROGRESS status; return it."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cf, stack_id: str, budget_s: float) -> None:
    """Wait out any operation in flight, delete, and require DELETE_COMPLETE."""
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "REVIEW_IN_PROGRESS":
        _settle(cf, stack_id, budget_s)
    cf.delete_stack(StackName=stack_id)
    status = _settle(cf, stack_id, budget_s)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _signed_get(ctx, url: str) -> tuple[int | None, str]:
    """(status, body) of a GET signed for execute-api with the runner's own keys."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "no credentials were handed over to sign the stage call"
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(Credentials(key, secret, env.get("AWS_SESSION_TOKEN")), "execute-api",
              ctx.region).add_auth(req)
    import ssl

    tls = ssl.create_default_context(cafile=ctx.http_verify) if isinstance(
        ctx.http_verify, str) else ssl.create_default_context()
    if ctx.http_verify is False:
        tls.check_hostname, tls.verify_mode = False, ssl.CERT_NONE
    call = urllib.request.Request(url, method="GET", headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(call, timeout=20, context=tls) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except (urllib.error.URLError, OSError) as exc:
        return None, repr(exc)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A SAM function with a 42-character id and a 41-character Api event deploys.

    Its one generated AWS::Lambda::Permission is the function's only policy statement, whose Sid
    stays within 100 characters, and a signed GET through the stage reaches the function.

    Reference: https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/sam-property-function-api.html
    """
    assert (len(_FN_ID), len(_EVENT_ID)) == (42, 41), "logical id lengths drifted"
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    stack = ctx.unique_name("sim2real-samperm-")
    held = {}

    def _cleanup():
        if "id" in held:
            _remove_stack(cf, held["id"], _budget(ctx, 120.0))

    ctx.on_cleanup(_cleanup)
    resp = cf.create_change_set(
        StackName=stack, ChangeSetName="sim2real-create", ChangeSetType="CREATE",
        TemplateBody=_template(), Capabilities=["CAPABILITY_IAM", "CAPABILITY_AUTO_EXPAND"],
        Tags=[{"Key": "sim2real", "Value": stack}],
    )
    held["id"] = resp["StackId"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:stack/{stack}/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        held["id"]), "StackId is not a stack ARN of this Region and account"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:changeSet/sim2real-create/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        resp["Id"]), "change set Id is not a change set ARN of this Region and account"
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        cs = cf.describe_change_set(ChangeSetName=resp["Id"])
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r}")
        time.sleep(2)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set {cs['Status']!r}: {cs.get('StatusReason')!r}"
    cf.execute_change_set(ChangeSetName=resp["Id"])
    status = _settle(cf, held["id"], _budget(ctx, 300.0))
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"

    rows = [r for page in cf.get_paginator("list_stack_resources").paginate(StackName=held["id"])
            for r in page["StackResourceSummaries"]]
    perms = [r for r in rows if r["ResourceType"] == "AWS::Lambda::Permission"]
    want_perm = f"{_FN_ID}{_EVENT_ID}PermissionProd"
    assert [p["LogicalResourceId"] for p in perms] == [want_perm], (
        f"generated permissions {[p['LogicalResourceId'] for p in perms]!r}, "
        f"expected [{want_perm!r}]"
    )
    fn_name = next(r["PhysicalResourceId"] for r in rows if r["LogicalResourceId"] == _FN_ID)
    # The function name is <stack cut>-<logical id cut>-<12 random characters>, at most 64.
    parts = re.fullmatch(r"(.+)-([A-Za-z0-9]+)-[A-Za-z0-9]{12}", fn_name)
    assert parts and len(fn_name) <= 64 and stack.startswith(parts[1]) and (
        _FN_ID.startswith(parts[2])), f"function name of {len(fn_name)} characters"
    api_id = next(r["PhysicalResourceId"] for r in rows
                  if r["LogicalResourceId"] == "ServerlessRestApi")
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"rest api id {api_id!r}"

    policy = json.loads(lam.get_policy(FunctionName=fn_name)["Policy"])
    statements = policy["Statement"]
    assert len(statements) == 1, f"{len(statements)} statements: {statements!r}"
    st = statements[0]
    sid = st["Sid"]
    assert sid == perms[0]["PhysicalResourceId"], "the Sid is not the permission's physical id"
    # The name is <stack>-<logical id cut to fit>-<12 random characters>, 100 characters in all.
    kept = 100 - len(stack) - 2 - 12
    form = re.escape(f"{stack}-{want_perm[:kept]}-") + r"[A-Za-z0-9]{12}"
    assert len(sid) == 100 and re.fullmatch(form, sid), (
        f"Sid is {len(sid)} characters: {sid.replace(stack, '<stack>')!r}"
    )
    partition = held["id"].split(":")[1]
    fn_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    source = f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/GET{_PATH}"
    got = (st["Effect"], st["Principal"], st["Action"], st["Resource"], st.get("Condition"))
    want = ("Allow", {"Service": "apigateway.amazonaws.com"}, "lambda:InvokeFunction", fn_arn,
            {"ArnLike": {"AWS:SourceArn": source}})
    assert got == want, f"statement {got!r}, expected {want!r}"

    url = ctx.api_url(api_id, "Prod") + _PATH
    deadline = time.monotonic() + _budget(ctx, 90.0)
    while True:
        code, body = _signed_get(ctx, url)
        if code == 200 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert (code, body) == (200, "reconciled"), f"signed stage GET answered {code!r}: {body[:200]!r}"

    _remove_stack(cf, held["id"], _budget(ctx, 120.0))
    try:
        lam.get_function(FunctionName=fn_name)
    except ClientError as exc:
        err = (exc.response["Error"]["Code"],
               exc.response["Error"]["Message"].replace(ctx.account, "<account>"))
        expected = ("ResourceNotFoundException",
                    f"Function not found: {fn_arn.replace(ctx.account, '<account>')}")
        assert err == expected, f"function read after stack delete {err!r}, expected {expected!r}"
    else:
        raise AssertionError("the function still exists after its stack was deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
