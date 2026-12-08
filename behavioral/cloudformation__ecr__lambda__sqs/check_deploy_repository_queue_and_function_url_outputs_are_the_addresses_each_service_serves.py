"""deploy-repository-queue-and-function-url-outputs-are-the-addresses-each-service-serves."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlencode, urlsplit

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-repository-queue-and-function-url-outputs-are-the-addresses-each-service-serves"
GROUP = "deploy"
SERVICES = ["cloudformation", "ecr", "lambda", "sqs"]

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


_HANDLER = """import json


def handler(event, context):
    probe = (event.get("queryStringParameters") or {}).get("probe")
    return {"statusCode": 200, "headers": {"content-type": "application/json"},
            "body": json.dumps({"probe": probe, "method": event["requestContext"]["http"]["method"]})}
"""


def _template(repo, queue, function):
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Repository": {"Type": "AWS::ECR::Repository", "Properties": {
                "RepositoryName": repo, "EmptyOnDelete": True,
            }},
            "Queue": {"Type": "AWS::SQS::Queue", "Properties": {
                "QueueName": queue, "MessageRetentionPeriod": 300,
            }},
            "Role": {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": trust}},
            "Function": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": function, "Runtime": "python3.13", "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["Role", "Arn"]}, "Timeout": 10, "MemorySize": 128,
                "Code": {"ZipFile": _HANDLER},
            }},
            "Url": {"Type": "AWS::Lambda::Url", "Properties": {
                "TargetFunctionArn": {"Fn::GetAtt": ["Function", "Arn"]}, "AuthType": "AWS_IAM",
            }},
        },
        "Outputs": {
            "RepositoryUri": {"Value": {"Fn::GetAtt": ["Repository", "RepositoryUri"]}},
            "QueueUrl": {"Value": {"Ref": "Queue"}},
            "FunctionUrl": {"Value": {"Fn::GetAtt": ["Url", "FunctionUrl"]}},
        },
    })


def _budget(ctx, cap_s):
    """The smaller of ``cap_s`` and the time the runner leaves this check, less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 60.0))


def _signing_keys(ctx):
    """The run's own keys, read from the environment the harness hands subprocesses."""
    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "the run's environment carries no keys to sign the function URL call"
    return key, secret, env.get("AWS_SESSION_TOKEN")


def _signed_get(ctx, url):
    """GET ``url`` signed with SigV4 for the lambda service in ctx.region."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    request = AWSRequest(method="GET", url=url, headers={"Host": urlsplit(url).netloc})
    SigV4Auth(Credentials(*_signing_keys(ctx)), "lambda", ctx.region).add_auth(request)
    return requests.get(url, headers=dict(request.headers), verify=ctx.http_verify, timeout=30)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane",
      "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A stack's RepositoryUri, queue Ref and FunctionUrl outputs equal what ECR, SQS and Lambda report.

    Each is usable as returned: the queue round-trips a body, the signed URL runs the handler.
    """
    cf = ctx.client("cloudformation")
    ecr = ctx.client("ecr")
    sqs = ctx.client("sqs")
    lam = ctx.client("lambda")
    stack = ctx.unique_name("sim2real-cfnaddr-")
    repo = ctx.unique_name("sim2real-cfnaddr-repo-").lower()
    queue = ctx.unique_name("sim2real-cfnaddr-q-")
    function = ctx.unique_name("sim2real-cfnaddr-fn-")

    stack_id = create_stack(ctx, cf, stack, _template(repo, queue, function),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_budget(ctx, 600.0))
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]

    # RepositoryUri: DescribeRepositories' URI, the registry host GetAuthorizationToken publishes,
    # and a path naming the repository.
    described = ecr.describe_repositories(repositoryNames=[repo])["repositories"]
    assert [r["repositoryUri"] for r in described] == [out["RepositoryUri"]], (
        f"DescribeRepositories URIs {[r['repositoryUri'] for r in described]!r}, "
        f"output {out['RepositoryUri']!r}"
    )
    registry_url = ecr.get_authorization_token()["authorizationData"][0]["proxyEndpoint"]
    bad = ctx.published_url_mismatch(registry_url, labels=(ctx.account, "dkr", "ecr", ctx.region))
    assert not bad, f"registry endpoint {registry_url!r}: {bad}"
    host, _, path = out["RepositoryUri"].partition("/")
    assert (host, path) == (urlsplit(registry_url).netloc, repo), (
        f"RepositoryUri {out['RepositoryUri']!r} is not <registry host>/{repo}"
    )
    images = ecr.describe_images(repositoryName=path)["imageDetails"]
    assert images == [], f"the new repository lists {len(images)} image(s)"

    # The queue's Ref is the URL SQS answers for its name, and it carries a message.
    queue_url = out["QueueUrl"]
    assert sqs.get_queue_url(QueueName=queue)["QueueUrl"] == queue_url, (
        f"GetQueueUrl differs from the stack's Ref {queue_url!r}"
    )
    bad = ctx.published_url_mismatch(
        queue_url, labels=("sqs", ctx.region), path=rf"/{ctx.account}/{re.escape(queue)}"
    )
    assert not bad, f"queue Ref {queue_url!r}: {bad}"
    body = f"carried-by-{queue}"
    sent = sqs.send_message(QueueUrl=queue_url, MessageBody=body)["MessageId"]
    # A long poll may answer empty while the message is queued: poll to a bounded deadline.
    receive_deadline = time.monotonic() + _budget(ctx, 60.0)
    got = []
    while not got:
        got = sqs.receive_message(QueueUrl=queue_url, WaitTimeSeconds=10,
                                  MaxNumberOfMessages=1).get("Messages", [])
        if not got and time.monotonic() > receive_deadline:
            raise AssertionError(f"ReceiveMessage on the output URL {queue_url!r} stayed empty")
    assert [(m["MessageId"], m["Body"]) for m in got] == [(sent, body)], (
        f"ReceiveMessage on the output URL returned {[(m['MessageId'], m['Body']) for m in got]!r}"
    )
    sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=got[0]["ReceiptHandle"])

    # FunctionUrl: GetFunctionUrlConfig's URL, and a signed GET of it runs the handler.
    function_url = out["FunctionUrl"]
    config = lam.get_function_url_config(FunctionName=function)
    assert (config["FunctionUrl"], config["AuthType"]) == (function_url, "AWS_IAM"), (
        f"GetFunctionUrlConfig {(config['FunctionUrl'], config['AuthType'])!r}, "
        f"output {function_url!r}"
    )
    bad = ctx.published_url_mismatch(function_url, labels=("lambda-url", ctx.region), path="/")
    assert not bad, f"FunctionUrl {function_url!r}: {bad}"
    probe = ctx.unique_name("probe-")
    url = f"{ctx.endpoint_url(function_url)}?{urlencode({'probe': probe})}"
    for attempt in range(8):
        resp = _signed_get(ctx, url)
        # A function URL can refuse a signed call while the new function's permissions settle.
        if resp.status_code != 403:
            break
        time.sleep(min(2 ** attempt, 15))
    assert resp.status_code == 200, f"signed GET answered {resp.status_code}: {resp.text[:200]!r}"
    assert resp.json() == {"probe": probe, "method": "GET"}, f"handler answered {resp.text!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: sqs.get_queue_url(QueueName=queue))
    no_queue = ("AWS.SimpleQueueService.NonExistentQueue", "The specified queue does not exist.")
    expect_error(lambda: sqs.get_queue_url(QueueName=queue), *no_queue)
    no_repo = ("RepositoryNotFoundException",
               f"The repository with name '{repo}' does not exist in the registry with id "
               f"'{ctx.account}'")
    expect_error(lambda: ecr.describe_repositories(repositoryNames=[repo]), *no_repo)
    no_url = ("ResourceNotFoundException", "The resource you requested does not exist.")
    expect_error(lambda: lam.get_function_url_config(FunctionName=function), *no_url)
    arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{function}"
    no_function = ("ResourceNotFoundException", f"Function not found: {arn}")
    expect_error(lambda: lam.get_function(FunctionName=function), *no_function)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
