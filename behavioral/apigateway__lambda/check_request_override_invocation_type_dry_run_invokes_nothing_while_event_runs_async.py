"""request-override-invocation-type-dry-run-invokes-nothing-while-event-runs-async."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-override-invocation-type-dry-run-invokes-nothing-while-event-runs-async"
GROUP = "mapping-template"
SERVICES = ["apigateway", "lambda"]

_STAGE = "live"

# Each run tags the function with the marker it was handed, so a run nobody waits for is seen.
_HANDLER = (
    "import boto3\n"
    "_lam = boto3.client('lambda')\n"
    "def handler(event, context):\n"
    "    try:\n"
    "        _lam.tag_resource(Resource=context.invoked_function_arn,\n"
    "                          Tags={'seen-' + event['marker']: event['mode']})\n"
    "        tagged = 'yes'\n"
    "    except Exception as exc:\n"
    "        tagged = type(exc).__name__\n"
    "    return {'received': event, 'tagged': tagged}\n"
)

# The override replaces the invocation type header of the Lambda Invoke call the integration makes.
_TEMPLATE = (
    "#set($context.requestOverride.header.X-Amz-Invocation-Type = $input.params('mode'))\n"
    '{"marker": "$util.escapeJavaScript($input.params(\'marker\'))", '
    '"mode": "$util.escapeJavaScript($input.params(\'mode\'))"}'
)


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_api(apigw, api_id: str) -> None:
    """DeleteRestApi is rate limited per account, so a throttled delete is retried with backoff."""
    delay = 2.0
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _reap_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Delete ``name`` until three consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept coming back for {budget_s}s")
            time.sleep(2.0)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str):
    """CreateFunction, retried while the new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError("unreachable")


def _signed_get(ctx, url: str):
    """(status, body text) of a GET signed for execute-api; status None when nothing answered."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    out = urllib.request.Request(url, method="GET", headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(out, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError:
        return None, ""


def _served(ctx, url: str):
    """The first answer once the new stage and its invoke grant serve the method, within budget."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(120.0, left - 60.0))
    while True:
        status, body = _signed_get(ctx, url)
        if status is not None and status not in (403, 404, 500):
            return status, body
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage never served {url!r}: last status {status!r} {body[:200]!r}")
        time.sleep(2.0)


def _seen(lam, fn_arn: str, marker: str):
    """The invocation type the function recorded for ``marker``, or None."""
    return lam.list_tags(Resource=fn_arn).get("Tags", {}).get(f"seen-{marker}")


def _first_seen(lam, fn_arn: str, marker: str, budget_s: float = 120.0):
    """(seconds, value) until the function has recorded ``marker``."""
    start = time.monotonic()
    while True:
        value = _seen(lam, fn_arn, marker)
        if value is not None:
            return time.monotonic() - start, value
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the function never recorded marker {marker!r} in {budget_s}s")
        time.sleep(1.0)


def _never_seen(lam, fn_arn: str, marker: str, latency_s: float) -> list:
    """Every value recorded for ``marker`` over max(10 s, 3 x the measured latency)."""
    deadline = time.monotonic() + max(10.0, 3.0 * latency_s)
    seen = []
    while True:
        value = _seen(lam, fn_arn, marker)
        if value is not None:
            seen.append(value)
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1.0)


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A request template overriding X-Amz-Invocation-Type makes the Lambda call asynchronous with
    Event and a DryRun that answers 200 with an empty body and never runs the function, whose
    marker arrives once the same request is resent as Event.
    """
    apigw = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-invtype-role-")
    fn_name = ctx.unique_name("sim2real-invtype-fn-")
    fn_arn_form = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    tag = fn_name.rsplit("-", 1)[-1].lower()

    iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="tag-itself",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "lambda:TagResource",
                           "Resource": fn_arn_form}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="tag-itself"), "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _create_function(lam, fn_name, role_arn)["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-invtype-api-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _delete_api(apigw, api_id))

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="job")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET",
                     authorizationType="AWS_IAM")
    apigw.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="GET", type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations",
        requestTemplates={"application/json": _TEMPLATE}, passthroughBehavior="WHEN_NO_TEMPLATES",
    )
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                                   statusCode="200", selectionPattern="")
    lam.add_permission(
        FunctionName=fn_name, StatementId="stage-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/GET/job",
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    base = ctx.api_url(api_id, _STAGE).rstrip("/") + "/job"

    # A synchronous call returns the function's own answer; it is repeated only while the new
    # role's tagging permission has not reached Lambda yet.
    sync_marker = f"{tag}sync"
    for attempt in range(10):
        status, body = _served(ctx, f"{base}?mode=RequestResponse&marker={sync_marker}")
        assert status == 200, f"the RequestResponse call should be served 200, got {status!r} {body[:300]!r}"
        answer = json.loads(body)
        if answer.get("tagged") == "yes":
            break
        assert answer.get("tagged") == "AccessDeniedException" and attempt < 9, (
            f"the synchronous run could not record its marker: {answer!r}"
        )
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    assert answer["received"] == {"marker": sync_marker, "mode": "RequestResponse"}, (
        f"the synchronous call should return the rendered event, got {answer!r}"
    )
    _, value = _first_seen(lam, fn_arn, sync_marker)
    assert value == "RequestResponse", f"the synchronous run recorded mode {value!r}"

    async_marker = f"{tag}event"
    status, body = _signed_get(ctx, f"{base}?mode=Event&marker={async_marker}")
    assert (status, body) == (200, ""), (
        f"an Event invocation returns no function result: expected 200 with an empty body, "
        f"got {status!r} {body[:300]!r}"
    )
    latency, value = _first_seen(lam, fn_arn, async_marker)
    assert value == "Event", f"the asynchronous run recorded mode {value!r}, expected 'Event'"

    dry_marker = f"{tag}dry"
    status, body = _signed_get(ctx, f"{base}?mode=DryRun&marker={dry_marker}")
    assert (status, body) == (200, ""), (
        f"a DryRun invocation returns no function result: expected 200 with an empty body, "
        f"got {status!r} {body[:300]!r}"
    )
    seen = _never_seen(lam, fn_arn, dry_marker, latency)
    assert seen == [], f"a DryRun invocation ran the function, which recorded {seen!r}"

    status, body = _signed_get(ctx, f"{base}?mode=Event&marker={dry_marker}")
    assert (status, body) == (200, ""), (
        f"the same marker sent as Event should be accepted, got {status!r} {body[:300]!r}"
    )
    _, value = _first_seen(lam, fn_arn, dry_marker)
    assert value == "Event", f"the resent marker was recorded as {value!r}, expected 'Event'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
