"""http-task-on-a-deleted-connection-fails-until-it-names-the-recreated-one."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-task-on-a-deleted-connection-fails-until-it-names-the-recreated-one"
GROUP = "http-task"
SERVICES = ["events", "stepfunctions"]

_HEADER = "x-api-key"
_STAGE = "prod"
# What a test of the state answers until a new role, a new connection's credentials or a new
# usage-plan key are honoured.
_PENDING = ("States.TaskFailed", "States.Runtime", "Events.ConnectionResource.AccessDenied",
            "States.Http.StatusCode.403")
_REPLY = '{"seen":"$util.escapeJavaScript($input.params().header.get(\'x-api-key\'))"}'


def _time_left(ctx) -> float:
    """Seconds the runner leaves this check, unbounded when no runner budget applies."""
    left = ctx.time_left()
    return float("inf") if left is None else left


def _teardown(undo, *missing: str):
    """Undo a create; only the resource's own not-found codes count as already gone."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return _go


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; returning normally is an AssertionError."""
    try:
        res = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a response {res!r}")


def _until(ctx, read, ok, label: str, cap_s: float = 120.0):
    stop = time.monotonic() + max(5.0, min(cap_s, _time_left(ctx) - 60.0))
    while True:
        v = read()
        if ok(v):
            return v
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: last read {v!r} when the bounded wait ended")
        time.sleep(2)


def _gated_stage(ctx, key: str) -> str:
    """A REST stage whose POST /hook admits only ``key`` and returns the key it was sent."""
    apigw = ctx.client("apigateway")
    api = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-httpgone-api-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api), "NotFoundException"))
    root = next(i["id"] for i in apigw.get_resources(restApiId=api)["items"] if i["path"] == "/")
    hook = apigw.create_resource(restApiId=api, parentId=root, pathPart="hook")["id"]
    m = {"restApiId": api, "resourceId": hook, "httpMethod": "POST"}
    apigw.put_method(**m, authorizationType="NONE", apiKeyRequired=True)
    apigw.put_integration(**m, type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(**m, statusCode="200")
    apigw.put_integration_response(**m, statusCode="200",
                                   responseTemplates={"application/json": _REPLY})
    apigw.create_deployment(restApiId=api, stageName=_STAGE)
    kid = apigw.create_api_key(name=ctx.unique_name("sim2real-xsvc-httpgone-key-"),
                               enabled=True, value=key, tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api_key(apiKey=kid), "NotFoundException"))
    plan = apigw.create_usage_plan(name=ctx.unique_name("sim2real-xsvc-httpgone-plan-"),
                                   apiStages=[{"apiId": api, "stage": _STAGE}],
                                   tags={"sim2real": CHECK})["id"]

    def _unplan():
        apigw.update_usage_plan(usagePlanId=plan, patchOperations=[
            {"op": "remove", "path": "/apiStages", "value": f"{api}:{_STAGE}"}])
        apigw.delete_usage_plan(usagePlanId=plan)

    ctx.on_cleanup(_teardown(_unplan, "NotFoundException"))
    apigw.create_usage_plan_key(usagePlanId=plan, keyId=kid, keyType="API_KEY")
    return ctx.api_url(api, _STAGE) + "/hook"


def _connect(ctx, name: str, key: str) -> str:
    events = ctx.client("events")
    arn = events.create_connection(
        Name=name, AuthorizationType="API_KEY",
        AuthParameters={"ApiKeyAuthParameters": {"ApiKeyName": _HEADER, "ApiKeyValue": key}},
    )["ConnectionArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_connection(ctx, name), "ResourceNotFoundException"))
    st = _until(ctx, lambda: events.describe_connection(Name=name)["ConnectionState"],
                lambda s: s in ("AUTHORIZED", "DEAUTHORIZED"), "connection state")
    assert st == "AUTHORIZED", f"connection settled at {st!r}, expected AUTHORIZED"
    return arn


def _drop_connection(ctx, name: str) -> None:
    """Delete the connection and wait until a describe no longer finds it."""
    events = ctx.client("events")
    events.delete_connection(Name=name)

    def _exists() -> bool:
        try:
            events.describe_connection(Name=name)
            return True
        except events.exceptions.ResourceNotFoundException:
            return False

    _until(ctx, _exists, lambda present: not present, f"deleted connection {name}", cap_s=90)


def _role(ctx, conn_name: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-httpgone-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:InvokeHTTPEndpoint", "Resource": "*"},
        # Any connection under this one name, so the recreated connection is covered too.
        {"Effect": "Allow", "Action": "events:RetrieveConnectionCredentials",
         "Resource": f"arn:aws:events:{ctx.region}:{ctx.account}:connection/{conn_name}/*"},
        {"Effect": "Allow",
         "Action": ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"],
         "Resource": f"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:events!connection/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="call", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="call"),
                             "NoSuchEntity"))
    return arn


def _call_state(url: str, conn_arn: str) -> str:
    return json.dumps({"Type": "Task", "Resource": "arn:aws:states:::http:invoke", "End": True,
                       "Parameters": {"ApiEndpoint": url, "Method": "POST",
                                      "Authentication": {"ConnectionArn": conn_arn},
                                      "RequestBody": {"n": 1}}})


def _test(ctx, role_arn: str, url: str, conn_arn: str, *, settle: bool) -> dict:
    """TestState of the HTTP Task; with ``settle`` it is retried only on the settling answers."""
    sfn = ctx.client("stepfunctions")
    stop = time.monotonic() + max(10.0, min(180.0, _time_left(ctx) - 120.0))
    for attempt in range(10):
        res = sfn.test_state(definition=_call_state(url, conn_arn), roleArn=role_arn,
                             input="{}", inspectionLevel="TRACE")
        if (not settle or res["status"] == "SUCCEEDED" or res.get("error") not in _PENDING
                or attempt == 9 or time.monotonic() > stop):
            return res
        time.sleep(min(2 ** attempt, 10))
    return res


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Once its connection is deleted, an HTTP Task fails with Events.ConnectionResource.ResourceNotFound
    and sends no request; a connection recreated under the name has a new ARN the task can use.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/call-https-apis.html
    """
    events = ctx.client("events")
    key = secrets.token_hex(20)
    url = _gated_stage(ctx, key)
    conn_name = ctx.unique_name("sim2real-xsvc-httpgone-conn-")
    role_arn = _role(ctx, conn_name)
    first_arn = _connect(ctx, conn_name, key)

    ok = _test(ctx, role_arn, url, first_arn, settle=True)
    assert ok["status"] == "SUCCEEDED", (
        f"the HTTP Task on a live connection ended {ok['status']!r} ({ok.get('error')!r})"
    )
    reply = json.loads(ok["output"]).get("ResponseBody")
    assert reply == {"seen": key}, (
        f"endpoint reply had fields {sorted(reply) if isinstance(reply, dict) else reply!r}, "
        "expected only the connection's key"
    )

    _drop_connection(ctx, conn_name)
    gone_code, gone_msg = _refused(lambda: events.describe_connection(Name=conn_name))
    assert gone_code == "ResourceNotFoundException", (
        f"describing the deleted connection gave {gone_code!r}, expected ResourceNotFoundException"
    )
    assert (gone_msg.startswith("Failed to describe the connection(s). Connection '")
            and gone_msg.endswith("' does not exist.")), (
        f"describing the deleted connection gave the message {gone_msg!r}"
    )

    # Credentials of a just-deleted connection can still be served for a short while, so the
    # task is tested again, with backoff, until the deletion reaches it.
    seen = []
    stop = time.monotonic() + max(20.0, min(240.0, _time_left(ctx) - 200.0))
    for attempt in range(10):
        dead = _test(ctx, role_arn, url, first_arn, settle=False)
        seen.append((dead["status"], dead.get("error")))
        if (dead.get("error") == "Events.ConnectionResource.ResourceNotFound"
                or time.monotonic() > stop):
            break
        time.sleep(min(2 * 2 ** attempt, 30))
    assert (dead["status"], dead.get("error")) == (
        "FAILED", "Events.ConnectionResource.ResourceNotFound"), (
        f"the HTTP Task on a deleted connection gave {seen!r}"
    )
    trace = dead.get("inspectionData", {})
    assert "request" not in trace and "response" not in trace, (
        f"a request was traced for the deleted connection: {sorted(trace)!r}"
    )
    assert "output" not in dead, "the failed HTTP Task still produced an output"

    # Restore: a connection created again under the same name is a new resource with a new ARN,
    # and the task that names it reaches the endpoint with its key again.
    second_arn = _connect(ctx, conn_name, key)
    assert second_arn != first_arn, "the recreated connection kept the deleted one's ARN"
    assert second_arn.rsplit("/", 1)[0] == first_arn.rsplit("/", 1)[0], (
        "the recreated connection's ARN does not carry the same name"
    )
    back = _test(ctx, role_arn, url, second_arn, settle=True)
    assert back["status"] == "SUCCEEDED", (
        f"the HTTP Task on the recreated connection ended {back['status']!r} ({back.get('error')!r})"
    )
    again = json.loads(back["output"]).get("ResponseBody")
    assert again == {"seen": key}, (
        f"endpoint reply had fields {sorted(again) if isinstance(again, dict) else again!r}, "
        "expected only the recreated connection's key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
