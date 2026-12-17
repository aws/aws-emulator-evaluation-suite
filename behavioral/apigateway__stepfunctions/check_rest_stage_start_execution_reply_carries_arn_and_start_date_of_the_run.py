"""rest-stage-start-execution-reply-carries-arn-and-start-date-of-the-run."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-stage-start-execution-reply-carries-arn-and-start-date-of-the-run"
GROUP = "start-execution-reply"
SERVICES = ["apigateway", "stepfunctions"]

_STAGE = "live"
_FLOW = {
    "StartAt": "Tag",
    "States": {"Tag": {"Type": "Pass", "ResultPath": "$.tagged", "Result": "yes", "End": True}},
}


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx, iam, principal, statements):
    """A role ``principal`` assumes, with ``statements`` inline; its cleanups are registered."""
    name = ctx.unique_name("sim2real-xsvc-reply-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn):
    """Delete the machine; once it is DELETING with nothing running, its role is no longer used."""
    _teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    for _ in range(30):
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
            running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING" and not running:
            return
        time.sleep(2)
    raise AssertionError("the state machine was not deleting, or still ran an execution")


def _drop_api(apigw, api_id):
    """DeleteRestApi, backing off on its documented low request rate (six attempts)."""
    for attempt in range(6):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _post(ctx, creds, url, body):
    req = AWSRequest(method="POST", url=url, data=body.encode(),
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    return requests.post(url, data=body.encode(), headers=dict(req.headers), verify=ctx.http_verify,
                         timeout=30)


def _first_ok(ctx, creds, url, body):
    """The first 200 from a fresh stage, which answers otherwise while it and its role propagate."""
    last = None
    for attempt in range(9):
        try:
            resp = _post(ctx, creds, url, body)
            if resp.status_code == 200:
                return resp
            last = (resp.status_code, resp.text[:200])
        except requests.ConnectionError as exc:
            last = repr(exc)[:200]
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"the stage never answered 200; last {last!r}")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A REST stage proxying StartExecution with no response mapping returns exactly executionArn
    and startDate, naming the run DescribeExecution then reports with that same startDate.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/tutorial-api-gateway.html
    """
    apigw = ctx.client("apigateway")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    machine_name = ctx.unique_name("sim2real-xsvc-reply-")
    machine = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{machine_name}"
    machine_role = _role(ctx, iam, "states.amazonaws.com", [])
    api_role = _role(ctx, iam, "apigateway.amazonaws.com", [
        {"Effect": "Allow", "Action": "states:StartExecution", "Resource": machine},
    ])
    for attempt in range(8):
        try:
            created = sfn.create_state_machine(
                name=machine_name, definition=json.dumps(_FLOW), roleArn=machine_role,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions cannot assume a role IAM has not yet propagated.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _drop_machine(sfn, machine))
    assert created == machine, f"CreateStateMachine returned {created!r}, expected {machine!r}"

    api = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-reply-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api)["items"] if r["path"] == "/")
    runs = apigw.create_resource(restApiId=api, parentId=root, pathPart="runs")["id"]
    one = apigw.create_resource(restApiId=api, parentId=runs, pathPart="{run}")["id"]
    apigw.put_method(restApiId=api, resourceId=one, httpMethod="POST", authorizationType="AWS_IAM",
                     requestParameters={"method.request.path.run": True})
    request = (
        f'{{"stateMachineArn": "{machine}", "name": "$input.params(\'run\')", '
        '"input": "$util.escapeJavaScript($input.json(\'$\'))"}'
    )
    apigw.put_integration(
        restApiId=api, resourceId=one, httpMethod="POST", type="AWS", integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:states:action/StartExecution",
        credentials=api_role, passthroughBehavior="NEVER",
        requestTemplates={"application/json": request},
    )
    apigw.put_method_response(restApiId=api, resourceId=one, httpMethod="POST", statusCode="200")
    # No response template: the stage returns Step Functions' own StartExecution body.
    apigw.put_integration_response(restApiId=api, resourceId=one, httpMethod="POST",
                                   statusCode="200")
    apigw.create_deployment(restApiId=api, stageName=_STAGE)

    c = ctx.client("sts").get_session_token(DurationSeconds=900)["Credentials"]
    creds = Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])
    run_name = ctx.unique_name("run-")
    order = {"sku": "kettle", "qty": 3}
    url = f"{ctx.rest_api_url(api, _STAGE)}/runs/{run_name}"
    before = time.time()
    reply = _first_ok(ctx, creds, url, json.dumps(order)).json()
    after = time.time()

    assert sorted(reply) == ["executionArn", "startDate"], f"the stage replied with {sorted(reply)!r}"
    expected_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:execution:{machine_name}:{run_name}"
    assert reply["executionArn"] == expected_arn, (
        "the reply's executionArn is not the run named by the path under the integrated machine"
    )
    started = reply["startDate"]
    assert isinstance(started, (int, float)) and not isinstance(started, bool), (
        f"startDate is {type(started).__name__} {started!r}, expected epoch seconds"
    )
    # Generous on both sides: only the reading of the number as epoch seconds is graded.
    assert before - 300 <= started <= after + 300, (
        f"startDate {started!r} is not near the request's time {before:.0f}..{after:.0f}"
    )

    for _ in range(20):
        described = sfn.describe_execution(executionArn=expected_arn)
        if described["status"] != "RUNNING":
            break
        time.sleep(2)
    assert described["status"] == "SUCCEEDED", f"the run ended {described['status']!r}"
    assert round(described["startDate"].timestamp(), 3) == round(float(started), 3), (
        f"DescribeExecution reports startDate {described['startDate']!r}; the stage said {started!r}"
    )
    assert json.loads(described["input"]) == order, f"the run's input is {described['input']!r}"
    assert json.loads(described["output"]) == {**order, "tagged": "yes"}, (
        f"the run's output is {described['output']!r}"
    )
    listed = sorted(
        e["executionArn"]
        for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=machine)
        for e in page["executions"]
    )
    assert listed == [expected_arn], f"the machine lists {len(listed)} run(s); expected only this one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
