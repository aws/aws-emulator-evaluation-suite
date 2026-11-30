"""cdk-reference-estate-deploys-serves-and-destroys."""
from __future__ import annotations

import base64
import json
import re
import shutil
import struct
import subprocess
import tempfile
import time
import zlib
from pathlib import Path
from typing import Any

from botocore.exceptions import ClientError
from fidelity_tests_runner import require_tools

from behavioral_harness import tags

CHECK = "cdk-reference-estate-deploys-serves-and-destroys"
GROUP = "deploy"
SERVICES = ["apigateway", "appsync", "autoscaling", "backup", "batch", "cloudformation",
            "cloudfront", "codecommit", "codepipeline", "dynamodb", "ec2", "ec2-instance-connect",
            "ecr", "ecs", "elbv2", "events", "iam", "imagebuilder", "kms", "lambda",
            "lexv2-runtime", "logs", "mq", "rds", "route53resolver", "s3", "secretsmanager",
            "servicecatalog", "sqs", "ssm", "stepfunctions", "transfer", "wafv2"]

_APP = "cdk_reference_estate"
# region-pinned: the estate is the us-east-1 deployment its architectures are defined for, so it
# deploys, serves and is torn down there whatever region the runner itself defaults to.
_REGION = "us-east-1"
# --ci keeps the CLI off a TTY; --no-notices / --no-version-reporting keep it off the network.
_CDK_FLAGS = ("--ci", "--no-version-reporting", "--no-notices")

_BOOTSTRAP_TIMEOUT_S = 900.0
_DEPLOY_TIMEOUT_S = 3600.0
_DESTROY_TIMEOUT_S = 3600.0
#: The runner's teardown budget for this suite (its cloudformation member's 1800 s) less a
#: margin. Teardown bounds its own waits by it: ctx.time_left() counts down the run's budget.
_TEARDOWN_S = 1740.0
#: Teardown time held back from the stack deletes for the steps after them.
_AFTER_STACKS_S = 420.0
_POLL_S = 2.0

#: The stack parts, in the app's order; no stack references another.
_PARTS = ("AppRoles", "LambdaCron", "LambdaLayer", "JobPoller", "Rekognition", "DnsFirewall",
          "SsmDocAssoc", "S3SnsChain", "S3EventNotif", "LexBot", "ApiTokenAuth", "CognitoApi",
          "ApiAsyncLambda", "ApiCrudDdb", "ApiWidgets", "ApiParallelSfn", "ApiWebsocket",
          "BatchOpenmp", "AppSyncCars", "EventBridgeLambda", "CloudFrontFns", "BackupS3",
          "WafRegional", "Ec2Instance", "Ec2Connect", "ImageBuilder", "CodePipelineDeploy",
          "TransferSftp", "R53Resolver", "RabbitMq", "DdbStreamSns", "AlbAutoscaling",
          "EcsFargateEfs", "GlueEtl", "CfnCustomResource", "CwDashboard", "ServiceCatalog",
          "SfnExpress", "RdsAurora")
#: The stacks whose REST API retains a role as API Gateway's account CloudWatch role.
_REST_API_PARTS = ("ApiTokenAuth", "CognitoApi", "ApiAsyncLambda", "ApiCrudDdb", "ApiWidgets",
                   "ApiParallelSfn", "SfnExpress")


@tags("axis:happy-path", "cap:c2", "cap:c3", "cap:c4", "concern:data-plane", "concern:deploy",
      "concern:e2e", "concern:eventing", "concern:negative-classes", "dp:api", "plane:control",
      "plane:data", "resource:account-singleton:apigateway-account")
def run(ctx) -> None:
    """A thirty-nine-stack CDK estate deploys whole, serves, and destroys all but what it retains.

    Nothing is reachable from outside its VPC; its functions, APIs, state machines, event chains,
    bot, resolvers, hosts, services, database and pipelines serve, and refusals keep their codes.
    """
    ctx.verify_account_safety()
    require_tools("cdk", "node")

    account = _client(ctx, "sts").get_caller_identity()["Account"]
    apigw = _client(ctx, "apigateway")
    cfn = _client(ctx, "cloudformation")

    qualifier = ctx.unique_name("q")[:10]
    prefix = ctx.unique_name("sim2real-ref-")
    state: dict[str, Any] = {
        "account": account,
        "prefix": prefix,
        "qualifier": qualifier,
        "toolkit": ctx.unique_name("sim2real-cdktk-"),
        "staging": f"cdk-{qualifier}-assets-{account}-{_REGION}",
        "stacks": {part: f"{prefix}-{part}" for part in _PARTS},
        "resources": {},
        "prior_cloudwatch_role": apigw.get_account().get("cloudwatchRoleArn", ""),
        "batch_jobs": [],
    }
    work = _stage_app(ctx, _APP)
    # Registered before anything exists, so a run that fails anywhere still reaps all of it.
    ctx.on_cleanup(lambda: _teardown(ctx, state))

    context = {
        "account": account, "region": _REGION, "prefix": prefix, "qualifier": qualifier,
        "azs": ",".join(_zones(_client(ctx, "ec2"))),
    }
    _bootstrap(ctx, state)
    try:
        _cdk(ctx, work, ["deploy", "--all", "--require-approval", "never", "--concurrency", "10",
                         "--tags", f"sim2real={CHECK}"], context, timeout_s=_DEPLOY_TIMEOUT_S)
    finally:
        _record_resources(ctx, state)

    # 1. every stack of the estate is CREATE_COMPLETE.
    out: dict[str, dict[str, str]] = {}
    for part, name in state["stacks"].items():
        stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
        assert stack["StackStatus"] == "CREATE_COMPLETE", (
            f"stack {name!r} is {stack['StackStatus']!r}, expected CREATE_COMPLETE"
        )
        out[part] = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}

    # 2. the estate serves.
    _assert_functions_run(ctx, out)
    _assert_custom_resource_answered(ctx, state, out["CfnCustomResource"])
    _assert_state_machines_execute(ctx, out)
    _assert_token_authorizer_and_cognito_api(ctx, out)
    _assert_crud_api_round_trips(ctx, out["ApiCrudDdb"])
    _assert_widget_api_round_trips(ctx, out["ApiWidgets"])
    _assert_async_job_api(ctx, out["ApiAsyncLambda"])
    _assert_account_cloudwatch_role_is_the_estates(ctx, state)
    _assert_websocket_handlers(ctx, out["ApiWebsocket"])
    _assert_lex_bot_elicits_first_slot(ctx, out["LexBot"])
    _assert_appsync_resolvers(ctx, out["AppSyncCars"])
    _assert_cloudfront_functions(ctx, out["CloudFrontFns"])
    _assert_csv_upload_chain(ctx, out["S3SnsChain"])
    _assert_custom_bucket_notifications(ctx, out["S3EventNotif"])
    _assert_image_labels_and_conditional_refusal(ctx, out["Rekognition"])
    _assert_stream_drop_to_zero_alerts(ctx, out["DdbStreamSns"])
    _assert_minute_rule_publishes(ctx, out["EventBridgeLambda"])
    _assert_batch_job_queued_and_terminated(ctx, state, out["BatchOpenmp"])
    _assert_aurora_query_through_data_api(ctx, out["RdsAurora"])
    _assert_hosts_private_and_managed(ctx, state, out)
    _assert_services_behind_internal_albs(ctx, out)
    _assert_pipelines_fail_at_empty_source(ctx, out)
    _assert_private_network_endpoints(ctx, out)
    _assert_configuration_reads_back(ctx, state, out)

    # 3. destroy removes every stack and what each owns, except what the app retains.
    _remove_estate(ctx, work, context, state)
    for name in state["stacks"].values():
        gone = _error(f"DescribeStacks on destroyed stack {name}",
                      lambda name=name: cfn.describe_stacks(StackName=name))
        assert gone == ("ValidationError", f"Stack with id {name} does not exist"), (
            f"after `cdk destroy --all`, DescribeStacks on {name!r} returned {gone!r}"
        )
    _record_resources(ctx, state)
    _assert_owned_resources_gone(ctx, out)
    _assert_retained_resources_remain(ctx, state)


def _assert_functions_run(ctx, out) -> None:
    """The layer, cron and dashboard functions run their handlers and return their values."""
    lam = _client(ctx, "lambda")
    result = lam.invoke(FunctionName=out["LambdaLayer"]["FunctionName"], LogType="Tail",
                        Payload=b"{}")
    body = json.loads(result["Payload"].read())
    assert body == {"statusCode": 200, "headers": {"Content-Type": "text/json"},
                    "body": "Hello world!"}, f"the layer function returned {body!r}"
    tail = base64.b64decode(result["LogResult"]).decode()
    assert "Hello From Helper Layer!" in tail, (
        f"the layer function's log does not show the layer's helper ran: {tail[-600:]!r}"
    )

    result = lam.invoke(FunctionName=out["LambdaCron"]["FunctionName"], LogType="Tail",
                        Payload=b"{}")
    assert result["Payload"].read() == b"null", "the cron handler returns None"
    tail = base64.b64decode(result["LogResult"]).decode()
    assert "I'm running!" in tail, f"the cron function's log lacks its line: {tail[-600:]!r}"

    marker = ctx.unique_name("dash-")
    result = lam.invoke(FunctionName=out["CwDashboard"]["FunctionName"],
                        Payload=json.dumps({"marker": marker}).encode())
    body = json.loads(result["Payload"].read())
    assert body == {"statusCode": 200, "body": {"marker": marker}}, (
        f"the dashboard's sample function echoed {body!r}, expected its event back"
    )


def _assert_custom_resource_answered(ctx, state, out) -> None:
    """The custom resource's handler answered with the message the template passed it."""
    expected = (f'You said "Hello from custom resource in {state["account"]}-'
                f'{_REGION}"')
    assert out["CustomResourceResponse"] == expected, (
        f"the custom resource's Response attribute is {out['CustomResourceResponse']!r}, "
        f"expected {expected!r}"
    )


def _assert_state_machines_execute(ctx, out) -> None:
    """The express workflow passes or fails on risk, the parallel one merges, the poller ends."""
    sfn = _client(ctx, "stepfunctions")
    express = out["SfnExpress"]["StateMachineArn"]
    passed = sfn.start_sync_execution(stateMachineArn=express, input=json.dumps({"risk": True}))
    assert passed["status"] == "SUCCEEDED", f"risk=true ended {passed!r}"
    assert json.loads(passed["output"]) == [{"risk": True}, {"risk": True}], (
        f"the parallel state's two pass branches returned {passed['output']!r}"
    )
    refused = sfn.start_sync_execution(stateMachineArn=express,
                                       input=json.dumps({"risk": False}))
    assert (refused["status"], refused.get("cause")) == ("FAILED", "Not Hello World"), (
        f"risk=false must end in the Fail state with its cause; got {refused!r}"
    )

    merged = sfn.start_sync_execution(stateMachineArn=out["ApiParallelSfn"]["StateMachineArn"],
                                      input="{}")
    assert merged["status"] == "SUCCEEDED", f"the parallel workflow ended {merged!r}"
    assert json.loads(merged["output"]) == {
        "normal": json.dumps({"message": "Hello World!"}, separators=(",", ":")),
        "fast": json.dumps({"message": "Hello World zzZ! (Sleepy)"}, separators=(",", ":")),
    }, f"the merge state produced {merged['output']!r}"

    job_id = ctx.unique_name("job-")
    arn = sfn.start_execution(stateMachineArn=out["JobPoller"]["StateMachineArn"],
                              input=json.dumps({"id": job_id}))["executionArn"]
    execution = _poll_until(
        ctx, lambda: sfn.describe_execution(executionArn=arn),
        lambda e: e["status"] != "RUNNING", timeout_s=240.0,
        description=f"job poller execution {arn}")
    assert execution["status"] == "SUCCEEDED", f"the job poller ended {execution!r}"
    assert json.loads(execution["output"]) == {"status": "SUCCEEDED", "id": job_id}, (
        f"the job poller's final status step returned {execution['output']!r}"
    )


def _resources(apigw, api_id: str) -> dict[str, str]:
    """``{path: resource id}`` of a REST API."""
    return {r["path"]: r["id"] for r in apigw.get_resources(restApiId=api_id, limit=500)["items"]}


def _assert_token_authorizer_and_cognito_api(ctx, out) -> None:
    """The token authorizer allows, denies and refuses by token; both APIs reach their function."""
    apigw = _client(ctx, "apigateway")
    api_id = out["ApiTokenAuth"]["ApiId"]
    authorizers = apigw.get_authorizers(restApiId=api_id)["items"]
    assert [a["type"] for a in authorizers] == ["TOKEN"], f"authorizers are {authorizers!r}"
    authorizer_id = authorizers[0]["id"]

    def authorize(token: str) -> dict:
        return apigw.test_invoke_authorizer(restApiId=api_id, authorizerId=authorizer_id,
                                            headers={"Authorization": token})

    for token, effect in (("allow", "Allow"), ("deny", "Deny")):
        result = authorize(token)
        assert result["principalId"] == "user", f"token {token!r}: {result!r}"
        statements = json.loads(result["policy"])["Statement"]
        assert [s["Effect"] for s in statements] == [effect], (
            f"token {token!r} yields policy statements {statements!r}, expected one {effect}"
        )
    refused = authorize("unauthorized")
    assert refused["clientStatus"] == 401, (
        f"the authorizer answers 'Unauthorized' to this token, which API Gateway returns as "
        f"401; TestInvokeAuthorizer reported {refused['clientStatus']!r}"
    )

    health = apigw.test_invoke_method(restApiId=api_id,
                                      resourceId=_resources(apigw, api_id)["/health"],
                                      httpMethod="GET")
    assert (health["status"], health.get("body")) == (200, "Healthy"), (
        f"GET /health returned {health['status']!r} {health.get('body')!r}"
    )
    cognito_api = out["CognitoApi"]["ApiId"]
    hello = apigw.test_invoke_method(restApiId=cognito_api,
                                     resourceId=_resources(apigw, cognito_api)["/HELLO"],
                                     httpMethod="GET")
    assert (hello["status"], hello.get("body")) == (201, "Hello world!"), (
        f"GET /HELLO returned {hello['status']!r} {hello.get('body')!r}"
    )


def _assert_crud_api_round_trips(ctx, out) -> None:
    """POST, GET, PATCH and DELETE on /items persist to and read from the table."""
    apigw = _client(ctx, "apigateway")
    api_id = out["ApiId"]
    paths = _resources(apigw, api_id)

    def call(path: str, method: str, request_path: str, body: dict | None = None) -> dict:
        kwargs = {"body": json.dumps(body)} if body is not None else {}
        return apigw.test_invoke_method(restApiId=api_id, resourceId=paths[path],
                                        httpMethod=method, pathWithQueryString=request_path,
                                        **kwargs)

    name = ctx.unique_name("item-")
    created = call("/items", "POST", "/items", {"name": name})
    assert created["status"] == 201, f"POST /items returned {created!r}"
    item = json.loads(created["body"])
    item_id = item.get("itemId", "")
    assert item == {"name": name, "itemId": item_id} and item_id.startswith("item-"), (
        f"POST /items returned {item!r}"
    )
    got = call("/items/{id}", "GET", f"/items/{item_id}")
    assert json.loads(got["body"]) == {"name": {"S": name}, "itemId": {"S": item_id}}, (
        f"GET /items/{item_id} returned {got['status']!r} {got.get('body')!r}"
    )
    renamed = name + "-renamed"
    patched = call("/items/{id}", "PATCH", f"/items/{item_id}", {"name": renamed})
    assert (patched["status"], json.loads(patched["body"])) == (
        200, {"name": renamed, "itemId": item_id}), f"PATCH returned {patched!r}"
    listed = call("/items", "GET", "/items")
    assert {"name": {"S": renamed}, "itemId": {"S": item_id}} in json.loads(listed["body"]), (
        f"GET /items does not list the patched item: {listed.get('body')!r}"
    )
    deleted = call("/items/{id}", "DELETE", f"/items/{item_id}")
    assert (deleted["status"], deleted.get("body")) == (200, "Deleted"), f"DELETE: {deleted!r}"
    gone = call("/items/{id}", "GET", f"/items/{item_id}")
    assert (gone["status"], gone.get("body")) == (200, "{}"), (
        f"GET of the deleted item returned {gone['status']!r} {gone.get('body')!r}"
    )


def _assert_widget_api_round_trips(ctx, out) -> None:
    """A widget POSTed through the API is listed, read back from its bucket, then deleted."""
    apigw = _client(ctx, "apigateway")
    api_id = out["ApiId"]
    paths = _resources(apigw, api_id)
    widget = ctx.unique_name("widget-")

    def call(path: str, method: str, request_path: str) -> dict:
        return apigw.test_invoke_method(restApiId=api_id, resourceId=paths[path],
                                        httpMethod=method, pathWithQueryString=request_path)

    created = call("/{id}", "POST", f"/{widget}")
    assert (created["status"], json.loads(created["body"])) == (200, {"created": widget}), (
        f"POST /{widget} returned {created!r}"
    )
    listed = call("/", "GET", "/")
    assert widget in json.loads(listed["body"])["widgets"], f"GET / returned {listed!r}"
    got = call("/{id}", "GET", f"/{widget}")
    assert got["status"] == 200 and got["body"].startswith(f"{widget} created: "), (
        f"GET /{widget} returned {got['status']!r} {got.get('body')!r}"
    )
    stored = _client(ctx, "s3").get_object(Bucket=out["BucketName"], Key=widget)["Body"].read()
    assert stored.decode() == got["body"], f"the bucket holds {stored!r} for the widget"
    deleted = call("/{id}", "DELETE", f"/{widget}")
    assert (deleted["status"], deleted.get("body")) == (200, f"Deleted {widget}"), (
        f"DELETE /{widget} returned {deleted!r}"
    )


def _assert_async_job_api(ctx, out) -> None:
    """POST /job queues an async invoke that records the job; GET /job/{id} reads it back."""
    apigw = _client(ctx, "apigateway")
    ddb = _client(ctx, "dynamodb")
    api_id = out["ApiId"]
    paths = _resources(apigw, api_id)
    posted = apigw.test_invoke_method(restApiId=api_id, resourceId=paths["/job"],
                                      httpMethod="POST", body=json.dumps({"k": "v"}),
                                      headers={"Content-Type": "application/json"})
    assert posted["status"] == 200, f"POST /job returned {posted!r}"
    job_id = json.loads(posted["body"])["jobId"]
    assert job_id, f"POST /job answered no job id: {posted['body']!r}"
    item = _poll_until(
        ctx, lambda: ddb.get_item(TableName=out["TableName"], Key={"jobId": {"S": job_id}},
                                  ConsistentRead=True).get("Item"),
        bool, timeout_s=180.0, description=f"job {job_id} in {out['TableName']}")
    assert item and item["status"] == {"S": "Processed"}, f"the job's item is {item!r}"

    def get(request_id: str) -> dict:
        return apigw.test_invoke_method(restApiId=api_id, resourceId=paths["/job/{jobId}"],
                                        httpMethod="GET",
                                        pathWithQueryString=f"/job/{request_id}")

    read = get(job_id)
    assert (read["status"], json.loads(read["body"])) == (200, {
        "jobId": job_id, "status": "Processed", "createdAt": item["createdAt"]["S"]}), (
        f"GET /job/{job_id} returned {read!r}"
    )
    # The 404 response's selection pattern is matched against the integration's status code,
    # which a GetItem miss leaves at 200, so a missing job maps through the 200 template.
    missing = get(ctx.unique_name("absent-"))
    assert (missing["status"], json.loads(missing["body"])) == (
        200, {"jobId": "", "status": "", "createdAt": ""}), (
        f"GET of a missing job returned {missing['status']!r} {missing.get('body')!r}"
    )


def _assert_account_cloudwatch_role_is_the_estates(ctx, state) -> None:
    """API Gateway's account CloudWatch role is one of the roles the estate's REST APIs made."""
    roles = _cloudwatch_roles(state)
    assert len(roles) == len(_REST_API_PARTS), (
        f"each REST API stack makes one CloudWatch role; found {roles!r}"
    )
    arn = _client(ctx, "apigateway").get_account().get("cloudwatchRoleArn", "")
    assert arn.rsplit("/", 1)[-1] in roles, (
        f"the account's API Gateway CloudWatch role is {arn!r}, none of the estate's {roles!r}"
    )


def _assert_websocket_handlers(ctx, out) -> None:
    """The connect handler stores a connection and the disconnect handler removes it."""
    lam = _client(ctx, "lambda")
    ddb = _client(ctx, "dynamodb")
    connection = ctx.unique_name("conn-")
    event = json.dumps({"requestContext": {"connectionId": connection}}).encode()
    key = {"connectionId": {"S": connection}}
    for function, body in (("OnConnectFunctionName", "Connected."),
                           ("OnDisconnectFunctionName", "Disconnected.")):
        result = json.loads(lam.invoke(FunctionName=out[function], Payload=event)["Payload"].read())
        assert result == {"statusCode": 200, "body": body}, f"{function} returned {result!r}"
        item = ddb.get_item(TableName=out["TableName"], Key=key, ConsistentRead=True).get("Item")
        expected = key if body == "Connected." else None
        assert item == expected, f"after {function}, the connection's item is {item!r}"


def _assert_lex_bot_elicits_first_slot(ctx, out) -> None:
    """The alias recognizes BookCar and elicits the highest-priority slot with its prompt."""
    response = _client(ctx, "lexv2-runtime").recognize_text(
        botId=out["BotId"], botAliasId=out["BotAliasId"], localeId="en_US",
        sessionId=ctx.unique_name("session-"), text="Book a car")
    session = response["sessionState"]
    assert session["intent"]["name"] == "BookCar", f"recognized {session!r}"
    assert session["dialogAction"] == {"type": "ElicitSlot", "slotToElicit": "PickUpCity"}, (
        f"the dialog action is {session['dialogAction']!r}"
    )
    contents = [m["content"] for m in response.get("messages", [])]
    assert contents == ["In what city do you need to rent a car?"], f"messages {contents!r}"


def _assert_appsync_resolvers(ctx, out) -> None:
    """The deployed resolver code builds its requests; the defects index finds a car's defects."""
    appsync = _client(ctx, "appsync")
    functions = {f["name"]: f["functionId"]
                 for f in appsync.list_functions(apiId=out["GraphqlApiId"])["functions"]}
    assert set(functions) == {"getCars", "getDefects"}, f"functions are {functions!r}"
    plate = ctx.unique_name("plate-")

    def evaluate(name: str, context: dict) -> dict:
        code = appsync.get_function(apiId=out["GraphqlApiId"],
                                    functionId=functions[name])["functionConfiguration"]["code"]
        result = appsync.evaluate_code(runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
                                       code=code, context=json.dumps(context),
                                       function="request")
        assert not result.get("error"), f"{name} request failed: {result['error']!r}"
        return json.loads(result["evaluationResult"])

    get_car = evaluate("getCars", {"arguments": {"licenseplate": plate}})
    assert get_car == {"operation": "GetItem", "key": {"licenseplate": {"S": plate}}}, get_car
    get_defects = evaluate("getDefects", {"arguments": {}, "source": {"licenseplate": plate}})
    assert (get_defects["operation"], get_defects["index"], get_defects["limit"]) == (
        "Query", "defect-by-licenseplate", 20), get_defects

    ddb = _client(ctx, "dynamodb")
    defect = {"id": {"S": ctx.unique_name("defect-")}, "licenseplate": {"S": plate},
              "defectdescription": {"S": "brake light"}}
    ddb.put_item(TableName=out["DefectsTableName"], Item=defect)
    found = _poll_until(
        ctx, lambda: ddb.query(TableName=out["DefectsTableName"],
                               IndexName="defect-by-licenseplate",
                               KeyConditionExpression="licenseplate = :p",
                               ExpressionAttributeValues={":p": {"S": plate}})["Items"],
        bool, timeout_s=60.0, description="the defect in the licenseplate index")
    assert found == [defect], f"the index returned {found!r} for {plate!r}"


def _assert_cloudfront_functions(ctx, out) -> None:
    """The live viewer functions redirect, forbid and add headers as their code says."""
    cloudfront = _client(ctx, "cloudfront")

    def run_function(name: str, event: dict) -> dict:
        etag = cloudfront.describe_function(Name=name, Stage="LIVE")["ETag"]
        result = cloudfront.test_function(Name=name, IfMatch=etag, Stage="LIVE",
                                          EventObject=json.dumps(event).encode())["TestResult"]
        assert not result.get("FunctionErrorMessage"), result
        return json.loads(result["FunctionOutput"])

    def viewer_request(uri: str) -> dict:
        return {"version": "1.0", "context": {"eventType": "viewer-request"},
                "viewer": {"ip": "198.51.100.10"},
                "request": {"method": "GET", "uri": uri, "querystring": {},
                            "headers": {"host": {"value": "example.org"}}, "cookies": {}}}

    request_fn = out["RequestFunctionName"]
    redirect = run_function(request_fn, viewer_request("/test"))["response"]
    assert redirect["statusCode"] == 308, redirect
    assert redirect["headers"]["location"]["value"] == "https://example.org/subdir/test.html", (
        redirect
    )
    forbidden = run_function(request_fn, viewer_request("/invalid/page"))["response"]
    assert forbidden["statusCode"] == 403, forbidden

    event = {"version": "1.0", "context": {"eventType": "viewer-response"},
             "viewer": {"ip": "198.51.100.10"},
             "request": {"method": "GET", "uri": "/subdir/test.html", "querystring": {},
                         "headers": {}, "cookies": {}},
             "response": {"statusCode": 200, "statusDescription": "OK", "headers": {},
                          "cookies": {}}}
    headers = run_function(out["ResponseFunctionName"], event)["response"]["headers"]
    assert headers.get("cache-control") == {"value": "max-age=60"}, headers
    assert headers.get("x-test-header") == {"value": "this is a test"}, headers


def _assert_csv_upload_chain(ctx, out) -> None:
    """A .csv put reaches the processor through the topic and its raw-delivery queue."""
    key = f"{ctx.unique_name('upload-')}.csv"
    _client(ctx, "s3").put_object(Bucket=out["BucketName"], Key=key, Body=b"a,b\n1,2\n")
    _wait_log_line(ctx, f"/aws/lambda/{out['FunctionName']}", key)


def _assert_custom_bucket_notifications(ctx, out) -> None:
    """Both custom resources merged their notifications; a CategoryA/ object reaches the queue."""
    s3 = _client(ctx, "s3")
    config = s3.get_bucket_notification_configuration(Bucket=out["BucketName"])
    targets = {c["Id"]: c.get("QueueArn") or c.get("TopicArn")
               for kind in ("QueueConfigurations", "TopicConfigurations")
               for c in config.get(kind, [])}
    expected = {"SampleQueueNotification": out["QueueArn"],
                "SampleSnsNotification": out["TopicArn"]}
    assert targets == expected, f"the bucket's notifications are {config!r}"

    key = f"CategoryA/{ctx.unique_name('object-')}.txt"
    s3.put_object(Bucket=out["BucketName"], Key=key, Body=b"category a")
    sqs = _client(ctx, "sqs")

    def received() -> list[str]:
        keys = []
        for message in sqs.receive_message(QueueUrl=out["QueueUrl"], MaxNumberOfMessages=10,
                                           WaitTimeSeconds=5).get("Messages", []):
            body = json.loads(message["Body"])
            keys += [r["s3"]["object"]["key"] for r in body.get("Records", [])]
            sqs.delete_message(QueueUrl=out["QueueUrl"], ReceiptHandle=message["ReceiptHandle"])
        return keys

    seen: list[str] = []
    _poll_until(ctx, lambda: seen.extend(received()) or seen, lambda s: key in s,
                timeout_s=180.0, description=f"the {key} notification in the queue")
    assert key in seen, f"the queue delivered {seen!r}, not {key!r}"


def _png(size: int = 256) -> bytes:
    """A gradient RGB PNG, built with the standard library."""
    rows = b"".join(
        b"\x00" + bytes(v for x in range(size) for v in (x % 256, y % 256, (x * y) % 256))
        for y in range(size))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))

    header = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(rows))
            + chunk(b"IEND", b""))


def _assert_image_labels_and_conditional_refusal(ctx, out) -> None:
    """An uploaded .png gets its labels row; a second write of that row is refused."""
    key = f"{ctx.unique_name('image-')}.png"
    _client(ctx, "s3").put_object(Bucket=out["BucketName"], Key=key, Body=_png(),
                                ContentType="image/png")
    ddb = _client(ctx, "dynamodb")
    item = _poll_until(
        ctx, lambda: ddb.get_item(TableName=out["TableName"], Key={"image_name": {"S": key}},
                                  ConsistentRead=True).get("Item"),
        bool, timeout_s=180.0, description=f"the labels row for {key}")
    assert item and item["image_name"] == {"S": key} and set(item) == {"image_name", "labels"}, (
        f"the labels row is {item!r}"
    )
    assert isinstance(item["labels"].get("S"), str), f"labels is not a string: {item!r}"
    refused = _error("conditional PutItem of an existing image row", lambda: ddb.put_item(
        TableName=out["TableName"],
        Item={"image_name": {"S": key}, "labels": {"S": "replaced"}},
        ConditionExpression="attribute_not_exists(image_name)"))
    assert refused == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"a second write of {key!r} under the handler's condition returned {refused!r}"
    )
    kept = ddb.get_item(TableName=out["TableName"], Key={"image_name": {"S": key}},
                        ConsistentRead=True)["Item"]
    assert kept == item, f"the refused write changed the row to {kept!r}"


def _assert_stream_drop_to_zero_alerts(ctx, out) -> None:
    """A count dropping to zero on either stream table makes its processor publish an alert."""
    lam = _client(ctx, "lambda")
    ddb = _client(ctx, "dynamodb")
    for function in ("l2FunctionName", "l3FunctionName"):
        mappings = _poll_until(
            ctx, lambda function=function: lam.list_event_source_mappings(
                FunctionName=out[function])["EventSourceMappings"],
            lambda ms: len(ms) == 1 and ms[0]["State"] == "Enabled", timeout_s=120.0,
            description=f"the stream mapping of {out[function]} to be Enabled")
        assert [m["State"] for m in mappings] == ["Enabled"], mappings
    for table, function in (("l2TableName", "l2FunctionName"), ("l3TableName", "l3FunctionName")):
        name = ctx.unique_name("widget-")
        key = {"id": {"S": name}}
        ddb.put_item(TableName=out[table],
                     Item={**key, "itemName": {"S": name}, "count": {"N": "5"}})
        ddb.update_item(TableName=out[table], Key=key, UpdateExpression="SET #c = :z",
                        ExpressionAttributeNames={"#c": "count"},
                        ExpressionAttributeValues={":z": {"N": "0"}})
        _wait_log_line(ctx, f"/aws/lambda/{out[function]}",
                       f"Notification sent for {name} - count dropped to 0 from 5")


def _assert_minute_rule_publishes(ctx, out) -> None:
    """The every-minute rule invokes its function, which publishes to the topic."""
    rule = _client(ctx, "events").describe_rule(Name=out["RuleName"])
    assert (rule["ScheduleExpression"], rule["State"]) == ("cron(* * ? * * *)", "ENABLED"), rule
    _wait_log_line(ctx, f"/aws/lambda/{out['FunctionName']}", "Message published",
                   timeout_s=240.0)


def _assert_batch_job_queued_and_terminated(ctx, state, out) -> None:
    """The submit function queues a job with its parameters; terminating it fails it."""
    result = _client(ctx, "lambda").invoke(FunctionName=out["FunctionName"], Payload=b"{}")
    body = json.loads(result["Payload"].read())
    assert body.get("statusCode") == 200, f"the submit function returned {body!r}"
    job_id = json.loads(body["body"])["jobId"]
    state["batch_jobs"].append(job_id)
    batch = _client(ctx, "batch")
    job = batch.describe_jobs(jobs=[job_id])["jobs"][0]
    assert (job["jobName"], job["jobQueue"], job["jobDefinition"]) == (
        "openmp-job", out["JobQueueArn"], out["JobDefinitionArn"]), job
    assert job["parameters"] == {"size": "600000000", "threads": "2", "workload-type": "simple",
                                 "matrix-size": "1200"}, job["parameters"]
    reason = ctx.unique_name("terminated-")
    batch.terminate_job(jobId=job_id, reason=reason)
    job = _poll_until(ctx, lambda: batch.describe_jobs(jobs=[job_id])["jobs"][0],
                      lambda j: j["status"] in ("FAILED", "SUCCEEDED"), timeout_s=180.0,
                      description=f"batch job {job_id} to end")
    assert (job["status"], job.get("statusReason")) == ("FAILED", reason), (
        f"the terminated job ended {job['status']!r} with {job.get('statusReason')!r}"
    )


def _assert_aurora_query_through_data_api(ctx, out) -> None:
    """The query function inserts a message through the Data API and reads it back."""
    lam = _client(ctx, "lambda")
    message = ctx.unique_name("message-")

    def query() -> dict:
        payload = lam.invoke(FunctionName=out["FunctionName"],
                             Payload=json.dumps({"message": message}).encode())["Payload"]
        return json.loads(payload.read())

    result = _poll_until(ctx, query, lambda r: r.get("statusCode") == 200, timeout_s=300.0,
                         description="the Aurora query function to answer 200")
    assert result.get("statusCode") == 200, f"the query function returned {result!r}"
    body = json.loads(result["body"])
    contents = [record[1].get("stringValue") for record in body["records"]]
    assert message in contents, f"the latest messages {contents!r} lack {message!r}"


def _ssm_run(ctx, instance_id: str, commands: list[str]) -> str:
    """Run shell commands on a managed instance; the standard output of a successful run."""
    ssm = _client(ctx, "ssm")
    command_id = ssm.send_command(InstanceIds=[instance_id], DocumentName="AWS-RunShellScript",
                                  Parameters={"commands": commands})["Command"]["CommandId"]

    def invocation() -> dict:
        try:
            return ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvocationDoesNotExist":
                return {"Status": "Pending"}
            raise

    result = _poll_until(
        ctx, invocation,
        lambda r: r["Status"] not in ("Pending", "InProgress", "Delayed"), timeout_s=180.0,
        description=f"command {command_id} on {instance_id}")
    assert result["Status"] == "Success", (
        f"{commands!r} on {instance_id} ended {result['Status']!r}: "
        f"{result.get('StandardErrorContent', '')[-400:]!r}"
    )
    return result["StandardOutputContent"]


def _assert_hosts_private_and_managed(ctx, state, out) -> None:
    """The hosts have no public address; the association writes files; init configured docker."""
    ec2 = _client(ctx, "ec2")
    ssm = _client(ctx, "ssm")
    hosts = {part: out[part]["InstanceId"] for part in ("SsmDocAssoc", "Ec2Instance",
                                                         "Ec2Connect")}
    reservations = ec2.describe_instances(InstanceIds=list(hosts.values()))["Reservations"]
    instances = {i["InstanceId"]: i for r in reservations for i in r["Instances"]}
    for part, instance_id in hosts.items():
        assert "PublicIpAddress" not in instances[instance_id], (
            f"the {part} host {instance_id!r} has public address "
            f"{instances[instance_id].get('PublicIpAddress')!r}"
        )
    for part in ("SsmDocAssoc", "Ec2Instance"):
        info = _poll_until(
            ctx, lambda part=part: ssm.describe_instance_information(Filters=[
                {"Key": "InstanceIds", "Values": [hosts[part]]}])["InstanceInformationList"],
            lambda i: bool(i) and i[0]["PingStatus"] == "Online", timeout_s=600.0,
            description=f"the {part} host to be an online managed instance")
        assert info and info[0]["PingStatus"] == "Online", f"{part}: {info!r}"

    association_id = out["SsmDocAssoc"]["AssociationId"]
    association = _poll_until(
        ctx, lambda: ssm.describe_association(
            AssociationId=association_id)["AssociationDescription"],
        lambda a: a.get("Overview", {}).get("Status") in ("Success", "Failed"), timeout_s=600.0,
        description=f"association {association_id} to run")
    assert association["Overview"]["Status"] == "Success", association
    files = _ssm_run(ctx, hosts["SsmDocAssoc"], ["ls -1 /opt/aws/time_records"]).split()
    assert files and all(re.fullmatch(r"time_\d{8}_\d{6}\.txt", f) for f in files), (
        f"the association's directory holds {files!r}"
    )

    config, docker = _ssm_run(ctx, hosts["Ec2Instance"], [
        "cat /etc/config.json", "echo ===", "systemctl is-active docker"]).split("===")
    stack = state["stacks"]["Ec2Instance"]
    assert json.loads(config) == {"STACK_ID": stack}, (
        f"cfn-init wrote /etc/config.json as {config!r}, expected the stack id {stack!r}"
    )
    assert docker.strip() == "active", f"docker on the host is {docker.strip()!r}"

    public_key = "ssh-ed25519 " + base64.b64encode(
        struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + bytes(range(32))
    ).decode()
    sent = _client(ctx, "ec2-instance-connect").send_ssh_public_key(
        InstanceId=hosts["Ec2Connect"], InstanceOSUser="ec2-user", SSHPublicKey=public_key)
    assert sent["Success"] is True, f"SendSSHPublicKey returned {sent!r}"
    endpoint = ec2.describe_instance_connect_endpoints(
        InstanceConnectEndpointIds=[out["Ec2Connect"]["InstanceConnectEndpointId"]]
    )["InstanceConnectEndpoints"][0]
    assert endpoint["State"] == "create-complete", endpoint


def _assert_services_behind_internal_albs(ctx, out) -> None:
    """The Fargate services' tasks are healthy targets; the ASG's instance is registered."""
    elbv2 = ctx.client("elbv2", region=_REGION)  # region-pinned: the estate's region
    for part, key, count in (("EcsFargateEfs", "TargetGroupArn", 2),
                             ("CodePipelineDeploy", "BlueTargetGroupArn", 1)):
        group = elbv2.describe_target_groups(TargetGroupArns=[out[part][key]])["TargetGroups"][0]
        assert len(group["LoadBalancerArns"]) == 1, group
        arn = str(group["LoadBalancerArns"][0])
        scheme = elbv2.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"][0][
            "Scheme"]
        assert scheme == "internal", f"{part}'s load balancer {arn!r} has scheme {scheme!r}"
        health = _poll_until(
            ctx, lambda arn=out[part][key]: elbv2.describe_target_health(
                TargetGroupArn=arn)["TargetHealthDescriptions"],
            lambda ts, count=count: len(ts) == count and all(
                t["TargetHealth"]["State"] == "healthy" for t in ts),
            timeout_s=600.0, description=f"{count} healthy targets for {part}")
        states = [t["TargetHealth"]["State"] for t in health]
        assert states == ["healthy"] * count, f"{part} target health is {health!r}"

    group = _client(ctx, "autoscaling").describe_auto_scaling_groups(
        AutoScalingGroupNames=[out["AlbAutoscaling"]["AsgName"]])["AutoScalingGroups"][0]
    instance_ids = sorted(i["InstanceId"] for i in group["Instances"])
    assert len(instance_ids) == 1, f"the ASG holds {group['Instances']!r}"
    tokens = [i["MetadataOptions"]["HttpTokens"] for r in _client(ctx, "ec2").describe_instances(
        InstanceIds=instance_ids)["Reservations"] for i in r["Instances"]]
    assert tokens == ["required"], f"the ASG instance's IMDS HttpTokens are {tokens!r}"
    registered = _poll_until(
        ctx, lambda: sorted(t["Target"]["Id"] for t in elbv2.describe_target_health(
            TargetGroupArn=out["AlbAutoscaling"]["TargetGroupArn"])["TargetHealthDescriptions"]),
        lambda ids: ids == instance_ids, timeout_s=300.0,
        description="the ASG instance registered with its target group")
    assert registered == instance_ids, f"registered {registered!r}, ASG {instance_ids!r}"


def _assert_pipelines_fail_at_empty_source(ctx, out) -> None:
    """Each pipeline runs once on creation, and that run fails: its repository has no branch."""
    codepipeline = _client(ctx, "codepipeline")
    for part in ("CodePipelineDeploy", "GlueEtl"):
        name = out[part]["PipelineName"]
        runs = _poll_until(
            ctx, lambda name=name: codepipeline.list_pipeline_executions(
                pipelineName=name)["pipelineExecutionSummaries"],
            lambda rs: bool(rs) and all(r["status"] != "InProgress" for r in rs),
            timeout_s=300.0, description=f"pipeline {name}'s first run to end")
        assert [r["status"] for r in runs] == ["Failed"], f"{name} ran {runs!r}"
        stages = {s["stageName"]: s.get("latestExecution", {}).get("status")
                  for s in codepipeline.get_pipeline_state(name=name)["stageStates"]}
        assert stages["Source"] == "Failed", f"{name}'s stages are {stages!r}"


def _assert_private_network_endpoints(ctx, out) -> None:
    """The broker, SFTP server and resolver endpoints run with private addresses only."""
    broker = _client(ctx, "mq").describe_broker(BrokerId=out["RabbitMq"]["BrokerId"])
    assert (broker["BrokerState"], broker["EngineType"], broker["PubliclyAccessible"]) == (
        "RUNNING", "RabbitMQ", False), broker
    mappings = _client(ctx, "lambda").list_event_source_mappings(
        EventSourceArn=out["RabbitMq"]["BrokerArn"])["EventSourceMappings"]
    assert [m["Queues"] for m in mappings] == [["testQueue"]], mappings

    transfer = _client(ctx, "transfer")
    server = _poll_until(
        ctx, lambda: transfer.describe_server(ServerId=out["TransferSftp"]["ServerId"])["Server"],
        lambda s: s["State"] in ("ONLINE", "START_FAILED"), timeout_s=300.0,
        description="the SFTP server to be ONLINE")
    assert (server["State"], server["EndpointType"]) == ("ONLINE", "VPC"), server
    assert not server["EndpointDetails"].get("AddressAllocationIds"), server["EndpointDetails"]
    user = transfer.describe_user(ServerId=out["TransferSftp"]["ServerId"],
                                  UserName="sftp-user")["User"]
    mappings = [(m["Entry"], m["Target"]) for m in user["HomeDirectoryMappings"]]
    assert mappings == [("/", f"/{out['TransferSftp']['BucketName']}/sftp-user")], mappings

    resolver = _client(ctx, "route53resolver")
    for key, direction in (("InboundEndpointId", "INBOUND"), ("OutboundEndpointId", "OUTBOUND")):
        endpoint = _poll_until(
            ctx, lambda key=key: resolver.get_resolver_endpoint(
                ResolverEndpointId=out["R53Resolver"][key])["ResolverEndpoint"],
            lambda e: e["Status"] != "CREATING", timeout_s=300.0,
            description=f"resolver endpoint {key}")
        assert (endpoint["Status"], endpoint["Direction"], endpoint["IpAddressCount"]) == (
            "OPERATIONAL", direction, 2), endpoint
    rules = resolver.list_firewall_rules(
        FirewallRuleGroupId=out["DnsFirewall"]["FirewallRuleGroupId"])["FirewallRules"]
    summary = sorted((r["Priority"], r["Action"], r.get("BlockResponse")) for r in rules)
    assert summary == [(10, "BLOCK", "NXDOMAIN"), (20, "ALLOW", None)], rules


def _assert_roles_read_only(ctx, out) -> None:
    """The app roles read only; the unused Bedrock and launch roles trust their service alone."""
    iam = _client(ctx, "iam")

    def holds(role: str) -> dict:
        """`role`'s AWS managed policy names, its customer managed count and its inline count."""
        arns = [p["PolicyArn"]
                for page in iam.get_paginator("list_attached_role_policies").paginate(
                    RoleName=role)
                for p in page["AttachedPolicies"]]
        aws = sorted(a.rsplit("/", 1)[1] for a in arns if ":iam::aws:policy/" in a)
        inline = iam.list_role_policies(RoleName=role)["PolicyNames"]
        return {"aws": aws, "customer": len(arns) - len(aws), "inline": len(inline)}

    roles = out["AppRoles"]
    readonly = holds(roles["ReadOnlyRoleName"])
    assert readonly == {"aws": ["AmazonS3TablesReadOnlyAccess", "ReadOnlyAccess"],
                        "customer": 1, "inline": 0}, f"the read-only role holds {readonly!r}"
    admin = holds(roles["AdminRoleName"])
    assert admin == {"aws": ["ReadOnlyAccess"], "customer": 0, "inline": 0}, (
        f"the admin role holds {admin!r}"
    )
    launch = out["ServiceCatalog"]["LaunchRoleArn"].rsplit("/", 1)[1]
    for role, service in ((roles["BedrockRoleName"], "bedrock.amazonaws.com"),
                          (launch, "servicecatalog.amazonaws.com")):
        statements = iam.get_role(RoleName=role)["Role"]["AssumeRolePolicyDocument"]["Statement"]
        got = ([s["Principal"] for s in statements], holds(role))
        assert got == ([{"Service": service}], {"aws": [], "customer": 0, "inline": 0}), (
            f"role {role!r} trusts and holds {got!r}, expected to trust only {service} and to "
            f"hold no policy"
        )


def _assert_configuration_reads_back(ctx, state, out) -> None:
    """Roles, the web ACL, the backup selection, the product and the image pipeline read back."""
    _assert_roles_read_only(ctx, out)

    waf = out["WafRegional"]
    acl = _client(ctx, "wafv2").get_web_acl(Name=waf["WebAclName"], Scope="REGIONAL",
                                          Id=waf["WebAclId"])["WebACL"]
    names = sorted((r["Priority"], r["Name"]) for r in acl["Rules"])
    assert names[:2] == [(0, "GeoMatch"), (1, "LimitRequests100")] and len(names) == 8, names
    assert "Allow" in acl["DefaultAction"], acl["DefaultAction"]

    backup = _client(ctx, "backup")
    plan_id = out["BackupS3"]["BackupPlanId"]
    selections = backup.list_backup_selections(BackupPlanId=plan_id)["BackupSelectionsList"]
    assert len(selections) == 1, selections
    selection = backup.get_backup_selection(
        BackupPlanId=plan_id, SelectionId=selections[0]["SelectionId"])["BackupSelection"]
    assert selection["ListOfTags"] == [{"ConditionType": "STRINGEQUALS",
                                        "ConditionKey": "daily-backup",
                                        "ConditionValue": state["prefix"]}], selection

    product = _client(ctx, "servicecatalog").describe_product_as_admin(
        Id=out["ServiceCatalog"]["ProductId"])
    versions = sorted(a["Name"] for a in product["ProvisioningArtifactSummaries"])
    assert versions == ["v1", "v2"], versions

    pipeline = _client(ctx, "imagebuilder").get_image_pipeline(
        imagePipelineArn=out["ImageBuilder"]["PipelineArn"])["imagePipeline"]
    assert pipeline["status"] == "ENABLED", pipeline


def _assert_owned_resources_gone(ctx, out) -> None:
    """A sample of what the stacks owned, each answering not-found after destroy."""
    probes = [
        ("labels table", lambda: _client(ctx, "dynamodb").describe_table(
            TableName=out["Rekognition"]["TableName"]), ("ResourceNotFoundException",)),
        ("cars table", lambda: _client(ctx, "dynamodb").describe_table(
            TableName=out["AppSyncCars"]["CarsTableName"]), ("ResourceNotFoundException",)),
        ("layer function", lambda: _client(ctx, "lambda").get_function(
            FunctionName=out["LambdaLayer"]["FunctionName"]), ("ResourceNotFoundException",)),
        ("express state machine", lambda: _client(ctx, "stepfunctions").describe_state_machine(
            stateMachineArn=out["SfnExpress"]["StateMachineArn"]), ("StateMachineDoesNotExist",)),
        ("broker", lambda: _client(ctx, "mq").describe_broker(
            BrokerId=out["RabbitMq"]["BrokerId"]), ("NotFoundException",)),
        ("Aurora cluster", lambda: _client(ctx, "rds").describe_db_clusters(
            DBClusterIdentifier=out["RdsAurora"]["ClusterIdentifier"]),
         ("DBClusterNotFoundFault",)),
        ("SFTP server", lambda: _client(ctx, "transfer").describe_server(
            ServerId=out["TransferSftp"]["ServerId"]), ("ResourceNotFoundException",)),
        ("distribution", lambda: _client(ctx, "cloudfront").get_distribution(
            Id=out["CloudFrontFns"]["DistributionId"]), ("NoSuchDistribution",)),
        ("site bucket", lambda: _client(ctx, "s3").head_bucket(
            Bucket=out["CloudFrontFns"]["BucketName"]), ("404",)),
        ("source repository", lambda: _client(ctx, "codecommit").get_repository(
            repositoryName=out["GlueEtl"]["CodeCommitRepoName"]),
         ("RepositoryDoesNotExistException",)),
        ("image repository", lambda: _client(ctx, "ecr").describe_repositories(
            repositoryNames=[out["BatchOpenmp"]["EcrRepositoryName"]]),
         ("RepositoryNotFoundException",)),
        ("administrative role", lambda: _client(ctx, "iam").get_role(
            RoleName=out["AppRoles"]["AdminRoleName"]), ("NoSuchEntity",)),
        ("CSV queue", lambda: _client(ctx, "sqs").get_queue_url(
            QueueName=out["S3SnsChain"]["QueueName"]),
         ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")),
    ]
    for label, probe, codes in probes:
        code, _ = _error(f"{label} probe", probe)
        assert code in codes, f"after destroy, the {label} answered {code!r}, expected {codes!r}"


def _assert_retained_resources_remain(ctx, state) -> None:
    """What the app retains outlives destroy; its keys await deletion."""
    iam = _client(ctx, "iam")
    for role in _cloudwatch_roles(state):
        trust = iam.get_role(RoleName=role)["Role"]["AssumeRolePolicyDocument"]
        principals = [st.get("Principal", {}).get("Service") for st in trust["Statement"]]
        assert principals == ["apigateway.amazonaws.com"], (
            f"the API Gateway CloudWatch role {role!r} is retained and must outlive destroy "
            f"trusted by API Gateway; its trust principals are {principals!r}"
        )
    for bucket in _retained(state, "AWS::S3::Bucket"):
        _client(ctx, "s3").head_bucket(Bucket=bucket)
    logs = _client(ctx, "logs")
    for group in _retained(state, "AWS::Logs::LogGroup"):
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        assert [g["logGroupName"] for g in found if g["logGroupName"] == group] == [group], (
            f"the retained log group {group!r} is gone after destroy"
        )
    kms = _client(ctx, "kms")
    for part in state["stacks"]:
        for key in _physical_ids(state, part, "AWS::KMS::Key"):
            key_state = kms.describe_key(KeyId=key)["KeyMetadata"]["KeyState"]
            assert key_state == "PendingDeletion", (
                f"key {key!r} of {part} is {key_state!r} after destroy, expected PendingDeletion"
            )


def _client(ctx, service: str):
    """A client for `service` in the estate's region."""
    return ctx.client(service, region=_REGION)  # region-pinned: the estate's region


def _zones(ec2) -> list[str]:
    """Standard availability zones, sorted: no local or wavelength zones, none needing opt-in."""
    zones = ec2.describe_availability_zones()["AvailabilityZones"]
    return sorted(
        z["ZoneName"]
        for z in zones
        if z.get("State", "available") == "available"
        and z.get("ZoneType", "availability-zone") == "availability-zone"
        and z.get("OptInStatus", "opt-in-not-required") == "opt-in-not-required"
    )


def _physical_ids(state, part: str, resource_type: str, logical_prefix: str = "") -> list[str]:
    """The recorded physical ids of `resource_type` in the stack `part`, by logical-id prefix."""
    return [pid for rtype, pid, lid in state["resources"].get(part, [])
            if rtype == resource_type and lid.startswith(logical_prefix)]


def _cloudwatch_roles(state) -> list[str]:
    """The retained API Gateway CloudWatch roles, by the REST API stacks' recorded logical ids."""
    return [pid for part in _REST_API_PARTS for rtype, pid, lid in state["resources"].get(part, [])
            if rtype == "AWS::IAM::Role" and "ApiCloudWatchRole" in lid]


def _retained(state, resource_type: str) -> list[str]:
    """Physical ids of `resource_type` the stacks created with a Retain policy."""
    return [pid for part in state["stacks"] for rtype, pid, lid in state["resources"].get(part, [])
            if rtype == resource_type and (part, lid) in state.get("retain", set())]


def _record_resources(ctx, state) -> None:
    """Record every stack's (type, physical id, logical id), merged so a deleted stack keeps it.

    A stack is read by its id once known, which still lists a deleted stack's resources; the
    resources its template retains are recorded too.
    """
    cfn = _client(ctx, "cloudformation")
    ids = state.setdefault("stack_ids", {})
    retain = state.setdefault("retain", set())
    for part, name in state["stacks"].items():
        try:
            if part not in ids:
                ids[part] = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
                template = cfn.get_template(StackName=ids[part])["TemplateBody"]
                if isinstance(template, str):
                    template = json.loads(template)
                retain.update((part, lid) for lid, r in template.get("Resources", {}).items()
                              if r.get("DeletionPolicy") == "Retain")
            found = [
                (r["ResourceType"], r["PhysicalResourceId"], r["LogicalResourceId"])
                for page in cfn.get_paginator("list_stack_resources").paginate(
                    StackName=ids[part])
                for r in page["StackResourceSummaries"]
                if r.get("PhysicalResourceId")
            ]
        except ClientError as exc:
            if _stack_missing(exc):
                continue
            raise
        known = state["resources"].setdefault(part, [])
        known.extend(row for row in found if row not in known)


def _wait_log_line(ctx, log_group: str, needle: str, timeout_s: float = 180.0) -> None:
    """Poll the log group until a line contains `needle`."""
    logs = _client(ctx, "logs")
    lines = _poll_until(ctx, lambda: _log_lines(logs, log_group, needle), bool,
                        timeout_s=timeout_s, description=f"{needle} in {log_group}")
    assert lines, f"no line in {log_group!r} contains {needle!r}"


def _log_lines(logs, log_group: str, needle: str) -> list[str]:
    """Every message in `log_group` that contains `needle`; an absent group has none yet."""
    try:
        return [
            e["message"]
            for page in logs.get_paginator("filter_log_events").paginate(
                logGroupName=log_group, filterPattern=f'"{needle}"')
            for e in page["events"]
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _raise_if_budget_spent(ctx, what: str) -> None:
    """A wait the run budget ended is not graded."""
    if _budget_spent(ctx):
        raise TimeoutError(f"the run budget ended while waiting for {what}; not graded")


def _poll_until(ctx, probe, predicate, *, timeout_s: float, description: str):
    """Poll probe() every 2 s until predicate(result) holds; return the final result."""
    deadline = time.monotonic() + _budget_s(ctx, timeout_s)
    last = probe()
    while not predicate(last) and time.monotonic() < deadline:
        time.sleep(_POLL_S)
        last = probe()
    if not predicate(last):
        _raise_if_budget_spent(ctx, description)
    return last


def _error(label: str, fn) -> tuple[str, str]:
    """The AWS `(code, message)` a call raises; raises naming `label` if the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return str(exc.response["Error"]["Code"]), str(exc.response["Error"].get("Message", ""))
    raise AssertionError(f"the {label} call succeeded but was expected to be refused")


def _stack_missing(exc: ClientError) -> bool:
    """True only for CloudFormation's own not-found refusal for a stack name."""
    error = exc.response["Error"]
    return error["Code"] == "ValidationError" and "does not exist" in str(error.get("Message", ""))


def _stage_app(ctx, name: str) -> Path:
    """Copy `deployments/<name>` into a temp dir so `cdk.out` never lands in the repo."""
    source = Path(__file__).parent / "deployments" / name
    assert source.is_dir(), (
        f"the CDK app this check references is missing from disk: {source} does not exist "
        f"(artifact defect, not a missing prerequisite)"
    )
    assert (source / "app.py").is_file() and (source / "cdk.json").is_file(), (
        f"the CDK app at {source} is incomplete: app.py present={(source / 'app.py').is_file()}, "
        f"cdk.json present={(source / 'cdk.json').is_file()}"
    )
    work = Path(tempfile.mkdtemp(prefix=f"sim2real-{name}-"))
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))
    staged = work / name
    shutil.copytree(source, staged, ignore=shutil.ignore_patterns(
        "cdk.out", "out-*", ".venv", "__pycache__", "node_modules"))
    return staged


def _bootstrap(ctx, state) -> None:
    """`cdk bootstrap` for one per-run qualifier, in a scratch cwd of its own."""
    ctx.verify_account_safety()
    scratch = Path(tempfile.mkdtemp(prefix="sim2real-ref-boot-"))
    ctx.on_cleanup(lambda: shutil.rmtree(scratch, ignore_errors=True))
    command = [
        "cdk", "bootstrap", f"aws://{state['account']}/{_REGION}",
        "--qualifier", state["qualifier"],
        "--toolkit-stack-name", state["toolkit"],
        "--bootstrap-kms-key-id", "AWS_MANAGED_KEY",
        # The staging bucket's name does not carry the sim2real prefix, so tag it via the stack.
        "--tags", f"sim2real={CHECK}",
        *_CDK_FLAGS,
    ]
    _run_cli(ctx, command, scratch, _BOOTSTRAP_TIMEOUT_S,
             f"`cdk bootstrap` for qualifier {state['qualifier']!r}")


def _remove_estate(ctx, work: Path, context: dict[str, str], state) -> None:
    """`cdk destroy --all`, run once more after the broker's groups are released if it fails.

    The broker's event source mapping leaves network interfaces in the broker's security group
    that AWS releases minutes after the mapping is deleted, so the group's first delete can fail.
    """
    deadline = time.monotonic() + _DESTROY_TIMEOUT_S
    args = ["destroy", "--all", "--force", "--concurrency", "10"]
    try:
        _cdk(ctx, work, args, context, timeout_s=_DESTROY_TIMEOUT_S)
        return
    except AssertionError:
        groups = _physical_ids(state, "RabbitMq", "AWS::EC2::SecurityGroup")
        if not groups:
            raise
    ec2 = _client(ctx, "ec2")
    _poll_until(
        ctx, lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "group-id", "Values": groups}])["NetworkInterfaces"],
        lambda found: not found, timeout_s=max(1.0, deadline - time.monotonic() - 600.0),
        description=f"the network interfaces in {groups} to be released")
    _cdk(ctx, work, args, context, timeout_s=max(1.0, deadline - time.monotonic()))


def _cdk(ctx, work: Path, args: list[str], context: dict[str, str], *,
         timeout_s: float) -> None:
    """Run the CDK CLI in *work* with the app's context; asserts it exits 0."""
    ctx.verify_account_safety()
    cmd = ["cdk", *args, *_CDK_FLAGS, "--no-color"]
    for key, value in context.items():
        cmd += ["--context", f"{key}={value}"]
    _run_cli(ctx, cmd, work, timeout_s, f"`cdk {' '.join(args[:2])}`")


def _run_cli(ctx, cmd: list[str], cwd: Path, timeout_s: float, what: str) -> None:
    """Run `cmd` in `cwd` under the run budget; asserts it exits 0, quoting the output tail."""
    try:
        result = subprocess.run(cmd, cwd=cwd, env=ctx.subprocess_env(), capture_output=True,
                                text=True, timeout=_budget_s(ctx, timeout_s))
    except subprocess.TimeoutExpired:
        _raise_if_budget_spent(ctx, what)
        raise
    assert result.returncode == 0, (
        f"{what} exited {result.returncode}, expected 0; output tail: "
        f"{(result.stdout + result.stderr)[-1500:]!r}"
    )


def _delete_stacks_and_wait(ctx, names: list[str], timeout_s: float, before_retry=None) -> None:
    """Delete every stack in *names* at once and poll all of them to gone.

    A stack that reaches DELETE_FAILED is deleted once more, after ``before_retry(name)``, once
    the others settle; raises naming every stack still not gone.
    """
    end = time.monotonic() + timeout_s
    failed = _delete_and_settle(ctx, names, timeout_s)
    if failed and before_retry is not None:
        for name in failed:
            before_retry(name)
        failed = _delete_and_settle(ctx, failed, max(1.0, end - time.monotonic()))
    if failed:
        raise AssertionError(f"stacks {failed!r} were not deleted during teardown")


def _delete_and_settle(ctx, names: list[str], timeout_s: float) -> list[str]:
    """Delete *names* and wait until each is gone or DELETE_FAILED; the ones not gone."""
    cfn = _client(ctx, "cloudformation")
    pending = []
    for name in names:
        try:
            cfn.delete_stack(StackName=name)
            pending.append(name)
        except ClientError as exc:
            if not _stack_missing(exc):
                raise
    failed: list[str] = []
    deadline = time.monotonic() + timeout_s
    while pending and time.monotonic() <= deadline:
        for name in list(pending):
            try:
                status = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
            except ClientError as exc:
                if not _stack_missing(exc):
                    raise
                status = "DELETE_COMPLETE"
            if status in ("DELETE_COMPLETE", "DELETE_FAILED"):
                pending.remove(name)
                if status == "DELETE_FAILED":
                    failed.append(name)
        if pending:
            time.sleep(_POLL_S)
    return failed + pending


def _empty_and_delete_bucket(ctx, bucket: str, *, delete: bool = True) -> None:
    """Purge every version and delete marker, then (unless told not to) the bucket."""
    s3 = _client(ctx, "s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objects = [
                {"Key": o["Key"], "VersionId": o["VersionId"]}
                for o in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if objects:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objects})
        if delete:
            s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "404"):
            raise


def _delete_recovery_points(ctx, vault: str) -> None:
    """Delete the recovery points a scheduled backup left in the vault, which block its delete."""
    backup = _client(ctx, "backup")
    try:
        for page in backup.get_paginator("list_recovery_points_by_backup_vault").paginate(
                BackupVaultName=vault):
            for point in page["RecoveryPoints"]:
                backup.delete_recovery_point(BackupVaultName=vault,
                                             RecoveryPointArn=point["RecoveryPointArn"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _reap_log_groups(logs, names: list[str], *, rounds: int = 3, budget_s: float = 180.0) -> None:
    """Delete every log group in `names` until `rounds` consecutive passes find none present."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < rounds:
        present = [
            name for name in names
            if any(g["logGroupName"] == name
                   for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"])
        ]
        for name in present:
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        clean = 0 if present else clean + 1
        if clean < rounds:
            if time.monotonic() > deadline:
                raise AssertionError(f"log groups {present!r} still present after {budget_s}s")
            time.sleep(_POLL_S)


def _delete_secret(ctx, arn: str) -> None:
    """Delete a secret the stack left scheduled for deletion, without a recovery window."""
    try:
        _client(ctx, "secretsmanager").delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _restore_cloudwatch_role(ctx, state) -> None:
    """Set API Gateway's account CloudWatch role back to its prior value; "" clears it."""
    apigw = ctx.client("apigateway", region=_REGION)  # region-pinned: the estate's region
    prior = state["prior_cloudwatch_role"]
    apigw.update_account(patchOperations=[
        {"op": "replace", "path": "/cloudwatchRoleArn", "value": prior}])
    current = apigw.get_account().get("cloudwatchRoleArn", "")
    assert current == prior, (
        f"API Gateway's account CloudWatch role is {current!r} after restoring {prior!r}"
    )


def _delete_role(ctx, name: str) -> None:
    """Detach and drop a role's policies, then the role; tolerates only not-found."""
    iam = _client(ctx, "iam")
    try:
        for page in iam.get_paginator("list_attached_role_policies").paginate(RoleName=name):
            for policy in page["AttachedPolicies"]:
                iam.detach_role_policy(RoleName=name, PolicyArn=policy["PolicyArn"])
        for page in iam.get_paginator("list_role_policies").paginate(RoleName=name):
            for policy in page["PolicyNames"]:
                iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _terminate_batch_job(ctx, job_id: str) -> None:
    """Terminate a submitted job so its compute environment never scales for it."""
    _client(ctx, "batch").terminate_job(jobId=job_id, reason="teardown")


def _bootstrap_remnants(ctx, state) -> list[str]:
    """What bootstrap left behind, by exact name. Never a prefix sweep across the account."""
    qualifier, account = state["qualifier"], state["account"]
    remaining: list[str] = []
    try:
        status = _client(ctx, "cloudformation").describe_stacks(
            StackName=state["toolkit"])["Stacks"][0]["StackStatus"]
        if status != "DELETE_COMPLETE":
            remaining.append(f"toolkit stack {state['toolkit']} in {status}")
    except ClientError as exc:
        if not _stack_missing(exc):
            raise
    try:
        _client(ctx, "s3").head_bucket(Bucket=state["staging"])
        remaining.append(f"staging bucket {state['staging']}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "404"):
            raise
    try:
        _client(ctx, "ssm").get_parameter(Name=f"/cdk-bootstrap/{qualifier}/version")
        remaining.append("bootstrap version parameter")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    repository = f"cdk-{qualifier}-container-assets-{account}-{_REGION}"
    try:
        _client(ctx, "ecr").describe_repositories(repositoryNames=[repository])
        remaining.append(f"container assets repository {repository}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise
    iam = _client(ctx, "iam")
    roles = [role["RoleName"] for page in iam.get_paginator("list_roles").paginate()
             for role in page["Roles"] if role["RoleName"].startswith(f"cdk-{qualifier}-")]
    if roles:
        remaining.append(f"bootstrap roles {roles!r}")
    return remaining


def _delete_task_definition(ctx, arn: str) -> None:
    """Delete one deregistered task definition revision; raises on any reported failure."""
    failures = _client(ctx, "ecs").delete_task_definitions(
        taskDefinitions=[arn]).get("failures", [])
    if failures:
        raise AssertionError(f"DeleteTaskDefinitions refused {arn}: {failures!r}")


def _log_groups_left(state) -> list[str]:
    """The log groups the estate's functions, projects, broker, server and agent create."""
    prefix = state["prefix"]
    names = []
    for part in state["stacks"]:
        names += [f"/aws/lambda/{fn}" for fn in _physical_ids(state, part, "AWS::Lambda::Function")]
        names += [f"/aws/codebuild/{p}"
                  for p in _physical_ids(state, part, "AWS::CodeBuild::Project")]
        names += _physical_ids(state, part, "AWS::Logs::LogGroup")
    names += [f"/aws/amazonmq/broker/{b}/general"
              for b in _physical_ids(state, "RabbitMq", "AWS::AmazonMQ::Broker")]
    names += [f"/aws/transfer/{s.rsplit('/', 1)[-1]}"
              for s in _physical_ids(state, "TransferSftp", "AWS::Transfer::Server")]
    names.append(f"/ec2/log/{prefix}/")
    names.append(f"/aws/imagebuilder/pipeline/{prefix}-image-pipeline")
    return sorted(set(names))


def _delete_broker_configurations(ctx, state) -> None:
    """Delete the configuration Amazon MQ created for the broker, which outlives the broker."""
    mq = _client(ctx, "mq")
    name = f"{state['prefix']}-rabbitmq-configuration"
    token = None
    while True:
        page = mq.list_configurations(**({"NextToken": token} if token else {}))
        for config in page.get("Configurations", []):
            if config["Name"] == name:
                try:
                    mq.delete_configuration(ConfigurationId=config["Id"])
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "NotFoundException":
                        raise
        token = page.get("NextToken")
        if not token:
            return


def _check_bootstrap_gone(ctx, state) -> None:
    """Raise naming whatever bootstrap left behind."""
    remaining = _bootstrap_remnants(ctx, state)
    if remaining:
        raise AssertionError(f"bootstrap remnants still present: {remaining!r}")


def _teardown_steps(ctx, state, end: float):
    """The teardown's ``(label, step)`` pairs, each computed once the steps before it ran."""

    def left(reserve: float = 0.0) -> float:
        return max(1.0, end - reserve - time.monotonic())

    stacks = state["stacks"]
    parts = {name: part for part, name in stacks.items()}

    def before_retry(name: str) -> None:
        # A bucket refilled after its auto-delete handler ran, or a vault holding a scheduled
        # backup, fails the stack's delete.
        for bucket in _physical_ids(state, parts[name], "AWS::S3::Bucket"):
            _empty_and_delete_bucket(ctx, bucket, delete=False)
        for vault in _physical_ids(state, parts[name], "AWS::Backup::BackupVault"):
            _delete_recovery_points(ctx, vault)

    def delete_app_stacks() -> None:
        _delete_stacks_and_wait(ctx, list(stacks.values()), left(_AFTER_STACKS_S), before_retry)
        state["apps_gone"] = True

    yield "stack resource inventory", lambda: _record_resources(ctx, state)
    # The cheap steps first, so a teardown cut short by its own deadline has done them.
    yield "API Gateway account CloudWatch role setting", lambda: _restore_cloudwatch_role(
        ctx, state)
    for job_id in state["batch_jobs"]:
        yield f"batch job {job_id}", lambda job_id=job_id: _terminate_batch_job(ctx, job_id)
    yield f"app stacks {sorted(stacks.values())}", delete_app_stacks
    # A stack a timed-out deploy kept creating may hold resources the first inventory missed.
    yield "stack resource inventory after delete", lambda: _record_resources(ctx, state)
    for role in _cloudwatch_roles(state):
        yield f"retained role {role}", lambda role=role: _delete_role(ctx, role)
    for bucket in _retained(state, "AWS::S3::Bucket"):
        yield f"retained bucket {bucket}", lambda bucket=bucket: _empty_and_delete_bucket(
            ctx, bucket)
    for part in stacks:
        for arn in _physical_ids(state, part, "AWS::SecretsManager::Secret"):
            yield f"secret {arn}", lambda arn=arn: _delete_secret(ctx, arn)
        # Deleting a stack only deregisters its task definitions; INACTIVE revisions stay listed.
        for arn in _physical_ids(state, part, "AWS::ECS::TaskDefinition"):
            yield f"task definition {arn}", lambda arn=arn: _delete_task_definition(ctx, arn)
    if state.get("apps_gone"):
        # The broker must be gone before its configuration can be deleted.
        yield "broker configuration", lambda: _delete_broker_configurations(ctx, state)
    yield "log groups", lambda: _reap_log_groups(
        _client(ctx, "logs"), _log_groups_left(state),
        # Never below the time its three clean passes take, so a gone group is not residue.
        budget_s=max(30.0, min(300.0, left(120.0))))
    if state.get("apps_gone"):
        yield f"staging bucket {state['staging']}", lambda: _empty_and_delete_bucket(
            ctx, state["staging"])
        yield f"toolkit stack {state['toolkit']}", lambda: _delete_stacks_and_wait(
            ctx, [state["toolkit"]], min(900.0, left()))
    else:
        def kept() -> None:
            # A leftover app stack still needs the toolkit's cfn-exec role to be deleted later.
            raise AssertionError("kept: an app stack was not deleted")
        yield f"staging bucket {state['staging']} and toolkit stack {state['toolkit']}", kept
    yield "bootstrap remnant probe", lambda: _check_bootstrap_gone(ctx, state)


def _teardown(ctx, state) -> None:
    """Delete every app stack, what they retain or leave behind, then bootstrap itself.

    Every step runs; each failure is collected and the teardown raises naming all of them.
    """
    errors: list[str] = []
    for label, step in _teardown_steps(ctx, state, time.monotonic() + _TEARDOWN_S):
        try:
            step()
        except Exception as exc:  # noqa: BLE001 — collected and raised below, never swallowed
            errors.append(f"{label}: {exc!r}")
    if errors:
        raise AssertionError("teardown left residue: " + "; ".join(errors))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
