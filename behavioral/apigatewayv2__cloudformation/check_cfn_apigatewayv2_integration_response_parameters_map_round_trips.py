"""cfn-apigatewayv2-integration-response-parameters-map-round-trips."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-apigatewayv2-integration-response-parameters-map-round-trips"
GROUP = "deploy"
SERVICES = ['apigatewayv2', 'cloudformation']

TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}
TAGS_KV = [{"Key": k, "Value": v} for k, v in TAGS.items()]

#: Bounded wait for a route, stage or log record to become observable.
_CONVERGE_WAIT_S = 60

_ECHO_CODE = """
import json
def lambda_handler(event, context):
    return {"statusCode": 200, "headers": {"Content-Type": "application/json"}, "body": json.dumps(event)}
"""


def _tolerant(fn, code):
    """Teardown that tolerates exactly the service's own not-found code."""
    def run_it():
        try:
            fn()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != code:
                raise
    return run_it


def _create_role(ctx, services, actions=()):
    """A role the given service principals assume, with logs (and ``actions``) allowed."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-behav-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": list(services)}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                          Path="/sim2real/", Tags=TAGS_KV)["Role"]["Arn"]

    def _cleanup_role():
        try:
            for pn in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
                iam.delete_role_policy(RoleName=role_name, PolicyName=pn)
            iam.delete_role(RoleName=role_name)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
                raise

    ctx.on_cleanup(_cleanup_role)
    statements = [{"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                                  "logs:PutLogEvents"], "Resource": "*"}]
    if actions:
        statements.append({"Effect": "Allow", "Action": list(actions), "Resource": "*"})
    iam.put_role_policy(RoleName=role_name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    return arn


def _delete_lambda_log_group(ctx, function_name):
    """Delete the log group Lambda creates on a function's first log line; none is fine."""
    try:
        ctx.client("logs").delete_log_group(logGroupName=f"/aws/lambda/{function_name}")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
            raise


def _create_lambda(ctx, handler_code):
    """A python Lambda the gateway may invoke; returns {name, arn}."""
    role_arn = _create_role(ctx, ["lambda.amazonaws.com"])
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-behav-fn-")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", handler_code)
    kwargs = {"FunctionName": name, "Runtime": "python3.12", "Role": role_arn,
              "Handler": "lambda_function.lambda_handler", "Code": {"ZipFile": buf.getvalue()},
              "Timeout": 30, "MemorySize": 128, "Tags": dict(TAGS)}
    ctx.on_cleanup(lambda: _delete_lambda_log_group(ctx, name))
    deadline = time.monotonic() + 40  # a new role is assumable after IAM propagation
    while True:
        try:
            arn = lam.create_function(**kwargs)["FunctionArn"]
            break
        except ClientError as exc:
            if "cannot be assumed" not in str(exc) or time.monotonic() >= deadline:
                raise
            time.sleep(3)
    ctx.on_cleanup(_tolerant(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + 60
    while lam.get_function_configuration(FunctionName=name).get("State") != "Active":
        if time.monotonic() >= deadline:
            raise AssertionError(f"lambda {name} not Active within 60s")
        time.sleep(2)
    lam.add_permission(FunctionName=name, StatementId="apigw-invoke",
                       Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:*/*")
    return {"name": name, "arn": arn}


def _stack(ctx, name, template):
    """Create the stack and wait for a terminal status; returns the DescribeStacks entry."""
    cfn = ctx.client("cloudformation")
    stack_id = cfn.create_stack(StackName=name, TemplateBody=json.dumps(template),
                                Tags=TAGS_KV)["StackId"]
    ctx.on_cleanup(lambda: _delete_stack(ctx, stack_id))
    return _wait_stack(ctx, stack_id)


def _wait_stack(ctx, stack_id):
    cfn = ctx.client("cloudformation")
    deadline = time.monotonic() + 600
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() >= deadline:
            raise AssertionError(f"stack {stack_id} still {stack['StackStatus']} after 600s")
        time.sleep(3)


def _delete_stack(ctx, stack_id):
    cfn = ctx.client("cloudformation")
    cfn.delete_stack(StackName=stack_id)
    stack = _wait_stack(ctx, stack_id)
    if stack["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_id} ended {stack['StackStatus']} on delete")


def _failures(ctx, stack_id):
    events = ctx.client("cloudformation").describe_stack_events(StackName=stack_id)["StackEvents"]
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason")) for e in events
            if e["ResourceStatus"].endswith("_FAILED")]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Integration whose ResponseParameters use the ResponseParameterMap list
    form deploys, and GetIntegration reports them as the status-keyed parameter map."""
    agw = ctx.client("apigatewayv2")
    fn = _create_lambda(ctx, _ECHO_CODE)
    template = {"Resources": {
        "Api": {"Type": "AWS::ApiGatewayV2::Api", "Properties": {
            "Name": ctx.unique_name("sim2real-behav-cfn-"), "ProtocolType": "HTTP"}},
        "Integ": {"Type": "AWS::ApiGatewayV2::Integration", "Properties": {
            "ApiId": {"Ref": "Api"}, "IntegrationType": "AWS_PROXY", "IntegrationUri": fn["arn"],
            "PayloadFormatVersion": "2.0",
            "ResponseParameters": {"200": {"ResponseParameters": [
                {"Source": "headerValue", "Destination": "append:header.header2"}]}}}},
    }, "Outputs": {"ApiId": {"Value": {"Ref": "Api"}}, "IntegId": {"Value": {"Ref": "Integ"}}}}
    stack = _stack(ctx, ctx.unique_name("sim2real-behav-stk-"), template)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"create ended {stack['StackStatus']}: {_failures(ctx, stack['StackId'])!r}"
    )
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
    integ = agw.get_integration(ApiId=outputs["ApiId"], IntegrationId=outputs["IntegId"])
    assert integ.get("ResponseParameters") == {"200": {"append:header.header2": "headerValue"}}, (
        f"GetIntegration ResponseParameters: {integ.get('ResponseParameters')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
