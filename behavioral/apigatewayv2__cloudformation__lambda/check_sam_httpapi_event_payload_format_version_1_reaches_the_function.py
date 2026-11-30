"""sam-httpapi-event-payload-format-version-1-reaches-the-function."""

from __future__ import annotations

import json
import time

import requests

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sam-httpapi-event-payload-format-version-1-reaches-the-function"
GROUP = "deploy-sam-transform"
SERVICES = ['apigatewayv2', 'cloudformation', 'lambda']


_TEMPLATE = """Transform: AWS::Serverless-2016-10-31
Parameters:
  FunctionName: {Type: String}
Globals:
  HttpApi:
    Auth:
      EnableIamAuthorizer: true
      DefaultAuthorizer: AWS_IAM
Resources:
  Fn:
    Type: AWS::Serverless::Function
    Properties:
      FunctionName: !Ref FunctionName
      Runtime: python3.12
      Handler: index.handler
      InlineCode: |
        import json
        def handler(event, context):
            return {"statusCode": 200, "body": json.dumps({"version": event.get("version")})}
      Events:
        Get: {Type: HttpApi, Properties: {Path: /v, Method: GET, PayloadFormatVersion: "1.0", TimeoutInMillis: 5000}}
Outputs:
  ApiId: {Value: !Ref ServerlessHttpApi}
"""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A SAM HttpApi event with PayloadFormatVersion 1.0 and TimeoutInMillis 5000 configures the integration
    that way, and a SigV4-signed request through the IAM-authorized API hands the function a version 1.0 event.

    Reference: https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/sam-property-function-httpapi.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-samhpf-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    stack_id, status = _create_stack(ctx, cfn, "sim2real-samhpf-", _TEMPLATE, {"FunctionName": fn})
    assert status == "CREATE_COMPLETE", f"create ended {status}: {_failures(cfn, stack_id)!r}"
    resources = _processed(cfn, stack_id)["Resources"]
    types = {lid: r["Type"] for lid, r in resources.items()}
    apigw = ctx.client("apigatewayv2")
    api = apigw.get_api(ApiId=_outputs(cfn, stack_id)["ApiId"])
    integrations = apigw.get_integrations(ApiId=api["ApiId"])["Items"]
    got = [(i.get("PayloadFormatVersion"), i.get("TimeoutInMillis")) for i in integrations]
    assert got == [("1.0", 5000)], f"integrations (PayloadFormatVersion, TimeoutInMillis) {got!r}"
    url = ctx.stage_url(api["ApiEndpoint"], "$default") + "/v"
    resp = _poll(lambda: requests.get(url, headers=_signed(ctx, url), timeout=15, verify=ctx.http_verify),
                 lambda r: r.status_code == 200, timeout_s=120, interval_s=5, what=f"GET {url} 200")
    assert resp.json() == {"version": "1.0"}, f"the function saw event version {resp.text!r}"


def _signed(ctx, url: str) -> dict:
    """SigV4 headers for a GET of ``url``, signed for execute-api with the caller's own credentials."""
    frozen = ctx.client("lambda")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(frozen, "execute-api", ctx.region).add_auth(req)
    return dict(req.headers.items())


def _poll(probe, done, *, timeout_s: float, interval_s: float = 3.0, what: str = "condition"):
    """probe() until done(result); returns the result and raises at the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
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
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


_CAPS = ["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM", "CAPABILITY_AUTO_EXPAND"]


def _settle(cfn, stack_id: str) -> str:
    return _poll(lambda: cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"],
                 lambda s: not s.endswith("_IN_PROGRESS"), timeout_s=600, interval_s=5,
                 what=f"stack {stack_id} settled")


def _delete_stack(cfn, stack_id: str) -> None:
    status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS"):
        _settle(cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_id} delete ended {final}: {_failures(cfn, stack_id)!r}")


def _create_stack(ctx, cfn, prefix: str, body: str, params: dict | None = None):
    """(stack id, terminal status) of a create; the stack is deleted at cleanup."""
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name(prefix), TemplateBody=body, Capabilities=_CAPS,
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in (params or {}).items()],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cfn, sid))
    return stack_id, _settle(cfn, stack_id)


def _failures(cfn, stack_id: str) -> list:
    """(logical id, reason) of every failed resource event, for a failing assert's message."""
    events = cfn.describe_stack_events(StackName=stack_id)["StackEvents"]
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason")) for e in events
            if e["ResourceStatus"].endswith("FAILED")]


def _outputs(cfn, stack_id: str) -> dict:
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o.get("OutputValue") for o in stack.get("Outputs", [])}


def _processed(cfn, stack_id: str) -> dict:
    """The stack's template after the transform ran."""
    body = cfn.get_template(StackName=stack_id, TemplateStage="Processed")["TemplateBody"]
    return json.loads(body) if isinstance(body, str) else body


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
