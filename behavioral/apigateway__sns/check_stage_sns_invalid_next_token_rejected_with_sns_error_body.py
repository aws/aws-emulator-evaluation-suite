"""stage-sns-invalid-next-token-rejected-with-sns-error-body."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stage-sns-invalid-next-token-rejected-with-sns-error-body"
GROUP = "aws-service-integration"
SERVICES = ["apigateway", "sns"]

_STAGE = "edge"
_BOGUS_TOKEN = "not-a-token-sns-ever-issued"


def _trust() -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]})


def _permit_list() -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sns:ListTopics", "Resource": "*"}]})


def _delete(fn, *absent):
    """Teardown wrapper: ``absent`` codes mean the resource is already gone; anything else raises."""
    def inner():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise
    return inner


def _get(ctx, url, token=None):
    """GET the stage; a 500 that only means the integration role is not assumable yet on every
    host is sent again, at most five times."""
    params = None if token is None else {"NextToken": token}
    for attempt in range(5):
        r = requests.get(url, params=params, headers={"Accept": "application/json"},
                         timeout=30, verify=ctx.http_verify)
        try:
            body = r.json()
        except ValueError:
            body = r.text
        if not (r.status_code == 500 and body == {"message": "Internal server error"}):
            break
        time.sleep(2 * (attempt + 1))
    return r.status_code, body


def _until_listing(ctx, url, budget_s=120.0):
    """The new role and stage settle late; repeat the plain GET until three answers in a row list."""
    left = ctx.time_left()
    end = time.monotonic() + (budget_s if left is None else min(budget_s, max(left - 60, 10)))
    streak = 0
    while True:
        status, body = _get(ctx, url)
        good = status == 200 and isinstance(body, dict) and "ListTopicsResponse" in body
        streak = streak + 1 if good else 0
        if streak == 3:
            return body
        if time.monotonic() > end:
            raise AssertionError(f"plain GET never listed topics: {status} {body!r:.300}")
        if not good:
            time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A NextToken SNS never issued, mapped through the stage to ListTopics, is refused by SNS and
    the stage answers the 4xx-selected response carrying SNS's InvalidParameter error document.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-integration-settings-integration-response.html
    """
    sns = ctx.client("sns")
    iam = ctx.client("iam")
    apigw = ctx.client("apigateway")

    own_topic = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-nt-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    ctx.on_cleanup(_delete(lambda: sns.delete_topic(TopicArn=own_topic), "NotFound"))

    role = ctx.unique_name("sim2real-xsvc-nt-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_trust(),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_delete(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="topics-read", PolicyDocument=_permit_list())
    ctx.on_cleanup(_delete(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="topics-read"), "NoSuchEntity"))

    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-nt-api-"),
                                   endpointConfiguration={"types": ["REGIONAL"]},
                                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_delete(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = [r for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"][0]["id"]
    rid = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="list")["id"]
    method = {"restApiId": api_id, "resourceId": rid, "httpMethod": "GET"}
    apigw.put_method(**method, authorizationType="NONE",
                     requestParameters={"method.request.querystring.NextToken": False})
    apigw.put_integration(
        **method, type="AWS", integrationHttpMethod="GET", credentials=role_arn,
        uri=f"arn:aws:apigateway:{ctx.region}:sns:action/ListTopics",
        requestParameters={
            "integration.request.querystring.NextToken": "method.request.querystring.NextToken"},
    )
    for code in ("200", "400"):
        apigw.put_method_response(**method, statusCode=code)
    apigw.put_integration_response(**method, statusCode="200", selectionPattern="")
    apigw.put_integration_response(**method, statusCode="400", selectionPattern="4\\d{2}")
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/list"

    control = _until_listing(ctx, url)
    assert "ListTopicsResult" in control["ListTopicsResponse"], f"control body {control!r:.300}"

    status, body = _get(ctx, url, _BOGUS_TOKEN)
    assert status == 400, f"an unissued NextToken answered {status}, expected 400: {body!r:.300}"
    assert isinstance(body, dict) and "ListTopicsResponse" not in body, (
        f"the refused request still returned a listing: {body!r:.300}")
    assert sorted(body) == ["Error", "RequestId"], f"SNS error document keys were {body!r:.300}"
    err = body["Error"]
    got = (err.get("Code"), err.get("Message"), err.get("Type"))
    assert body["RequestId"].count("-") == 4, f"RequestId {body['RequestId']!r} is not a request-id form"
    assert got == ("InvalidParameter", "Invalid parameter: NextToken", "Sender"), (
        f"SNS error passed through was {got!r}")

    status, again = _get(ctx, url)
    assert status == 200 and "ListTopicsResponse" in again, (
        f"the same GET without the token answered {status}: {again!r:.300}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
