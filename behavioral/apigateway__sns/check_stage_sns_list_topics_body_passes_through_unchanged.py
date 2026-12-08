"""stage-sns-list-topics-body-passes-through-unchanged."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stage-sns-list-topics-body-passes-through-unchanged"
GROUP = "aws-service-integration"
SERVICES = ["apigateway", "sns"]

_STAGE = "live"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_LIST_ONLY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sns:ListTopics", "Resource": "*"}],
}


def _gone_ok(undo, *codes):
    """Run ``undo``; only the named not-found codes count as already deleted."""
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return call


def _fetch(ctx, url, params=None):
    """GET ``url`` over raw HTTPS; returns (status, parsed JSON or the raw text). The 500 a host
    answers while the integration role is not yet assumable there is retried, at most five times."""
    for attempt in range(5):
        resp = requests.get(url, params=params, headers={"Accept": "application/json"},
                            timeout=30, verify=ctx.http_verify)
        try:
            body = resp.json()
        except ValueError:
            body = resp.text
        if not (resp.status_code == 500 and body == {"message": "Internal server error"}):
            break
        time.sleep(2 * (attempt + 1))
    return resp.status_code, body


def _first_listing(ctx, url, budget_s=120.0):
    """Poll the stage until three answers in a row are ListTopics documents: the role settles late."""
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else min(budget_s, max(left - 60, 10)))
    run_of_good = 0
    while True:
        status, body = _fetch(ctx, url)
        ok = status == 200 and isinstance(body, dict) and "ListTopicsResponse" in body
        run_of_good = run_of_good + 1 if ok else 0
        if run_of_good == 3:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"stage never served a ListTopics body: status {status}, body {body!r:.300}")
        if not ok:
            time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A deployed GET method with an AWS integration on SNS ListTopics serves SNS's own JSON
    document unchanged: every page has SNS's envelope and the topic the caller created is listed.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/getting-started-aws-proxy.html
    """
    sns = ctx.client("sns")
    iam = ctx.client("iam")
    apigw = ctx.client("apigateway")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-lt-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    ctx.on_cleanup(_gone_ok(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    role = ctx.unique_name("sim2real-xsvc-lt-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="list-topics", PolicyDocument=json.dumps(_LIST_ONLY))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="list-topics"), "NoSuchEntity"))

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-lt-api-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_gone_ok(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res_id = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="topics")["id"]
    apigw.put_method(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", authorizationType="NONE",
        requestParameters={"method.request.querystring.NextToken": False},
    )
    apigw.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", type="AWS",
        integrationHttpMethod="GET", credentials=role_arn,
        uri=f"arn:aws:apigateway:{ctx.region}:sns:action/ListTopics",
        requestParameters={
            "integration.request.querystring.NextToken": "method.request.querystring.NextToken"},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=res_id, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", statusCode="200", selectionPattern="")
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    url = f"{ctx.api_url(api_id, _STAGE)}/topics"
    page = _first_listing(ctx, url)
    seen: list[str] = []
    for _ in range(30):
        assert set(page) == {"ListTopicsResponse"}, f"top-level keys were {sorted(page)!r}"
        envelope = page["ListTopicsResponse"]
        assert set(envelope) == {"ListTopicsResult", "ResponseMetadata"}, (
            f"ListTopicsResponse keys were {sorted(envelope)!r}")
        request_id = envelope["ResponseMetadata"].get("RequestId")
        assert isinstance(request_id, str) and len(request_id) == 36, (
            f"ResponseMetadata.RequestId was {request_id!r}, expected a 36-character request id")
        result = envelope["ListTopicsResult"]
        assert set(result) == {"NextToken", "Topics"}, f"ListTopicsResult keys were {sorted(result)!r}"
        for entry in result["Topics"]:
            assert set(entry) == {"TopicArn"}, f"a Topics entry carried keys {sorted(entry)!r}"
            seen.append(entry["TopicArn"])
        token = result["NextToken"]
        if token is None:
            break
        status, page = _fetch(ctx, url, {"NextToken": token})
        assert status == 200 and isinstance(page, dict), f"next page answered {status}: {page!r:.300}"
    else:
        raise AssertionError("the stage kept returning a NextToken after 30 pages")

    assert topic_arn in seen, (
        f"the created topic is not among the {len(seen)} TopicArn values the stage served")
    assert all(a.startswith(f"arn:aws:sns:{ctx.region}:{ctx.account}:") for a in seen), (
        "a served TopicArn is outside this account and Region")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
