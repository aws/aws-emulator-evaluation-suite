"""list-topics-service-proxy-stage-returns-the-sns-answer-unchanged."""
from __future__ import annotations

import json
import re
import time
import urllib.parse

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-topics-service-proxy-stage-returns-the-sns-answer-unchanged"
GROUP = "service-integration"
SERVICES = ["apigateway", "sns"]

_STAGE = "live"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_LIST_ONLY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sns:ListTopics", "Resource": "*"}],
}
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _gone_ok(undo, *not_found):
    """Cleanup that tolerates only the resource's own not-found codes."""

    def _call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return _call


def _remove_api(apigw, api_id):
    """DeleteRestApi is rate limited per account, so back off a few bounded times."""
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
            time.sleep(min(20, 2 ** (attempt + 1)))


def _remove_role(iam, name):
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _signed_get(ctx, url):
    """GET ``url`` signed for execute-api as the run's caller; (status, body text)."""
    env = ctx.subprocess_env()
    creds = Credentials(env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY"),
                        env.get("AWS_SESSION_TOKEN"))
    assert creds.access_key and creds.secret_key, "no caller keys are available to sign with"
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.get(url, headers=dict(req.headers.items()), verify=ctx.http_verify,
                        timeout=30)
    return resp.status_code, resp.text


def _first_answer(ctx, url, budget_s=120.0):
    """Poll a fresh stage until the integration answers 200 (DNS, role trust and deploy settle)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status, text = _signed_get(ctx, url)
        except requests.ConnectionError as exc:
            # A just-created API's host name takes a moment to resolve.
            status, text = None, str(exc)
        if status == 200 and text.startswith("{\"ListTopicsResponse\""):
            return text
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage never answered the topic list: {status} {text[:300]!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A GET on a stage whose method is an AWS integration with the SNS ListTopics action returns
    SNS's own JSON answer untouched: the native key set, an SNS UUID RequestId, and the caller's
    own topic among the listed ARNs.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/getting-started-aws-proxy.html
    """
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")
    sns = ctx.client("sns")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    topic_name = ctx.unique_name("sim2real-xsvc-listed-")
    topic_arn = sns.create_topic(Name=topic_name, Tags=tag)["TopicArn"]
    ctx.on_cleanup(_gone_ok(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    role = ctx.unique_name("sim2real-xsvc-snslist-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="list-topics",
                        PolicyDocument=json.dumps(_LIST_ONLY))

    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-snsproxy-"),
                                   endpointConfiguration={"types": ["REGIONAL"]},
                                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _remove_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"]
                if r["path"] == "/")
    res_id = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="topics")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                     authorizationType="AWS_IAM",
                     requestParameters={"method.request.querystring.NextToken": False})
    apigw.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", type="AWS",
        integrationHttpMethod="GET", credentials=role_arn,
        uri=f"arn:aws:apigateway:{ctx.region}:sns:action/ListTopics",
        requestParameters={
            "integration.request.querystring.NextToken": "method.request.querystring.NextToken",
        },
    )
    apigw.put_method_response(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                              statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                                   statusCode="200", selectionPattern="")
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    base = f"{ctx.api_url(api_id, _STAGE)}/topics"
    pages = [json.loads(_first_answer(ctx, base))]
    while pages[-1]["ListTopicsResponse"]["ListTopicsResult"]["NextToken"] and len(pages) < 20:
        token = pages[-1]["ListTopicsResponse"]["ListTopicsResult"]["NextToken"]
        status, text = _signed_get(ctx, f"{base}?{urllib.parse.urlencode({'NextToken': token})}")
        assert status == 200, f"page {len(pages) + 1} through the stage answered {status}: {text[:300]!r}"
        pages.append(json.loads(text))

    for n, page in enumerate(pages, 1):
        assert set(page) == {"ListTopicsResponse"}, f"page {n} top-level keys: {sorted(page)!r}"
        body = page["ListTopicsResponse"]
        assert set(body) == {"ListTopicsResult", "ResponseMetadata"}, (
            f"page {n} ListTopicsResponse keys: {sorted(body)!r}"
        )
        assert set(body["ListTopicsResult"]) == {"NextToken", "Topics"}, (
            f"page {n} ListTopicsResult keys: {sorted(body['ListTopicsResult'])!r}"
        )
        assert set(body["ResponseMetadata"]) == {"RequestId"}, (
            f"page {n} ResponseMetadata keys: {sorted(body['ResponseMetadata'])!r}"
        )
        request_id = body["ResponseMetadata"]["RequestId"]
        assert isinstance(request_id, str) and _UUID.fullmatch(request_id), (
            f"page {n} RequestId is not a lowercase UUID: {len(str(request_id))} chars"
        )
        shapes = {tuple(sorted(t)) for t in body["ListTopicsResult"]["Topics"]}
        assert shapes <= {("TopicArn",)}, f"page {n} topic entries have keys {sorted(shapes)!r}"

    assert pages[-1]["ListTopicsResponse"]["ListTopicsResult"]["NextToken"] is None, (
        f"the listing did not end within {len(pages)} pages"
    )
    through_stage = [t["TopicArn"] for p in pages
                     for t in p["ListTopicsResponse"]["ListTopicsResult"]["Topics"]]
    assert topic_arn in through_stage, (
        f"the check's topic is missing from {len(through_stage)} ARNs listed through the stage"
    )
    prefix = f"arn:aws:sns:{ctx.region}:{ctx.account}:"
    foreign = [a for a in through_stage if not a.startswith(prefix)]
    assert foreign == [], f"{len(foreign)} listed ARN(s) are outside this account and Region"

    attrs = sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]
    assert attrs["TopicArn"] == topic_arn, (
        "GetTopicAttributes reads the listed topic back under a different ARN"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
