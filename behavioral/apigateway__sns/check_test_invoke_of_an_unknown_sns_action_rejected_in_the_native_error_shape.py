"""test-invoke-of-an-unknown-sns-action-rejected-in-the-native-error-shape."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-invoke-of-an-unknown-sns-action-rejected-in-the-native-error-shape"
GROUP = "service-integration"
SERVICES = ["apigateway", "sns"]

_BOGUS_ACTION = "ListTopicsEverywhere"
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_GRANT = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sns:ListTopics", "Resource": "*"}],
}


def _undo(fn, *missing):
    """A cleanup whose only tolerated failure is the resource already being gone."""

    def _go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _go


def _drop_api(apigw, api_id):
    """DeleteRestApi is throttled per account; retry a bounded number of times."""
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


def _drop_role(iam, name):
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _all_topics(apigw, api_id, res_id, budget_s=90.0):
    """Every page of ListTopics as test-invoke returns it, after the new role becomes usable."""
    deadline = time.monotonic() + budget_s
    pages, path = [], "/topics"
    while len(pages) < 20:
        out = apigw.test_invoke_method(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                                       pathWithQueryString=path)
        if not pages and not out["body"].startswith("{\"ListTopicsResponse\""):
            # A role created moments ago is not yet assumable by API Gateway.
            if time.monotonic() > deadline:
                raise AssertionError(f"test-invoke never listed topics: {out['status']} "
                                     f"{out['body'][:300]!r}")
            time.sleep(2)
            continue
        assert out["status"] == 200, f"test-invoke page answered {out['status']}: {out['body'][:300]!r}"
        page = json.loads(out["body"])
        pages.append(page)
        token = page["ListTopicsResponse"]["ListTopicsResult"]["NextToken"]
        if token is None:
            return pages
        path = f"/topics?NextToken={token}"
    raise AssertionError("the topic listing did not end within 20 pages")


def _assert_native_listing(pages, topic_arn, leg):
    for n, page in enumerate(pages, 1):
        assert set(page) == {"ListTopicsResponse"}, f"{leg} page {n} keys {sorted(page)!r}"
        body = page["ListTopicsResponse"]
        assert set(body) == {"ListTopicsResult", "ResponseMetadata"}, (
            f"{leg} page {n} ListTopicsResponse keys {sorted(body)!r}"
        )
        assert set(body["ListTopicsResult"]) == {"NextToken", "Topics"}, (
            f"{leg} page {n} ListTopicsResult keys {sorted(body['ListTopicsResult'])!r}"
        )
        assert list(body["ResponseMetadata"]) == ["RequestId"] and body["ResponseMetadata"]["RequestId"], (
            f"{leg} page {n} ResponseMetadata is {sorted(body['ResponseMetadata'])!r}"
        )
        for entry in body["ListTopicsResult"]["Topics"]:
            assert list(entry) == ["TopicArn"], f"{leg} page {n} topic entry keys {sorted(entry)!r}"
    arns = [t["TopicArn"] for p in pages for t in p["ListTopicsResponse"]["ListTopicsResult"]["Topics"]]
    assert topic_arn in arns, f"{leg}: the check's topic is not among {len(arns)} listed ARNs"


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """TestInvokeMethod on an SNS AWS integration returns SNS's native JSON: ListTopicsResponse for
    ListTopics, and SNS's own InvalidAction ErrorResponse when the integration names an unknown action.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/getting-started-aws-proxy.html
    """
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")
    sns = ctx.client("sns")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-probe-"), Tags=tag)["TopicArn"]
    ctx.on_cleanup(_undo(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    role = ctx.unique_name("sim2real-xsvc-snsti-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="sns-list", PolicyDocument=json.dumps(_GRANT))

    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-snsti-"),
                                   endpointConfiguration={"types": ["REGIONAL"]},
                                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"]
                if r["path"] == "/")
    res_id = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="topics")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                     authorizationType="AWS_IAM",
                     requestParameters={"method.request.querystring.NextToken": False})
    good_uri = f"arn:aws:apigateway:{ctx.region}:sns:action/ListTopics"
    apigw.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", type="AWS",
        integrationHttpMethod="GET", credentials=role_arn, uri=good_uri,
        requestParameters={
            "integration.request.querystring.NextToken": "method.request.querystring.NextToken",
        },
    )
    apigw.put_method_response(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                              statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                                   statusCode="200", selectionPattern="")

    _assert_native_listing(_all_topics(apigw, api_id, res_id), topic_arn, "control")

    bad_uri = f"arn:aws:apigateway:{ctx.region}:sns:action/{_BOGUS_ACTION}"
    apigw.update_integration(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                             patchOperations=[{"op": "replace", "path": "/uri", "value": bad_uri}])
    stored = apigw.get_integration(restApiId=api_id, resourceId=res_id, httpMethod="GET")
    assert stored["uri"] == bad_uri, f"the integration kept uri {stored['uri']!r}"

    refused = apigw.test_invoke_method(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                                       pathWithQueryString="/topics")
    assert refused["status"] == 200, (
        f"the default integration response mapped the SNS error to {refused['status']!r}"
    )
    err = json.loads(refused["body"])
    assert set(err) == {"Error", "RequestId"}, f"the refused body has keys {sorted(err)!r}"
    assert err["RequestId"], "the SNS error body carries an empty RequestId"
    assert (err["Error"]["Code"], err["Error"]["Message"], err["Error"]["Type"]) == (
        "InvalidAction", f"Could not find operation {_BOGUS_ACTION} for version 2010-03-31", "Sender"
    ), f"the unknown action came back as {err['Error']!r}"
    assert "ListTopicsResponse" not in err, f"the refused call still listed topics: {sorted(err)!r}"

    apigw.update_integration(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                             patchOperations=[{"op": "replace", "path": "/uri", "value": good_uri}])
    _assert_native_listing(_all_topics(apigw, api_id, res_id), topic_arn, "restored")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
