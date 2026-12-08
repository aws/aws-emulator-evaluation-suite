"""test-invoke-sns-list-topics-returns-native-shape-before-deploy."""
from __future__ import annotations

import json
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-invoke-sns-list-topics-returns-native-shape-before-deploy"
GROUP = "aws-service-integration"
SERVICES = ["apigateway", "sns"]

_ASSUME_BY_APIGW = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": "sts:AssumeRole",
        "Principal": {"Service": "apigateway.amazonaws.com"},
    }],
})
_GRANT = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["sns:ListTopics"], "Resource": ["*"]}],
})


def _undo(fn, *missing):
    """A teardown that treats only ``missing`` error codes as already gone."""
    def go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return go


def _invoke(apigw, api_id, res_id, path):
    out = apigw.test_invoke_method(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", pathWithQueryString=path)
    try:
        body = json.loads(out.get("body") or "")
    except ValueError:
        body = out.get("body")
    return out["status"], body


def _settled(ctx, apigw, api_id, res_id, budget_s=120.0):
    """Repeat the test call until the new role is assumable: three listings in a row."""
    left = ctx.time_left()
    stop = time.monotonic() + (budget_s if left is None else min(budget_s, max(left - 60, 10)))
    in_a_row = 0
    while True:
        status, body = _invoke(apigw, api_id, res_id, "/names")
        listed = status == 200 and isinstance(body, dict) and "ListTopicsResponse" in body
        in_a_row = in_a_row + 1 if listed else 0
        if in_a_row == 3:
            return body
        if time.monotonic() > stop:
            raise AssertionError(f"test invoke never returned a listing: {status} {body!r:.300}")
        if not listed:
            time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """TestInvokeMethod on a never-deployed GET method integrated with SNS ListTopics returns
    SNS's native JSON: ListTopicsResponse with ListTopicsResult (NextToken, Topics of TopicArn)
    and ResponseMetadata.RequestId, listing the topic this caller created.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/getting-started-aws-proxy.html
    """
    sns = ctx.client("sns")
    iam = ctx.client("iam")
    apigw = ctx.client("apigateway")

    mine = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-ti-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    ctx.on_cleanup(_undo(lambda: sns.delete_topic(TopicArn=mine), "NotFound"))

    role_name = ctx.unique_name("sim2real-xsvc-ti-role-")
    arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_ASSUME_BY_APIGW,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="sns-list", PolicyDocument=_GRANT)
    ctx.on_cleanup(_undo(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="sns-list"), "NoSuchEntity"))

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-ti-api-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_undo(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root_id = [r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"][0]
    res_id = apigw.create_resource(restApiId=api_id, parentId=root_id, pathPart="names")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                     authorizationType="NONE",
                     requestParameters={"method.request.querystring.NextToken": False})
    apigw.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", type="AWS",
        integrationHttpMethod="GET", credentials=arn,
        uri=f"arn:aws:apigateway:{ctx.region}:sns:action/ListTopics",
        requestParameters={
            "integration.request.querystring.NextToken": "method.request.querystring.NextToken"},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=res_id, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                                   statusCode="200", selectionPattern="")

    deployments = apigw.get_deployments(restApiId=api_id)["items"]
    assert deployments == [], f"the API has deployments before any was created: {len(deployments)}"

    doc = _settled(ctx, apigw, api_id, res_id)
    arns: list[str] = []
    pages = 0
    while True:
        pages += 1
        assert list(doc) == ["ListTopicsResponse"], f"top-level keys {list(doc)!r}"
        top = doc["ListTopicsResponse"]
        assert sorted(top) == ["ListTopicsResult", "ResponseMetadata"], f"envelope keys {sorted(top)!r}"
        assert sorted(top["ResponseMetadata"]) == ["RequestId"], (
            f"ResponseMetadata keys {sorted(top['ResponseMetadata'])!r}")
        rid = top["ResponseMetadata"]["RequestId"]
        assert isinstance(rid, str) and rid.count("-") == 4, f"RequestId {rid!r} is not a request-id form"
        listing = top["ListTopicsResult"]
        assert sorted(listing) == ["NextToken", "Topics"], f"result keys {sorted(listing)!r}"
        assert isinstance(listing["Topics"], list), f"Topics was {type(listing['Topics']).__name__}"
        for t in listing["Topics"]:
            assert list(t) == ["TopicArn"], f"Topics entry keys {list(t)!r}"
            arns.append(t["TopicArn"])
        nxt = listing["NextToken"]
        if nxt is None or pages >= 30:
            break
        status, doc = _invoke(apigw, api_id, res_id, "/names?" + urllib.parse.urlencode({"NextToken": nxt}))
        assert status == 200 and isinstance(doc, dict), f"page {pages + 1} answered {status}: {doc!r:.300}"

    assert nxt is None, "the listing still carried a NextToken after 30 pages"
    assert mine in arns, f"the created topic is missing from the {len(arns)} TopicArn values returned"
    assert apigw.get_stages(restApiId=api_id)["item"] == [], "a stage exists though the API was never deployed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
