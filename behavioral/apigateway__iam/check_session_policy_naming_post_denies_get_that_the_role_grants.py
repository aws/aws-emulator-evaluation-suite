"""session-policy-naming-post-denies-get-that-the-role-grants."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-policy-naming-post-denies-get-that-the-role-grants"
GROUP = "iam-authorization"
SERVICES = ["apigateway", "iam", "sts"]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A role granted GET on the agreement endpoint is served, but a session of it assumed with a
    session policy that allows only POST is refused 403 on GET, and a session policy allowing GET
    is served again: the stage intersects the role's grant with the session policy.
    """
    est = _estate(ctx)
    url = est["base"] + f"/data-agreements/{_AGREEMENT}"
    role = _role(ctx, est, [_allow(f"{est['arn']}/{_STAGE}/GET/*")])
    want = {"agreementId": _AGREEMENT, "served": "GET"}

    status, _, body = _await(lambda: _invoke(ctx, url, _session(ctx, role)), lambda r: r[0] == 200,
                             "the role's own session to be served")
    assert _json(body) == want, f"the role's session was served {body!r}, expected {want!r}"

    post_only = _policy(f"{est['arn']}/{_STAGE}/POST/*")
    status, headers, body = _await(
        lambda: _invoke(ctx, url, _session(ctx, role, post_only)),
        lambda r: r[1].get("x-amzn-errortype") != "UnrecognizedClientException",
        "a POST-scoped session to be evaluated")
    got = (status, headers.get("x-amzn-errortype"), (_json(body) or {}).get("Message"))
    masked = "*" * 8 + est["account"][-4:]
    expected = (403, "AccessDeniedException",
                f"User: {role['session_arn']} is not authorized to perform: execute-api:Invoke on "
                f"resource: arn:aws:execute-api:{ctx.region}:{masked}:{est['api_id']}/{_STAGE}/GET/"
                f"data-agreements/{_AGREEMENT} because no session policy allows the "
                f"execute-api:Invoke action")
    assert got == expected, f"the POST-scoped session's GET returned {got!r}, expected {expected!r}"

    get_only = _policy(f"{est['arn']}/{_STAGE}/GET/*")
    status, _, body = _await(lambda: _invoke(ctx, url, _session(ctx, role, get_only)),
                             lambda r: r[0] == 200, "a GET-scoped session to be served")
    assert _json(body) == want, f"the GET-scoped session was served {body!r}, expected {want!r}"


#: REST API /data-agreements/{agreementId} with ONE method, GET (AWS_IAM), behind a MOCK that echoes
#: the path parameter and the verb, deployed to stage "beta".
_STAGE = "beta"
_AGREEMENT = "dua-001"
_POLICY = "invoke-execute-api"
_SESSION = "sim2real-agr"
_STREAK = 2
#: A new role's grant and a new deployment converge within about a minute; the tail is the deadline.
_PROPAGATION_DEADLINE_S = 240
_MOCK_RESPONSE = '{"agreementId": "$input.params(\'agreementId\')", "served": "$context.httpMethod"}'


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _estate(ctx) -> dict:
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-agr-api-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _delete_rest_api(ag, api_id))
    root_id = next(r["id"] for page in ag.get_paginator("get_resources").paginate(restApiId=api_id)
                   for r in page["items"] if r["path"] == "/")
    parent_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="data-agreements")["id"]
    child_id = ag.create_resource(restApiId=api_id, parentId=parent_id, pathPart="{agreementId}")["id"]
    ag.put_method(restApiId=api_id, resourceId=child_id, httpMethod="GET", authorizationType="AWS_IAM")
    ag.put_integration(restApiId=api_id, resourceId=child_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=child_id, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=child_id, httpMethod="GET",
                                statusCode="200", selectionPattern="",
                                responseTemplates={"application/json": _MOCK_RESPONSE})
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    return {"api_id": api_id, "account": ctx.account,
            "base": ctx.rest_api_url(api_id, _STAGE).rstrip("/"),
            "arn": f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}"}


def _delete_rest_api(ag, api_id: str, budget_s: float = 150.0) -> None:
    """DeleteRestApi is rate-limited per account: retry that refusal only; any other failure raises."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or time.monotonic() > deadline:
                raise
        time.sleep(10)


def _allow(resource: str) -> dict:
    return {"Effect": "Allow", "Action": "execute-api:Invoke", "Resource": resource}


def _policy(resource: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [_allow(resource)]})


def _role(ctx, est: dict, statements) -> dict:
    """A role this account may assume, with one inline execute-api policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-agr-sess-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{est['account']}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_POLICY, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": list(statements)}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_POLICY),
                             "NoSuchEntity"))
    return {"name": name, "arn": arn,
            "session_arn": f"arn:aws:sts::{est['account']}:assumed-role/{name}/{_SESSION}"}


def _session(ctx, role: dict, policy: str | None = None) -> Credentials:
    """Fresh credentials for `role`, scoped by `policy` when given. A new role's trust exposes no
    condition to poll; the bounded AccessDenied retry at first use is what makes this correct."""
    sts = ctx.client("sts")
    kwargs = {"RoleArn": role["arn"], "RoleSessionName": _SESSION}
    if policy is not None:
        kwargs["Policy"] = policy
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            c = sts.assume_role(**kwargs)["Credentials"]
            return Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
        time.sleep(3)


def _invoke(ctx, url: str, creds, method: str = "GET"):
    """(status, lowercased headers, body) of one request SigV4-signed for execute-api."""
    req = AWSRequest(method=method, url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    request = urllib.request.Request(url, method=method, headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(request, timeout=15) as resp:  # noqa: S310 - https stage URL
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, exc.read().decode()


def _await(probe, pred, what: str, timeout_s: float = _PROPAGATION_DEADLINE_S):
    """Re-issue probe() until pred holds for _STREAK consecutive responses."""
    deadline = time.monotonic() + timeout_s
    streak, last = 0, None
    while time.monotonic() < deadline:
        last = probe()
        streak = streak + 1 if pred(last) else 0
        if streak >= _STREAK:
            return last
        time.sleep(3 if streak == 0 else 1)
    raise AssertionError(f"timed out after {timeout_s}s waiting for {what}; last={last!r}")


def _json(text):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
