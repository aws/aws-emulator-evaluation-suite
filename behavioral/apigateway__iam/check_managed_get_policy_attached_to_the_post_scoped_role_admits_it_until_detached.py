"""managed-get-policy-attached-to-the-post-scoped-role-admits-it-until-detached."""
from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-get-policy-attached-to-the-post-scoped-role-admits-it-until-detached"
GROUP = "iam-authorization"
SERVICES = ["apigateway", "iam", "sts"]

@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Attaching a managed policy granting beta/GET/* to a role whose inline policy grants only POST
    gets a fresh session served (identity policies are a union) with the inline policy unchanged;
    after detaching it a fresh session is refused 403 AccessDeniedException again."""
    est = _estate(ctx)
    iam = ctx.client("iam")
    path = f"/data-agreements/{_AGREEMENT}"
    url = _url(est, path)
    role = _role(ctx, est, "managed", [_allow(f"{est['arn']}/{_STAGE}/POST/*")])
    barrier = _role(ctx, est, "get", [_allow(f"{est['arn']}/{_STAGE}/GET/*")])
    _served(est, ctx, _session(ctx, barrier))
    status, headers, _ = _decided(ctx, url, role)
    assert status == 403 and headers.get("x-amzn-errortype") == "AccessDeniedException", (
        f"before the attachment the POST-scoped role's GET returned {status!r} {headers!r}")

    policy_arn = iam.create_policy(
        PolicyName=ctx.unique_name("sim2real-agr-getgrant-"),
        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                   "Statement": [_allow(f"{est['arn']}/{_STAGE}/GET/*")]}),
    )["Policy"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_policy(PolicyArn=policy_arn))
    iam.attach_role_policy(RoleName=role["name"], PolicyArn=policy_arn)
    ctx.on_cleanup(lambda: _detach(iam, role["name"], policy_arn))

    status, _, body = _await(lambda: _invoke(ctx, url, _session(ctx, role)), lambda r: r[0] == 200,
                             "a fresh session to be served via the managed policy", timeout_s=_FIX_DEADLINE_S)
    assert _json(body) == {"agreementId": _AGREEMENT, "served": "GET"}, f"via the managed policy: {body!r}"
    inline = iam.get_role_policy(RoleName=role["name"], PolicyName=_POLICY)["PolicyDocument"]
    assert inline["Statement"] == [_allow(f"{est['arn']}/{_STAGE}/POST/*")], (
        f"the inline policy changed under the attachment: {inline!r}")

    iam.detach_role_policy(RoleName=role["name"], PolicyArn=policy_arn)
    status, headers, body = _await(lambda: _invoke(ctx, url, _session(ctx, role)), lambda r: r[0] == 403 and r[1].get("x-amzn-errortype") == "AccessDeniedException",
                                   "a fresh session to be refused after the detach", timeout_s=_FIX_DEADLINE_S)
    assert headers.get("x-amzn-errortype") == "AccessDeniedException", (
        f"after the detach x-amzn-ErrorType was {headers.get('x-amzn-errortype')!r} {body!r}")


#: An attach/detach reaches the authorizer in ~10 s for a new session; the deadline is the tail.
_FIX_DEADLINE_S = 420


def _detach(iam, role_name: str, policy_arn: str) -> None:
    try:
        iam.detach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise RuntimeError(f"{policy_arn} still attached to {role_name}: {exc}") from exc


#: A REST API reduced to its authorization surface: /data-agreements/{agreementId}, ONE method
#: (GET, AWS_IAM), stage "beta". A MOCK integration echoes the path parameter and the verb, so the
#: check grades the execute-api authorizer and nothing behind it. Names come from ctx.unique_name.
_STAGE = "beta"
_AGREEMENT = "dua-analytics-001"
_POLICY = "invoke-execute-api"
_SESSION = "sim2real-agr"
_STREAK = 2
#: A new role's grant and a new deployment converge within about a minute; the tail is the deadline.
_PROPAGATION_DEADLINE_S = 240
_MOCK_RESPONSE = '{"agreementId": "$input.params(\'agreementId\')", "served": "$context.httpMethod"}'


def _estate(ctx) -> dict:
    """REST API -> /data-agreements -> /{agreementId} GET (AWS_IAM, MOCK) -> deployment "beta"."""
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-agr-api-"),
        description="Data agreement service API (carved)",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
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
    account = ctx.account
    return {
        "api_id": api_id, "account": account, "root_id": root_id, "parent_id": parent_id,
        "child_id": child_id, "base": ctx.rest_api_url(api_id, _STAGE).rstrip("/"),
        "arn": f"arn:aws:execute-api:{ctx.region}:{account}:{api_id}",
    }


def _delete_rest_api(ag, api_id: str, budget_s: float = 150.0) -> None:
    """DeleteRestApi is rate-limited per ACCOUNT; retry within a bound and say so on a leak."""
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
                raise RuntimeError(f"rest api {api_id} not deleted: {code}") from exc
        time.sleep(10)


def _allow(resource: str) -> dict:
    return {"Effect": "Allow", "Action": "execute-api:Invoke", "Resource": resource}


def _role(ctx, est: dict, tag: str, statements) -> dict:
    """A role the caller's account may assume, with one inline execute-api policy holding
    `statements` (none when empty)."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-agr-{tag}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{est['account']}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName=_POLICY, PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": list(statements)}))
        ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_POLICY))
    return {"name": name, "arn": arn,
            "session_arn": f"arn:aws:sts::{est['account']}:assumed-role/{name}/{_SESSION}"}


def _session(ctx, role: dict) -> Credentials:
    """Fresh credentials for `role`. A new role's trust exposes no condition to poll; the bounded
    AccessDenied retry at first use is what makes this correct."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            c = sts.assume_role(RoleArn=role["arn"], RoleSessionName=_SESSION)["Credentials"]
            return Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
        time.sleep(3)


def _decided(ctx, url: str, role: dict, method: str = "GET"):
    """One signed request by a fresh session of `role`, retrying ONLY UnrecognizedClientException:
    for seconds after a role is created, execute-api can refuse its brand-new session token before
    it evaluates any policy. Any other answer is returned as the decision."""
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        r = _invoke(ctx, url, _session(ctx, role), method=method)
        if r[1].get("x-amzn-errortype") != "UnrecognizedClientException" or time.monotonic() > deadline:
            return r
        time.sleep(3)


def _url(est: dict, path: str) -> str:
    return est["base"] + path


def _invoke(ctx, url: str, creds, method: str = "GET"):
    """(status, lowercased headers, body) of one raw request, SigV4-signed for execute-api unless
    `creds` is None."""
    headers = {}
    if creds is not None:
        req = AWSRequest(method=method, url=url)
        SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
        headers = dict(req.headers.items())
    request = urllib.request.Request(url, method=method, headers=headers)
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


def _served(est: dict, ctx, creds, path: str = f"/data-agreements/{_AGREEMENT}"):
    """Barrier and positive control: `creds` is served the MOCK body for `path`."""
    status, headers, body = _await(lambda: _invoke(ctx, _url(est, path), creds),
                                   lambda r: r[0] == 200, f"a granted GET {path} to be served")
    want = {"agreementId": path.rsplit("/", 1)[1], "served": "GET"}
    assert _json(body) == want, f"the granted GET {path} was served {body!r}, expected {want!r}"
    return status, headers, body


def _denied_tail(est: dict, method: str, path: str) -> str:
    """The end of an identity-policy denial: the method ARN IAM evaluated, then the reason."""
    return (f":{est['api_id']}/{_STAGE}/{method}{path} because no identity-based policy allows "
            f"the execute-api:Invoke action")


def _json(text):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
