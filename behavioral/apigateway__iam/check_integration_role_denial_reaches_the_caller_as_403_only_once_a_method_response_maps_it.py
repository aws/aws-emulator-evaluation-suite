"""integration-role-denial-reaches-the-caller-as-403-only-once-a-method-response-maps-it."""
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

CHECK = "integration-role-denial-reaches-the-caller-as-403-only-once-a-method-response-maps-it"
GROUP = "integration-response-mapping"
SERVICES = ["apigateway", "iam"]

_STAGE = "probe"
_SESSION = "sim2real-caller"
_TAG = {"sim2real": CHECK}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _paced(fn, **kwargs):
    """Call ``fn`` and wait out API Gateway's request pacing, at most eight tries."""
    pause = 2.0
    for attempt in range(8):
        try:
            return fn(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _role(ctx, iam, principal: dict, label: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


def _inline(ctx, iam, role: str, policy: str, action: str, resource: str) -> None:
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": action, "Resource": resource}]}
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
                             "NoSuchEntity"))


def _assume(sts, role_arn: str) -> Credentials:
    # A new role's trust has no readiness signal; a bounded AccessDenied retry covers it.
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            return Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _signed_get(ctx, url: str, creds: Credentials) -> tuple[int, str]:
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    request = urllib.request.Request(url, method="GET", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(request, timeout=20) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _settle(ctx, probe, accept, what: str, budget_s: float = 240.0):
    """Poll ``probe()`` until ``accept`` holds on three answers in a row, then return the last."""
    left = ctx.time_left()
    if left is not None:
        budget_s = max(30.0, min(budget_s, left - 60.0))
    deadline = time.monotonic() + budget_s
    streak, last = 0, None
    while True:
        last = probe()
        streak = streak + 1 if accept(last) else 0
        if streak == 3:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}; last={last!r}")
        time.sleep(1.0 if streak else 2.0)


def _backend_denied(answer) -> bool:
    return "iam:GetRole" in answer[1]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An IAM denial of the integration role passes through the default mapping as 200, fails as
    500 when mapped to a status with no method response, and reaches the caller as 403 once one
    exists; once IAM grants the role, the same request returns the role's own record.
    """
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    api_name = ctx.unique_name("sim2real-xsvc-rolemap-")
    api = _paced(apigw.create_rest_api, name=api_name, tags=_TAG,
                 endpointConfiguration={"types": ["REGIONAL"]})
    api_id = api["id"]
    ctx.on_cleanup(_teardown(lambda: _paced(apigw.delete_rest_api, restApiId=api_id),
                             "NotFoundException"))
    api_arn = f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*"

    caller, caller_arn = _role(ctx, iam, {"AWS": f"arn:aws:iam::{ctx.account}:root"}, "caller")
    _inline(ctx, iam, caller, "invoke-own-api", "execute-api:Invoke", api_arn)
    backend, backend_arn = _role(ctx, iam, {"Service": "apigateway.amazonaws.com"}, "backend")

    res_id = _paced(apigw.create_resource, restApiId=api_id, parentId=api["rootResourceId"],
                    pathPart="self")["id"]
    method = {"restApiId": api_id, "resourceId": res_id, "httpMethod": "GET"}
    _paced(apigw.put_method, authorizationType="AWS_IAM", **method)
    # The backend reads the integration role's own IAM record.
    _paced(apigw.put_integration, type="AWS", integrationHttpMethod="GET",
           uri=f"arn:aws:apigateway:{ctx.region}:iam:action/GetRole",
           requestParameters={"integration.request.querystring.RoleName": f"'{backend}'",
                              "integration.request.querystring.Version": "'2010-05-08'"},
           credentials=backend_arn, **method)
    _paced(apigw.put_method_response, statusCode="200", **method)
    _paced(apigw.put_integration_response, statusCode="200", **method)

    _paced(apigw.create_deployment, restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.rest_api_url(api_id, _STAGE)}/self"
    creds = _assume(sts, caller_arn)

    # The role has no iam:GetRole; IAM refuses it, and only the default mapping exists.
    status, body = _settle(ctx, lambda: _signed_get(ctx, url, creds),
                           lambda a: a[0] == 200 and _backend_denied(a),
                           "the backend's denial to arrive through the default 200 mapping")
    assert "GetRoleResult" not in body, (
        f"a denied backend answer still carried the role record: {body[:300]!r}")

    # A 403 integration response is stored without a 403 method response, but cannot be served.
    mapped = _paced(apigw.put_integration_response, statusCode="403", selectionPattern="403",
                    **method)
    assert (mapped["statusCode"], mapped["selectionPattern"]) == ("403", "403"), (
        f"the 403 integration response reads {mapped!r}")
    got = _refused(lambda: apigw.get_method_response(statusCode="403", **method))
    assert got == ("NotFoundException", "Invalid Response status code specified"), (
        f"reading the absent 403 method response gave {got!r}")
    _paced(apigw.create_deployment, restApiId=api_id, stageName=_STAGE)
    status, body = _settle(ctx, lambda: _signed_get(ctx, url, creds),
                           lambda a: a[0] != 200,
                           "the deployment holding the unmatched 403 mapping to serve")
    assert (status, json.loads(body)) == (500, {"message": "Internal server error"}), (
        f"a backend 403 mapped to a status with no method response answered {status} {body[:300]!r}")

    # With the compatible 403 method response in place the same denial reaches the caller as 403.
    _paced(apigw.put_method_response, statusCode="403", **method)
    _paced(apigw.create_deployment, restApiId=api_id, stageName=_STAGE)
    status, body = _settle(ctx, lambda: _signed_get(ctx, url, creds),
                           lambda a: a[0] == 403 and _backend_denied(a),
                           "the backend's denial to arrive as a mapped 403")

    # IAM now grants the role its own record; the same request returns it.
    _inline(ctx, iam, backend, "read-own-role", "iam:GetRole", backend_arn)
    status, body = _settle(ctx, lambda: _signed_get(ctx, url, creds),
                           lambda a: a[0] == 200 and not _backend_denied(a),
                           "the granted backend read to be served", budget_s=300.0)
    role = json.loads(body)["GetRoleResponse"]["GetRoleResult"]["Role"]
    assert (role["RoleName"], role["Arn"]) == (backend, backend_arn), (
        f"the granted backend returned a role record of {len(role)} fields that is not the "
        f"integration role's own (name matches: {role.get('RoleName') == backend})")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
