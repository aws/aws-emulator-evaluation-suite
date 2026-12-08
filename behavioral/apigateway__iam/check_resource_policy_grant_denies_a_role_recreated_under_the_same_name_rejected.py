"""resource-policy-grant-denies-a-role-recreated-under-the-same-name-rejected."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-policy-grant-denies-a-role-recreated-under-the-same-name-rejected"
GROUP = "resource-policy"
SERVICES = ["apigateway", "iam"]

_STAGE = "live"
_PATH = "ping"
_SESSION = "caller"
_BODY = '{"answer": "pong"}'


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(ctx, iam, name: str) -> dict:
    """A role only this account may assume, with no permission policy of its own."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    return iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]


def _session(sts, role_arn: str) -> Credentials:
    """Session keys for ``role_arn``; a just-created role may take a few tries to be assumable."""
    delay = 1.0
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            return Credentials(got["AccessKeyId"], got["SecretAccessKey"], got["SessionToken"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _policy(ctx, role_arn: str, sid: str = "Grant") -> str:
    """A resource policy granting execute-api:Invoke on every method to ``role_arn`` alone."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": sid,
            "Effect": "Allow",
            "Principal": {"AWS": role_arn},
            "Action": "execute-api:Invoke",
            "Resource": f"arn:aws:execute-api:{ctx.region}:{ctx.account}:*/*",
        }],
    })


def _grant(apig, api_id: str, policy: str) -> None:
    """Saves ``policy`` on the API; a just-created role is refused as a principal until IAM knows it."""
    delay = 1.0
    patch = [{"op": "replace", "path": "/policy", "value": policy}]
    for attempt in range(10):
        try:
            apig.update_rest_api(restApiId=api_id, patchOperations=patch)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _stored_principal(apig, api_id: str) -> str:
    """The principal the API's saved resource policy names; GetRestApi returns it JSON-escaped."""
    raw = apig.get_rest_api(restApiId=api_id)["policy"]
    doc = json.loads(raw.replace('\\"', '"').replace("\\/", "/"))
    return doc["Statement"][0]["Principal"]["AWS"]


def _bounded(ctx, timeout_s):
    """timeout_s, cut to the time the runner has left less 10 s, so the wait fails first."""
    left = ctx.time_left()
    return timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0))


def _settle(ctx, read, done, what: str, budget_s: float = 180.0):
    """``read()`` until ``done(value)``, backing off from 2 s, raising when ``budget_s`` runs out."""
    budget_s = _bounded(ctx, budget_s)
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r:.300}")
        time.sleep(min(delay, max(0.0, deadline - time.monotonic())))
        delay = min(delay * 1.5, 10.0)


def _get(ctx, url: str, creds: Credentials) -> tuple[int, str]:
    """(status, body) of one GET signed for execute-api with ``creds``."""
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.get(url, headers=dict(req.headers), timeout=30, verify=ctx.http_verify)
    return resp.status_code, resp.text


def _until(ctx, url: str, creds: Credentials, status: int) -> tuple[int, str]:
    """GETs, at most 10 with backoff, until ``status`` answers while the stage and policy settle."""
    delay = 1.0
    got = (0, "")
    deadline = time.monotonic() + _bounded(ctx, float("inf"))
    for _ in range(10):
        got = _get(ctx, url, creds)
        if got[0] == status or time.monotonic() + delay > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    if got[0] == status:
        return got
    raise AssertionError(f"GET {_PATH} never answered {status}; last answer {got[0]}: {got[1][:300]!r}")


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A REST API resource policy naming an IAM role grants only that role: once the role is
    deleted the saved policy holds its unique id, so a role re-created under the same name is
    denied until a changed policy document is saved naming the ARN again.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-resource-policies.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    apig = ctx.client("apigateway")

    role_name = ctx.unique_name("sim2real-xsvc-rp-")
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    first = _make_role(ctx, iam, role_name)
    role_arn = first["Arn"]
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role_name}", (
        f"CreateRole returned an ARN of {len(role_arn)} characters, not this account's role ARN"
    )
    assert re.fullmatch(r"AROA[A-Z0-9]+", first["RoleId"]), (
        f"CreateRole returned a RoleId of {len(first['RoleId'])} characters not shaped AROA..."
    )

    api_id = apig.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-rp-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: apig.delete_rest_api(restApiId=a), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), (
        f"CreateRestApi returned an id of {len(api_id)} characters, not ten lowercase alphanumerics"
    )
    _grant(apig, api_id, _policy(ctx, role_arn))
    root = next(r["id"] for r in apig.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    rid = apig.create_resource(restApiId=api_id, parentId=root, pathPart=_PATH)["id"]
    apig.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET", authorizationType="AWS_IAM")
    apig.put_integration(
        restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apig.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    apig.put_integration_response(
        restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": _BODY},
    )
    apig.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/{_PATH}"

    status, body = _until(ctx, url, _session(sts, role_arn), 200)
    assert json.loads(body) == json.loads(_BODY), f"the granted role read {body[:300]!r}"

    iam.delete_role(RoleName=role_name)
    try:
        iam.get_role(RoleName=role_name)
        raise AssertionError(f"GetRole still finds {role_name!r} after DeleteRole")
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err["Code"], err["Message"]) == (
            "NoSuchEntity", f"The role with name {role_name} cannot be found."
        ), f"GetRole on the deleted role answered {err!r}"

    # Deletion propagates: the saved policy is rewritten to the unique id it was bound to.
    principal = _settle(ctx, lambda: _stored_principal(apig, api_id), lambda p: p != role_arn,
                        "rewrite of the saved principal")
    assert principal == first["RoleId"], (
        f"the saved policy names a principal of {len(principal)} characters starting "
        f"{principal[:4]!r}, expected the deleted role's unique id"
    )

    second = _make_role(ctx, iam, role_name)
    assert second["Arn"] == f"arn:aws:iam::{ctx.account}:role/{role_name}", (
        "the re-created role has another ARN than the deleted one"
    )
    assert re.fullmatch(r"AROA[A-Z0-9]+", second["RoleId"]), (
        f"the re-created role's RoleId of {len(second['RoleId'])} characters is not shaped AROA..."
    )
    assert second["RoleId"] != first["RoleId"], "the re-created role kept the deleted role's unique id"

    creds = _session(sts, role_arn)
    status, body = _get(ctx, url, creds)
    # The denial names the API's account masked to its last four digits.
    masked = ctx.account[-4:].rjust(len(ctx.account), "*")
    denied = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION} is not authorized "
        f"to perform: execute-api:Invoke on resource: "
        f"arn:aws:execute-api:{ctx.region}:{masked}:{api_id}/{_STAGE}/GET/{_PATH} "
        f"because no identity-based policy allows the execute-api:Invoke action"
    )
    assert (status, json.loads(body)) == (403, {"Message": denied}), (
        f"the re-created role's GET answered {status}: {body[:400]!r}"
    )

    # A changed document is saved anew and binds the ARN to the role that now holds it.
    _grant(apig, api_id, _policy(ctx, role_arn, sid="Regrant"))
    principal = _stored_principal(apig, api_id)
    assert principal == role_arn, (
        f"the rewritten policy names a principal starting {principal[:4]!r}, expected the role ARN"
    )
    apig.create_deployment(restApiId=api_id, stageName=_STAGE)
    status, body = _until(ctx, url, creds, 200)
    assert json.loads(body) == json.loads(_BODY), f"the re-granted role read {body[:300]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
