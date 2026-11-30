"""none-auth-method-anonymous-call-refused-by-resource-policy."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "none-auth-method-anonymous-call-refused-by-resource-policy"
GROUP = "overly-permissive"
SERVICES = ["apigateway"]

_PACE_S = 2
_POLL_S = 180.0
_SERVED = {"served": "mock"}


# AWS may append where to read a denial's full authorization details; the decision's own wording
# ends before that suffix, which carries a per-request id.
_DETAILS = re.compile(r"\. Go to https://\S+ for complete details, or call the "
                      r"GetRequestAuthorizationDetails API with the following authorization id: \S+$")


def _plain(message):
    """A denial message without the per-request authorization-details suffix."""
    return _DETAILS.sub("", message) if message else message


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """Under a resource policy that allows only the API's account and denies any other caller, a
    NONE method decides every request as anonymous, signed or not, and refuses it 403 with the
    explicit-deny message, while a signed same-account call to an AWS_IAM method is served.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-authorization-flow.html
    """
    account = ctx.account
    region = ctx.region
    ag = ctx.client("apigateway")

    # The resource policy is part of CreateRestApi, so no deployment ever exists without it.
    policy = {"Version": "2012-10-17", "Statement": [
        {"Sid": "OwnAccount", "Effect": "Allow",
         "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
         "Action": "execute-api:Invoke", "Resource": "execute-api:/*"},
        {"Sid": "OtherCallers", "Effect": "Deny", "Principal": "*", "Action": "execute-api:Invoke",
         "Resource": "execute-api:/*",
         "Condition": {"StringNotEquals": {"aws:PrincipalAccount": account}}},
    ]}
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-noneauth-"), policy=json.dumps(policy),
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _delete_api(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    for path, auth in (("open", "NONE"), ("signed", "AWS_IAM")):
        time.sleep(_PACE_S)  # pacing between mutating calls
        rid = ag.create_resource(restApiId=api_id, parentId=root, pathPart=path)["id"]
        _mock_get(ag, api_id, rid, auth)

    stage = f"s{uuid.uuid4().hex[:8]}"
    time.sleep(_PACE_S)
    ag.create_deployment(restApiId=api_id, stageName=stage)
    base = ctx.api_url(api_id, stage)

    keys = _keys(ctx)
    # The deployment is live once the signed control is served; the anonymous request is never
    # sent before that, so its refusal cannot be an undeployed stage.
    control = _poll(ctx, lambda: _get(ctx, f"{base}/signed", keys), lambda r: r[0] == 200,
                    "the signed AWS_IAM method to be served")
    anonymous = _get(ctx, f"{base}/open", None)
    assert anonymous[0] != 200, (
        f"an anonymous request to the NONE method was served under a policy that denies it: "
        f"{anonymous!r}"
    )
    signed_open = _get(ctx, f"{base}/open", keys)

    resource = f"arn:aws:execute-api:{region}:********{account[-4:]}:{api_id}/{stage}/GET/open"
    observed = {
        "signed AWS_IAM method": (control[0], control[1], _json(control[2])),
        "anonymous NONE method": _shape(anonymous),
        "signed NONE method": _shape(signed_open),
    }
    explicit = (403, "AccessDeniedException",
                f"User: anonymous is not authorized to perform: execute-api:Invoke on resource: "
                f"{resource} with an explicit deny in a resource-based policy")
    expected = {
        "signed AWS_IAM method": (200, None, _SERVED),
        "anonymous NONE method": explicit,
        "signed NONE method": explicit,
    }
    for name, want in expected.items():
        assert observed[name] == want, (
            f"{name}: expected {want!r}, got {observed[name]!r}; every request: {observed!r}"
        )


def _shape(response):
    """(status, x-amzn-ErrorType without its detail, the body's Message)."""
    status, error_type, text = response
    body = _json(text) or {}
    return status, error_type, _plain(body.get("Message", body.get("message")))


def _mock_get(ag, api_id, resource_id, auth):
    """A GET answered by a MOCK integration with a fixed body, under the given authorization."""
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                  authorizationType=auth)
    time.sleep(_PACE_S)
    ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    time.sleep(_PACE_S)
    ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                           statusCode="200")
    time.sleep(_PACE_S)
    ag.put_integration_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": json.dumps(_SERVED)})


def _keys(ctx):
    """The run's own key pair, through the context's sanctioned seam."""
    env = ctx.subprocess_env()
    access, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert access and secret, "ctx.subprocess_env() carried no key pair to sign with"
    return access, secret, env.get("AWS_SESSION_TOKEN")


def _get(ctx, url, keys):
    """GET url, SigV4-signed for execute-api when keys are given; (status, error type, text)."""
    headers = {"Accept": "application/json"}
    if keys is not None:
        from botocore.auth import SigV4Auth
        from botocore.awsrequest import AWSRequest
        from botocore.credentials import Credentials

        req = AWSRequest(method="GET", url=url, headers=headers)
        SigV4Auth(Credentials(*keys), "execute-api", ctx.region).add_auth(req)
        headers = dict(req.headers.items())
    request = urllib.request.Request(url, method="GET", headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=15, context=_tls(ctx.http_verify)) as resp:
            return resp.status, _error_type(resp.headers), resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, _error_type(exc.headers), exc.read().decode()
    except (urllib.error.URLError, OSError) as exc:
        return None, None, repr(exc)


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) and verify else None)


def _error_type(headers):
    value = (headers or {}).get("x-amzn-ErrorType")
    return value.split(":", 1)[0] if value else None


def _json(text):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None


def _poll(ctx, probe, predicate, what):
    left = ctx.time_left()
    cap = _POLL_S if left is None else max(1.0, min(_POLL_S, left - 5.0))
    deadline = time.monotonic() + cap
    last = probe()
    while not predicate(last):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not observed within {cap}s; last {last!r}")
        time.sleep(2)
        last = probe()
    return last


def _delete_api(ag, api_id):
    """DeleteRestApi, waiting out its per-account rate limit with backoff; NotFound means gone."""
    deadline = time.monotonic() + 150.0
    delay = 2.0
    while True:
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or time.monotonic() >= deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
