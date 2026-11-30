"""response-template-if-branch-refuses-an-unlisted-tier-with-403."""
from __future__ import annotations

import json
import secrets
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-if-branch-refuses-an-unlisted-tier-with-403"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_BRANCHING = (
    "#set($tier = $input.params('x-tier'))\n"
    '#if($tier == "gold")\n'
    '{"lane": "priority", "tier": "$tier"}\n'
    '#elseif($tier == "silver")\n'
    '{"lane": "standard", "tier": "$tier"}\n'
    "#else\n"
    "#set($context.responseOverride.status = 403)\n"
    '{"lane": "refused"}\n'
    "#end"
)


def _remove(delete, *not_there: str):
    """A delete that is satisfied only by success or the resource's own not-found code."""

    def remover() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_there:
                raise

    return remover


def _patient(call, rounds: int = 8):
    """call(), retried with growing pauses only when the control plane throttles."""
    for k in range(rounds):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or k == rounds - 1:
                raise
            time.sleep(min(8.0, 0.5 * 2**k))
    raise AssertionError("unreachable")


def _tls(ctx) -> ssl.SSLContext:
    """Verify the target's certificate, against ctx.http_verify's CA bundle when it names one."""
    verify = ctx.http_verify
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _ask(ctx, url: str, tier: str):
    """Signed (execute-api) GET with the x-tier header; returns (status, text)."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    akid, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert akid and secret, "no access key pair could be read from the context for signing"
    req = AWSRequest(method="GET", url=url, headers={"x-tier": tier, "Accept": "application/json"})
    SigV4Auth(Credentials(akid, secret, env.get("AWS_SESSION_TOKEN")), "execute-api",
              ctx.region).add_auth(req)
    try:
        with urllib.request.urlopen(  # noqa: S310 - https stage URL
            urllib.request.Request(url, method="GET", headers=dict(req.headers.items())),
            timeout=20, context=_tls(ctx),
        ) as reply:
            return reply.status, reply.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError) as exc:
        return None, repr(exc)


def _parsed(text: str) -> dict:
    try:
        return json.loads(text)
    except ValueError as exc:
        raise AssertionError(f"the stage body is not JSON: {text[:300]!r}") from exc


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An #if/#elseif/#else response template picks a body per request header and its #else
    branch refuses an unlisted tier with a 403 it sets; listed tiers on the same stage get 200.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-override-request-response-parameters.html
    """
    ag = ctx.client("apigateway")
    api_id = _patient(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-ifbranch-"),
        description="sim2real if-branch response template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_remove(lambda: _patient(lambda: ag.delete_rest_api(restApiId=api_id)),
                           "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    node = _patient(lambda: ag.create_resource(restApiId=api_id, parentId=root,
                                               pathPart="lanes"))["id"]
    _patient(lambda: ag.put_method(
        restApiId=api_id, resourceId=node, httpMethod="GET", authorizationType="AWS_IAM",
        requestParameters={"method.request.header.x-tier": False}))
    _patient(lambda: ag.put_integration(
        restApiId=api_id, resourceId=node, httpMethod="GET", type="MOCK",
        passthroughBehavior="NEVER", requestTemplates={"application/json": '{"statusCode": 200}'}))
    _patient(lambda: ag.put_method_response(
        restApiId=api_id, resourceId=node, httpMethod="GET", statusCode="200"))
    _patient(lambda: ag.put_integration_response(
        restApiId=api_id, resourceId=node, httpMethod="GET", statusCode="200",
        selectionPattern="", responseTemplates={"application/json": _BRANCHING}))

    stage = "b" + secrets.token_hex(4)
    _patient(lambda: ag.create_deployment(restApiId=api_id, stageName=stage))
    url = f"{ctx.rest_api_url(api_id, stage)}/lanes"

    # Positive control: a listed tier is served once the new stage is live.
    deadline = time.monotonic() + 180.0
    while True:
        status, text = _ask(ctx, url, "gold")
        if status == 200:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"GET {url} never served gold in 180s: {status!r} {text[:300]!r}")
        time.sleep(2.0)
    assert _parsed(text) == {"lane": "priority", "tier": "gold"}, (
        f"the #if branch for gold should render the priority body; got {text[:300]!r}"
    )

    status, text = _ask(ctx, url, "silver")
    assert (status, _parsed(text)) == (200, {"lane": "standard", "tier": "silver"}), (
        f"the #elseif branch for silver should be a 200 standard body; got {status!r} {text[:300]!r}"
    )

    status, text = _ask(ctx, url, "bronze")
    assert status == 403, (
        f"the #else branch sets responseOverride.status 403 for bronze; the stage answered "
        f"{status!r} with {text[:300]!r}"
    )
    assert _parsed(text) == {"lane": "refused"}, (
        f"the refused request should carry only the #else body; got {text[:300]!r}"
    )

    # The same stage still serves a listed tier after the refusal.
    status, text = _ask(ctx, url, "gold")
    assert (status, _parsed(text)) == (200, {"lane": "priority", "tier": "gold"}), (
        f"gold after the refusal should be served as before; got {status!r} {text[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
