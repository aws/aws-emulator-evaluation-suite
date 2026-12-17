"""create-gateway-rate-limit-entry-missing-declared-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-gateway-rate-limit-entry-missing-declared-key-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_DECLARED = "targetName"


def _teardown(undo, *not_found):
    """Run ``undo``; only the named not-found codes count as already gone."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, returning {answer!r}")


def _wait_for(read, done, what, budget_s=180.0):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _gateway_status(acc, gateway_id):
    try:
        return acc.get_gateway(gatewayIdentifier=gateway_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_gateway(acc, gateway_id):
    """Delete the gateway once it is out of a transitional state and wait until it is gone."""
    _wait_for(lambda: _gateway_status(acc, gateway_id),
              lambda s: s not in ("CREATING", "UPDATING"), "gateway settled", 15.0)
    try:
        acc.delete_gateway(gatewayIdentifier=gateway_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_for(lambda: _gateway_status(acc, gateway_id), lambda s: s is None, "gateway deleted", 40.0)


def _ids_on(acc, gateway_id):
    ids, token = set(), None
    for _ in range(20):
        kwargs = {"gatewayIdentifier": gateway_id}
        if token:
            kwargs["nextToken"] = token
        page = acc.list_gateway_rate_limits(**kwargs)
        ids.update(r["rateLimitId"] for r in page["rateLimits"])
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError("ListGatewayRateLimits kept returning a nextToken after 20 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rate limit whose entry lacks one of its declared dimensionKeys is refused and nothing is
    stored, while the same entry under dimensionKeys naming the dimension it carries is accepted.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-rate-limits.html
    """
    acc = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-rldim-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    gateway_id = acc.create_gateway(
        name=ctx.unique_name("sim2real-rldim-gw-"), roleArn=role_arn,
        protocolType="MCP", authorizerType="AWS_IAM", tags={"sim2real": CHECK},
    )["gatewayId"]
    ctx.on_cleanup(lambda: _drop_gateway(acc, gateway_id))
    gw = _wait_for(lambda: _gateway_status(acc, gateway_id),
                   lambda s: s not in ("CREATING", None), "gateway ready")
    assert gw == "READY", f"gateway settled in {gw!r}, expected 'READY'"

    requests = [{"rate": 20, "period": "minute"}]
    code, message = _refusal(lambda: acc.create_gateway_rate_limit(
        gatewayIdentifier=gateway_id, rateLimitId="tool-keyed-entry",
        dimensionKeys=[_DECLARED],
        entries=[{"dimensions": {"toolName": "*"}, "requests": requests}],
    ))
    assert (code, message) == (
        "ValidationException",
        f"dimensions map is missing required key '{_DECLARED}' from dimensionKeys",
    ), (
        f"an entry keyed by toolName under dimensionKeys [targetName] got {code!r}: {message!r}"
    )
    code, message = _refusal(
        lambda: acc.get_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId="tool-keyed-entry"))
    assert (code, message) == ("ResourceNotFoundException", "Rate limit not found: tool-keyed-entry"), (
        f"reading the refused rate limit got {code!r}: {message!r}"
    )

    accepted = acc.create_gateway_rate_limit(
        gatewayIdentifier=gateway_id, rateLimitId="tool-keyed-entry",
        dimensionKeys=["toolName"],
        entries=[{"dimensions": {"toolName": "*"}, "requests": requests}],
    )
    ctx.on_cleanup(_teardown(
        lambda: acc.delete_gateway_rate_limit(gatewayIdentifier=gateway_id,
                                              rateLimitId="tool-keyed-entry"),
        "ResourceNotFoundException"))
    assert accepted["dimensionKeys"] == ["toolName"], (
        f"the accepted rate limit has dimension keys {accepted['dimensionKeys']!r}"
    )
    stored = _wait_for(
        lambda: acc.get_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId="tool-keyed-entry"),
        lambda r: r["status"] == "ACTIVE", "accepted rate limit ACTIVE")
    assert stored["entries"] == [{"dimensions": {"toolName": "*"}, "requests": requests}], (
        f"the stored entries are {stored['entries']!r}"
    )
    ids = _wait_for(lambda: _ids_on(acc, gateway_id), lambda s: "tool-keyed-entry" in s,
                    "accepted rate limit listed")
    assert ids == {"tool-keyed-entry"}, f"the gateway lists rate limits {sorted(ids)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
