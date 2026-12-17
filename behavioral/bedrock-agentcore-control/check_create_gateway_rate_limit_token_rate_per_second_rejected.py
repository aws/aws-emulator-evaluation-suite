"""create-gateway-rate-limit-token-rate-per-second-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-gateway-rate-limit-token-rate-per-second-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]


def _entry(token_period):
    return [{"dimensions": {"targetName": "*"}, "tokens": [{"rate": 1200.0, "period": token_period}]}]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGatewayRateLimit refuses a token rate measured per second with ValidationException and
    stores nothing, while the same token rate per minute on the same gateway is created.
    """
    bac = ctx.client("bedrock-agentcore-control")
    role_arn = _gateway_role(ctx)
    gateway_id = _create_gateway(ctx, bac, role_arn)
    ctx.on_cleanup(lambda: _delete_gateway(bac, gateway_id))
    assert re.fullmatch(r"([0-9a-z][-]?){1,100}-[0-9a-z]{10}", gateway_id), (
        f"create returned a gatewayId of {len(gateway_id)} chars off its pattern"
    )
    _poll(lambda: bac.get_gateway(gatewayIdentifier=gateway_id), ("READY",))

    accepted_id = "tokens-per-minute"
    bac.create_gateway_rate_limit(
        gatewayIdentifier=gateway_id, rateLimitId=accepted_id, dimensionKeys=["targetName"], entries=_entry("minute")
    )
    ctx.on_cleanup(
        _teardown(
            lambda: bac.delete_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=accepted_id),
            "ResourceNotFoundException",
        )
    )
    stored = _poll(
        lambda: bac.get_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=accepted_id), ("ACTIVE",)
    )
    period = stored["entries"][0]["tokens"][0]["period"]
    assert period == "minute", f"the accepted limit stores token period {period!r}"

    refused_id = "tokens-per-second"
    try:
        made = bac.create_gateway_rate_limit(
            gatewayIdentifier=gateway_id, rateLimitId=refused_id, dimensionKeys=["targetName"], entries=_entry("second")
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(
            _teardown(
                lambda: bac.delete_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=refused_id),
                "ResourceNotFoundException",
            )
        )
        raise AssertionError(f"a per-second token rate was accepted: {made.get('rateLimitId')!r}")
    code, message = got
    assert code == "ValidationException", f"a per-second token rate was refused with code {code!r}"
    assert message.startswith("Token rate limits only support period 'minute'") and message.endswith(
        "got 'second'"
    ), f"a per-second token rate was refused with message {message!r}"

    assert not _exists(lambda: bac.get_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=refused_id)), (
        "GetGatewayRateLimit reads the refused limit"
    )
    listed = _listed_ids(bac, gateway_id)
    assert accepted_id in listed and refused_id not in listed, f"the gateway lists rate limits {sorted(listed)!r}"


def _exists(read):
    """True when read() succeeds, False when it answers ResourceNotFoundException."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


def _listed_ids(bac, gateway_id):
    ids, kwargs = set(), {"gatewayIdentifier": gateway_id}
    while True:
        page = bac.list_gateway_rate_limits(**kwargs)
        ids.update(item["rateLimitId"] for item in page["rateLimits"])
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


def _gateway_role(ctx):
    """A role the gateway service may assume, holding no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-gwtok-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_gateway(ctx, bac, role_arn):
    """CreateGateway, retried a bounded number of times while the new role propagates."""
    name = ctx.unique_name("sim2real-gwtok-")[:48].lower()
    for attempt in range(8):
        try:
            return bac.create_gateway(
                name=name, roleArn=role_arn, authorizerType="AWS_IAM", tags={"sim2real": CHECK}
            )["gatewayId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException") or attempt == 7:
                raise
        time.sleep(min(2.0 * 2**attempt, 15.0))
    raise AssertionError("unreachable")


def _poll(read, done, timeout_s=240.0):
    """read() until its status is in ``done``; raise on a failed status or the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        got = read()
        if got["status"] in done:
            return got
        assert "FAIL" not in got["status"], f"status reached {got['status']!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"status still {got['status']!r} after {timeout_s}s")
        time.sleep(2.0)


def _delete_gateway(bac, gateway_id, timeout_s=240.0):
    """Delete the gateway once it is out of a transitional state, then wait until it is gone."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            if bac.get_gateway(gatewayIdentifier=gateway_id)["status"] not in ("CREATING", "UPDATING", "DELETING"):
                bac.delete_gateway(gatewayIdentifier=gateway_id)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code not in ("ConflictException", "ValidationException") or time.monotonic() > deadline:
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"gateway still present after {timeout_s}s")
        time.sleep(2.0)


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
