"""get-gateway-rate-limit-returns-every-member-the-create-set."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-gateway-rate-limit-returns-every-member-the-create-set"
GROUP = "relation"
SERVICES = ["bedrock-agentcore-control"]

_DIMENSION_KEYS = ["targetName", "toolName"]
_ENTRIES = [
    {"dimensions": {"targetName": "inventory", "toolName": "lookup"}, "requests": [{"rate": 40.0, "period": "minute"}]},
    {
        "dimensions": {"targetName": "inventory", "toolName": "*"},
        "requests": [{"rate": 6.0, "period": "second"}],
        "tokens": [{"rate": 2500.0, "period": "minute"}],
    },
    {"dimensions": {"targetName": "*", "toolName": "*"}, "tokens": [{"rate": 900.0, "period": "minute"}]},
]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetGatewayRateLimit returns the rateLimitId, description, ordered dimensionKeys and every
    entry (dimensions, request and token rates) that CreateGatewayRateLimit set, and lists it.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_CreateGatewayRateLimit.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    role_arn = _gateway_role(ctx)

    gateway_id = _create_gateway(ctx, bac, role_arn)
    ctx.on_cleanup(lambda: _delete_gateway(bac, gateway_id))
    assert re.fullmatch(r"([0-9a-z][-]?){1,100}-[0-9a-z]{10}", gateway_id), (
        f"create returned a gatewayId of {len(gateway_id)} chars off its pattern"
    )
    _poll(lambda: bac.get_gateway(gatewayIdentifier=gateway_id), "status", ("READY",), ("FAILED",))

    rate_limit_id = "inventory-quota.v1"
    description = "per-tool request and token ceilings for the inventory target"
    created = bac.create_gateway_rate_limit(
        gatewayIdentifier=gateway_id,
        rateLimitId=rate_limit_id,
        description=description,
        dimensionKeys=_DIMENSION_KEYS,
        entries=_ENTRIES,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: bac.delete_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=rate_limit_id),
            "ResourceNotFoundException",
        )
    )
    assert created["rateLimitId"] == rate_limit_id, f"create returned rateLimitId {created['rateLimitId']!r}"

    got = _poll(
        lambda: bac.get_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=rate_limit_id),
        "status",
        ("ACTIVE",),
        ("FAILED",),
    )
    assert got["rateLimitId"] == rate_limit_id, f"get returned rateLimitId {got['rateLimitId']!r}"
    assert got["gatewayIdentifier"] == gateway_id, "get named a gateway other than the one created under"
    assert got["description"] == description, f"get returned description {got.get('description')!r}"
    assert got["dimensionKeys"] == _DIMENSION_KEYS, f"get returned dimensionKeys {got['dimensionKeys']!r}"
    assert len(got["entries"]) == len(_ENTRIES), (
        f"get returned {len(got['entries'])} entries, the create set {len(_ENTRIES)}"
    )
    assert _canonical(got["entries"]) == _canonical(_ENTRIES), (
        f"get returned entries {got['entries']!r}, the create set {_ENTRIES!r}"
    )

    listed = _listed_ids(bac, gateway_id)
    assert rate_limit_id in listed, f"ListGatewayRateLimits omits the created limit; it lists {sorted(listed)!r}"


def _canonical(entries):
    """Entries as sorted JSON strings with rates as floats, so order and 40 vs 40.0 do not matter."""
    out = []
    for entry in entries:
        norm = {"dimensions": dict(entry["dimensions"])}
        for kind in ("requests", "tokens", "connections"):
            if entry.get(kind):
                norm[kind] = [{"rate": float(r["rate"]), "period": r["period"]} for r in entry[kind]]
        out.append(json.dumps(norm, sort_keys=True))
    return sorted(out)


def _listed_ids(bac, gateway_id):
    ids, kwargs = set(), {"gatewayIdentifier": gateway_id}
    while True:
        page = bac.list_gateway_rate_limits(**kwargs)
        ids.update(item["rateLimitId"] for item in page["rateLimits"])
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


def _gateway_role(ctx):
    """A role the gateway service may assume; this check gives it no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-gwrl-")[:64]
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
    name = ctx.unique_name("sim2real-gwrl-")[:48].lower()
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


def _poll(read, field, done, failed, timeout_s=240.0):
    """read() until its ``field`` is in ``done``; raise on a value in ``failed`` or the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        got = read()
        if got[field] in done:
            return got
        assert got[field] not in failed, f"{field} reached {got[field]!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"{field} still {got[field]!r} after {timeout_s}s")
        time.sleep(2.0)


def _delete_gateway(bac, gateway_id, timeout_s=240.0):
    """Delete the gateway once it is out of a transitional state, then wait until it is gone."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            status = bac.get_gateway(gatewayIdentifier=gateway_id)["status"]
            if status not in ("CREATING", "UPDATING", "DELETING"):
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
