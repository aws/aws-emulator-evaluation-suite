"""list-gateway-targets-items-agree-with-get-gateway-target."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-gateway-targets-items-agree-with-get-gateway-target"
GROUP = "consistency"
SERVICES = ["bedrock-agentcore-control"]

_PRESENT_FIELDS = ("createdAt", "description", "name", "status", "targetId", "updatedAt")
_OPTIONAL_FIELDS = ("authorizationData", "lastSynchronizedAt")
_HANDLER = "def handler(event, context):\n    return {'echo': event}\n"


def _drop(undo, *gone_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _role(ctx, service: str, policy: dict | None) -> tuple[str, str]:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-gwtrel-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": service},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="invoke", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(
            _drop(lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke"), "NoSuchEntity")
        )
    return name, arn


def _with_role_retry(fn, codes: tuple[str, ...], hint: str = ""):
    """Call ``fn`` until a freshly created role has propagated; at most 8 attempts."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] not in codes or hint not in err.get("Message", "") or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _settle(read, busy: tuple[str, ...], budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got["status"] not in busy or time.monotonic() > deadline:
            return got
        time.sleep(2)


def _remove_until_gone(ctx, read, delete, busy: tuple[str, ...]) -> None:
    """Delete once the resource has settled, then wait until reads refuse it."""
    deadline = time.monotonic() + min(240.0, max(20.0, (ctx.time_left() or 240.0) - 10.0))
    while True:
        try:
            status = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in busy:
            try:
                delete()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"resource still present in status {status!r}")
        time.sleep(2)


def _listed(bac, gateway_id: str) -> dict[str, dict]:
    pages = bac.get_paginator("list_gateway_targets").paginate(
        gatewayIdentifier=gateway_id, PaginationConfig={"PageSize": 1}
    )
    return {t["targetId"]: t for page in pages for t in page["items"]}


def _missing(item: dict, full: dict) -> list[str]:
    return [f for f in _PRESENT_FIELDS if f not in item or f not in full]


def _disagreements(item: dict, full: dict) -> list[str]:
    return [f for f in _PRESENT_FIELDS + _OPTIONAL_FIELDS if item.get(f) != full.get(f)]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListGatewayTargets item for a gateway's Lambda targets carries the same name, id,
    description, status and creation and update times that GetGatewayTarget returns for it.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_ListGatewayTargets.html
    """
    lam = ctx.client("lambda")
    bac = ctx.client("bedrock-agentcore-control")

    _, fn_role = _role(ctx, "lambda.amazonaws.com", None)
    fn_name = ctx.unique_name("sim2real-gwtrel-")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    fn_arn = _with_role_retry(
        lambda: lam.create_function(
            FunctionName=fn_name,
            Runtime="python3.13",
            Role=fn_role,
            Handler="index.handler",
            Code={"ZipFile": buf.getvalue()},
            Tags={"sim2real": CHECK},
        )["FunctionArn"],
        ("InvalidParameterValueException",),
    )
    ctx.on_cleanup(_drop(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException"))

    invoke = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}],
    }
    _, gw_role = _role(ctx, "bedrock-agentcore.amazonaws.com", invoke)
    gateway_id = _with_role_retry(
        lambda: bac.create_gateway(
            name=ctx.unique_name("sim2real-gwtrel-"),
            roleArn=gw_role,
            authorizerType="AWS_IAM",
            tags={"sim2real": CHECK},
        )["gatewayId"],
        ("ValidationException", "AccessDeniedException"),
        "not authorized to perform AssumeRole",
    )
    ctx.on_cleanup(
        lambda: _remove_until_gone(
            ctx,
            lambda: bac.get_gateway(gatewayIdentifier=gateway_id),
            lambda: bac.delete_gateway(gatewayIdentifier=gateway_id),
            ("CREATING", "UPDATING", "DELETING"),
        )
    )
    gw = _settle(lambda: bac.get_gateway(gatewayIdentifier=gateway_id), ("CREATING",), 180)
    assert gw["status"] == "READY", f"gateway settled in {gw['status']!r}, expected 'READY'"

    target_ids = []
    for label in ("lookup", "report"):
        tool = {
            "name": f"{label}_tool",
            "description": f"returns its {label} input",
            "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}},
        }
        target_id = _with_role_retry(
            lambda tool=tool, label=label: bac.create_gateway_target(
                gatewayIdentifier=gateway_id,
                name=f"{label}-target",
                description=f"{label} lambda target",
                targetConfiguration={"mcp": {"lambda": {"lambdaArn": fn_arn, "toolSchema": {"inlinePayload": [tool]}}}},
                credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
            )["targetId"],
            ("ValidationException",),
            "not authorized to perform AssumeRole",
        )
        ctx.on_cleanup(
            lambda t=target_id: _remove_until_gone(
                ctx,
                lambda: bac.get_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
                lambda: bac.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
                ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING"),
            )
        )
        target_ids.append(target_id)

    for target_id in target_ids:
        settled = _settle(
            lambda t=target_id: bac.get_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
            ("CREATING", "UPDATING", "SYNCHRONIZING"),
            180,
        )
        assert settled["status"] == "READY", f"target settled in {settled['status']!r}, expected 'READY'"

    deadline = time.monotonic() + 60
    while True:
        listed = _listed(bac, gateway_id)
        full = {t: bac.get_gateway_target(gatewayIdentifier=gateway_id, targetId=t) for t in target_ids}
        diffs = {t: _disagreements(listed[t], full[t]) for t in target_ids if t in listed}
        if (set(listed) == set(target_ids) and not any(diffs.values())) or time.monotonic() > deadline:
            break
        time.sleep(2)

    assert set(listed) == set(target_ids), (
        f"ListGatewayTargets lists {len(listed)} target(s), {len(set(listed) & set(target_ids))} of the 2 created"
    )
    for target_id in target_ids:
        item, one = listed[target_id], full[target_id]
        absent = _missing(item, one)
        assert not absent, f"list item or GetGatewayTarget omits {absent}"
        bad = _disagreements(item, one)
        assert not bad, (
            f"list item and GetGatewayTarget differ on {bad}: "
            f"{ {f: (item.get(f), one.get(f)) for f in bad if f != 'targetId'}!r}"
        )
        assert (item["name"], item["description"], item["status"]) == (
            one["name"],
            one["description"],
            "READY",
        ), f"list item shows name/description/status {item['name']!r}/{item['description']!r}/{item['status']!r}"
    names = sorted(listed[t]["name"] for t in target_ids)
    assert names == ["lookup-target", "report-target"], f"listed target names are {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
