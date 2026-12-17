"""list-gateway-targets-single-item-pages-concatenate-to-full-listing."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-gateway-targets-single-item-pages-concatenate-to-full-listing"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore-control"]

_TARGETS = 3


def _role(ctx, iam, principal: str, inline: dict | None) -> tuple[str, str]:
    """A role ``principal`` may assume, with an optional inline policy; (name, arn)."""
    name = ctx.unique_name("sim2real-gwtp-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _drop_role(iam, n))
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName="invoke-own-tool",
                            PolicyDocument=json.dumps(inline))
    return name, arn


def _drop_role(iam, name: str) -> None:
    """Remove the role's inline policies, then the role; only NoSuchEntity counts as gone."""
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _tool_function(ctx, lam, role_arn: str) -> str:
    """A small Python function the targets name as their tool; it is never invoked."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("tool.py", "def handler(event, context):\n    return {'echo': event}\n")
    name = ctx.unique_name("sim2real-gwtp-fn-")[:64]
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="tool.handler", Role=role_arn,
                Code={"ZipFile": buf.getvalue()}, Timeout=3, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new execution role is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda n=name: _drop_function(lam, n))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _drop_function(lam, name: str) -> None:
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _wait_status(read, settled: tuple[str, ...], what: str, *, budget_s: float = 180.0) -> dict:
    """Poll ``read`` until its status is one of ``settled``; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got["status"] in settled:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {got['status']!r} after {budget_s}s")
        time.sleep(2)


def _gone(read, delete, what: str, *, budget_s: float = 180.0) -> None:
    """Delete once the resource is out of a transitional status, then wait for not-found."""
    deadline = time.monotonic() + budget_s
    asked = False
    while True:
        try:
            status = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not asked and status not in ("CREATING", "UPDATING", "SYNCHRONIZING", "DELETING"):
            try:
                delete()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            asked = True
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {status!r} after {budget_s}s of teardown")
        time.sleep(2)


def _after_trust(call):
    """Run ``call``, retrying while the service cannot yet assume the newly created gateway role."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "ValidationException" or "AssumeRole" not in message \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable: the retry loop always returns or raises")


def _pages(bac, gateway_id: str, size: int) -> list[list[str]]:
    """Target ids per ListGatewayTargets page, in order, at ``size`` per request."""
    out: list[list[str]] = []
    kwargs: dict = {"gatewayIdentifier": gateway_id, "maxResults": size}
    while True:
        page = bac.list_gateway_targets(**kwargs)
        out.append([t["targetId"] for t in page["items"]])
        token = page.get("nextToken")
        if not token:
            return out
        if len(out) > 3 * _TARGETS:
            raise AssertionError(f"paging at {size} did not end after {len(out)} pages")
        kwargs["nextToken"] = token


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListGatewayTargets paged one item at a time yields exactly the gateway's targets, each once,
    the same set the unpaged listing returns.
    """
    bac = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    _, fn_role = _role(ctx, iam, "lambda.amazonaws.com", None)
    fn_arn = _tool_function(ctx, lam, fn_role)
    invoke = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}]}
    _, gw_role = _role(ctx, iam, "bedrock-agentcore.amazonaws.com", invoke)

    gw_name = ctx.unique_name("sim2real-gwtp").replace("_", "-")[:48].strip("-")
    gateway_id = None
    for attempt in range(8):
        try:
            gateway_id = bac.create_gateway(
                name=gw_name, roleArn=gw_role, protocolType="MCP", authorizerType="AWS_IAM",
                tags={"sim2real": CHECK},
            )["gatewayId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(lambda gid=gateway_id: _gone(
        lambda: bac.get_gateway(gatewayIdentifier=gid),
        lambda: bac.delete_gateway(gatewayIdentifier=gid), "gateway"))
    assert re.fullmatch(r"([0-9a-z]-?){1,100}-[0-9a-z]{10}", gateway_id), (
        f"the gatewayId does not have the documented shape: {len(gateway_id)} chars"
    )
    gw = _wait_status(lambda: bac.get_gateway(gatewayIdentifier=gateway_id),
                      ("READY", "FAILED"), "gateway")
    assert gw["status"] == "READY", f"the gateway settled on {gw['status']!r}"

    own: list[str] = []
    for n in range(_TARGETS):
        target_id = _after_trust(lambda n=n: bac.create_gateway_target(
            gatewayIdentifier=gateway_id,
            name=f"pagedtool{n}",
            targetConfiguration={"mcp": {"lambda": {
                "lambdaArn": fn_arn,
                "toolSchema": {"inlinePayload": [{
                    "name": f"reflect_{n}",
                    "description": "Returns its input unchanged.",
                    "inputSchema": {"type": "object",
                                    "properties": {"text": {"type": "string"}}},
                }]},
            }}},
            credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
        ))["targetId"]
        own.append(target_id)
        ctx.on_cleanup(lambda tid=target_id: _gone(
            lambda: bac.get_gateway_target(gatewayIdentifier=gateway_id, targetId=tid),
            lambda: bac.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=tid),
            "gateway target"))
        assert re.fullmatch(r"[0-9a-zA-Z]{10}", target_id), (
            f"the targetId is not ten alphanumerics: {len(target_id)} chars"
        )
    for target_id in own:
        state = _wait_status(
            lambda tid=target_id: bac.get_gateway_target(gatewayIdentifier=gateway_id,
                                                         targetId=tid),
            ("READY", "FAILED", "SYNCHRONIZE_UNSUCCESSFUL"), "gateway target")
        assert state["status"] == "READY", f"a target settled on {state['status']!r}"

    deadline = time.monotonic() + 60
    while True:
        unpaged = _pages(bac, gateway_id, 1000)
        if sorted(t for p in unpaged for t in p) == sorted(own):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the unpaged listing holds {sum(map(len, unpaged))} target(s), expected the "
                f"{_TARGETS} created"
            )
        time.sleep(2)
    assert len(unpaged) == 1, f"maxResults=1000 over {_TARGETS} targets took {len(unpaged)} pages"

    single = _pages(bac, gateway_id, 1)
    assert [len(p) for p in single] == [1] * _TARGETS, (
        f"maxResults=1 over {_TARGETS} targets gave page sizes {[len(p) for p in single]!r}"
    )
    assert sorted(t for p in single for t in p) == sorted(unpaged[0]), (
        "the single-item pages concatenated differ from the unpaged listing"
    )

    pairs = _pages(bac, gateway_id, 2)
    assert [len(p) for p in pairs] == [2, 1], (
        f"maxResults=2 over {_TARGETS} targets gave page sizes {[len(p) for p in pairs]!r}"
    )
    assert sorted(t for p in pairs for t in p) == sorted(own), (
        "paging two at a time did not return each target exactly once"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
