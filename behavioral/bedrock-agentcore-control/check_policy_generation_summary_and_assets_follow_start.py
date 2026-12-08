"""policy-generation-summary-and-assets-follow-start."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policy-generation-summary-and-assets-follow-start"
GROUP = "policy-generation"
SERVICES = ["bedrock-agentcore-control"]

_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_]*-[a-z0-9_]{10}$")
_GATEWAY_ID = re.compile(r"^([0-9a-z][-]?){1,100}-[0-9a-z]{10}$")
_REQUEST = "Allow every principal to call every tool exposed by this gateway."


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


def _wait(ctx, read, done, what: str, floor_s: float = 30.0):
    """Poll ``read()`` until ``done(result)`` holds, within the check's remaining time."""
    deadline = time.monotonic() + max(floor_s, ctx.time_left() - 90)
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle; last read {result!r}")
        time.sleep(2)


def _wait_gone(ctx, read, what: str):
    """Poll ``read()`` until it raises ResourceNotFoundException."""
    deadline = time.monotonic() + max(30.0, min(240.0, ctx.time_left() - 10))
    while True:
        try:
            state = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still present after delete: {state.get('status')!r}")
        time.sleep(2)


def _gateway_role(ctx, iam) -> str:
    """A role the gateway service may assume, carrying no permissions."""
    name = ctx.unique_name("sim2real-pgen-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _words(text: str) -> set:
    """The lower-cased words of ``text``, punctuation dropped."""
    return set(re.findall(r"[a-z]+", text.lower()))


def _own_generations(bac, engine_id: str) -> list:
    out, token = [], None
    while True:
        kw = {"policyEngineId": engine_id, "maxResults": 10}
        if token:
            kw["nextToken"] = token
        page = bac.list_policy_generation_summaries(**kw)
        out.extend(page["policyGenerations"])
        token = page.get("nextToken")
        if not token:
            return out


def _assets(bac, engine_id: str, generation_id: str) -> list:
    out, token = [], None
    while True:
        kw = {"policyEngineId": engine_id, "policyGenerationId": generation_id, "maxResults": 10}
        if token:
            kw["nextToken"] = token
        page = bac.list_policy_generation_assets(**kw)
        out.extend(page.get("policyGenerationAssets", []))
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A started policy generation is read back by its summary and listed in its engine with the
    same identity, reaches GENERATED, and its assets' fragments are phrases of the request text that
    together cover it.
    """
    bac = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")

    role_arn = _gateway_role(ctx, iam)
    gateway_name = ctx.unique_name("sim2real-pgen-gw-")
    gw = None
    for attempt in range(8):
        try:
            gw = bac.create_gateway(
                name=gateway_name,
                roleArn=role_arn,
                protocolType="MCP",
                authorizerType="AWS_IAM",
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role may not yet be assumable by the service.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    gateway_id = gw["gatewayId"]
    assert _GATEWAY_ID.match(gateway_id), (
        f"gatewayId ({len(gateway_id)} chars) does not match the gateway id pattern"
    )
    ctx.on_cleanup(
        lambda gid=gateway_id: _wait_gone(
            ctx, lambda: bac.get_gateway(gatewayIdentifier=gid), "gateway"
        )
    )
    ctx.on_cleanup(
        _teardown(
            lambda gid=gateway_id: bac.delete_gateway(gatewayIdentifier=gid),
            "ResourceNotFoundException",
        )
    )
    gateway = _wait(
        ctx,
        lambda: bac.get_gateway(gatewayIdentifier=gateway_id),
        lambda r: r["status"] not in ("CREATING", "UPDATING"),
        "gateway",
    )
    assert gateway["status"] == "READY", f"gateway settled at {gateway['status']!r}"
    gateway_arn = gateway["gatewayArn"]

    engine_name = ctx.unique_name("sim2real_pgen_eng_").replace("-", "_")
    engine = bac.create_policy_engine(name=engine_name, clientToken=str(uuid.uuid4()))
    engine_id = engine["policyEngineId"]
    assert _ID.match(engine_id), f"policyEngineId has shape {len(engine_id)} chars, not the pattern"
    ctx.on_cleanup(
        lambda eid=engine_id: _wait_gone(
            ctx, lambda: bac.get_policy_engine(policyEngineId=eid), "policy engine"
        )
    )
    ctx.on_cleanup(
        _teardown(
            lambda eid=engine_id: bac.delete_policy_engine(policyEngineId=eid),
            "ResourceNotFoundException",
        )
    )
    eng = _wait(
        ctx,
        lambda: bac.get_policy_engine(policyEngineId=engine_id),
        lambda r: r["status"] != "CREATING",
        "policy engine",
    )
    assert eng["status"] == "ACTIVE", f"policy engine settled at {eng['status']!r}"

    gen_name = ctx.unique_name("sim2real_pgen_").replace("-", "_")
    started = bac.start_policy_generation(
        policyEngineId=engine_id,
        resource={"arn": gateway_arn},
        content={"rawText": _REQUEST},
        name=gen_name,
        clientToken=str(uuid.uuid4()),
    )
    gen_id = started["policyGenerationId"]
    assert _ID.match(gen_id), f"policyGenerationId {len(gen_id)} chars does not match the id pattern"
    gen_arn = started["policyGenerationArn"]
    assert gen_arn == f"{eng['policyEngineArn']}/policy-generation/{gen_id}", (
        "policyGenerationArn is not the engine ARN followed by /policy-generation/<id>"
    )
    assert started["policyEngineId"] == engine_id, "start echoed a different policyEngineId"
    assert started["name"] == gen_name, f"start echoed name {started['name']!r}"
    assert started["resource"] == {"arn": gateway_arn}, "start echoed a different resource"
    assert started["status"] in ("GENERATING", "GENERATED"), f"start status {started['status']!r}"

    summary = _wait(
        ctx,
        lambda: bac.get_policy_generation_summary(
            policyEngineId=engine_id, policyGenerationId=gen_id
        ),
        lambda r: r["status"] != "GENERATING",
        "policy generation",
    )
    assert summary["status"] == "GENERATED", (
        f"generation settled at {summary['status']!r}: {summary.get('findings')!r}"
    )
    for key in ("policyEngineId", "policyGenerationId", "name", "policyGenerationArn", "resource"):
        assert summary[key] == started[key], f"summary {key} differs from what start returned"
    assert "statusReasons" not in summary, "the metadata-only summary carried statusReasons"
    assert summary["createdAt"] == started["createdAt"], "summary createdAt differs from start"
    assert summary["updatedAt"] >= summary["createdAt"], "summary updatedAt precedes createdAt"

    listed = _wait(
        ctx,
        lambda: [g for g in _own_generations(bac, engine_id) if g["policyGenerationId"] == gen_id],
        lambda r: len(r) == 1,
        "generation listing",
    )
    row = listed[0]
    for key in ("policyEngineId", "name", "policyGenerationArn", "resource", "status"):
        assert row[key] == summary[key], f"listed {key} {row[key]!r} differs from the summary"

    assets = _assets(bac, engine_id, gen_id)
    assert assets, "a GENERATED generation listed no assets"
    ids = [a["policyGenerationAssetId"] for a in assets]
    assert all(_ID.match(i) for i in ids), "an asset id does not match the id pattern"
    assert len(set(ids)) == len(ids), f"asset ids repeat: {len(ids)} ids, {len(set(ids))} distinct"
    covered = set()
    for a in assets:
        fragment = a["rawTextFragment"].strip()
        assert len(fragment.split()) >= 3 and fragment in _REQUEST, (
            f"asset fragment {fragment!r} is not a phrase of the request"
        )
        covered.update(_words(fragment))
        assert isinstance(a["findings"], list), f"asset findings is {type(a['findings']).__name__}"
    missing = sorted(_words(_REQUEST) - covered)
    assert not missing, f"no asset fragment covers the request words {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
