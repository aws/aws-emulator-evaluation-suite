"""list-flow-executions-page-size-past-maximum-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-flow-executions-page-size-past-maximum-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agent-runtime"]

_ENTRY = "Intake"
_EXIT = "Outlet"
# The service enforces 50, below the 1000 its published range states.
_PAGE_MAX = 50
_TERMINAL = ("Succeeded", "Failed", "TimedOut", "Aborted")


def _teardown(undo, *not_found):
    """Run undo(); only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _refusal(fn):
    """The (code, message) a refused call returns; raise when the call succeeds instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"call was expected to be refused but returned {answer!r}")


def _until_role_usable(fn):
    """Call fn, backing off while a just-created role is not yet visible to Bedrock."""
    delay = 2.0
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("ValidationException", "AccessDeniedException") or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 10.0)
    raise AssertionError("unreachable")


def _wait_for(read, done, what, budget_s=180.0):
    """Poll read() until done(value); raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last {value!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListFlowExecutions accepts maxResults at its enforced maximum of 50 and lists the alias's
    execution, and refuses 51 with ValidationException while the execution stays listed."""
    iam = ctx.client("iam")
    build = ctx.client("bedrock-agent")
    rt = ctx.client("bedrock-agent-runtime")
    # The SDK enforces the modelled range locally; this client lets the out-of-range value reach AWS.
    raw = ctx.client("bedrock-agent-runtime", config=Config(parameter_validation=False))
    role_name = ctx.unique_name("sim2real-lfm-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="flow-read",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "bedrock:GetFlow",
                "Resource": f"arn:aws:bedrock:{ctx.region}:{ctx.account}:flow/*",
            }],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="flow-read"), "NoSuchEntity"))

    definition = {
        "nodes": [
            {"type": "Input", "name": _ENTRY, "outputs": [{"name": "document", "type": "String"}]},
            {"type": "Output", "name": _EXIT,
             "inputs": [{"name": "document", "type": "String", "expression": "$.data"}]},
        ],
        "connections": [{
            "name": "IntakeToOutlet", "source": _ENTRY, "target": _EXIT, "type": "Data",
            "configuration": {"data": {"sourceOutput": "document", "targetInput": "document"}},
        }],
    }
    flow_id = _until_role_usable(lambda: build.create_flow(
        name=ctx.unique_name("sim2real-lfm-flow-"), executionRoleArn=role_arn,
        definition=definition, tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_teardown(
        lambda: build.delete_flow(flowIdentifier=flow_id), "ResourceNotFoundException"))

    _until_role_usable(lambda: build.prepare_flow(flowIdentifier=flow_id))
    _wait_for(lambda: build.get_flow(flowIdentifier=flow_id)["status"],
              lambda s: s == "Prepared", "flow Prepared")
    version = build.create_flow_version(flowIdentifier=flow_id)["version"]
    ctx.on_cleanup(_teardown(
        lambda: build.delete_flow_version(flowIdentifier=flow_id, flowVersion=version),
        "ResourceNotFoundException"))
    alias_id = build.create_flow_alias(
        flowIdentifier=flow_id, name=ctx.unique_name("sim2real-lfm-alias-"),
        routingConfiguration=[{"flowVersion": version}], tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(
        lambda: build.delete_flow_alias(flowIdentifier=flow_id, aliasIdentifier=alias_id),
        "ResourceNotFoundException"))

    arn = _until_role_usable(lambda: rt.start_flow_execution(
        flowIdentifier=flow_id, flowAliasIdentifier=alias_id,
        inputs=[{"nodeName": _ENTRY, "nodeOutputName": "document", "content": {"document": "ledger"}}],
    ))["executionArn"]
    status = _wait_for(lambda: rt.get_flow_execution(
        flowIdentifier=flow_id, flowAliasIdentifier=alias_id, executionIdentifier=arn)["status"],
        lambda s: s in _TERMINAL, "a terminal execution status")
    assert status == "Succeeded", f"the pass-through execution must succeed, got {status!r}"

    def listed(page_size):
        page = raw.list_flow_executions(
            flowIdentifier=flow_id, flowAliasIdentifier=alias_id, maxResults=page_size)
        return [s["executionArn"] for s in page["flowExecutionSummaries"]]

    # Legal neighbour: the maximum itself is accepted and lists the execution.
    at_max = _wait_for(lambda: listed(_PAGE_MAX), lambda a: arn in a, "the execution listed")
    assert at_max == [arn], f"the alias ran one execution, maxResults={_PAGE_MAX} listed {len(at_max)}"

    got = _refusal(lambda: listed(_PAGE_MAX + 1))
    want = ("ValidationException",
            f"1 validation error detected: Value '{_PAGE_MAX + 1}' at 'maxResults' failed to satisfy "
            f"constraint: Member must have value less than or equal to {_PAGE_MAX}")
    assert got == want, f"maxResults={_PAGE_MAX + 1} answered {got!r}, expected {want!r}"

    after = listed(_PAGE_MAX)
    assert after == [arn], f"after the refusal the alias must still list its one execution, got {len(after)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
