"""rule-groups-namespace-client-token-reused-with-other-rules-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-groups-namespace-client-token-reused-with-other-rules-rejected"
GROUP = "idempotency"
SERVICES = ["amp"]

_NAMESPACE_ARN = (
    r"arn:aws[-a-z]*:aps:{region}:{account}:rulegroupsnamespace/{workspace}/{name}"
)
_WORKSPACE_ID = re.compile(r"ws-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

_ORIGINAL = (
    b"groups:\n"
    b"  - name: original\n"
    b"    rules:\n"
    b"      - record: instance:up:sum\n"
    b"        expr: sum(up)\n"
)
_ALTERED = (
    b"groups:\n"
    b"  - name: altered\n"
    b"    rules:\n"
    b"      - record: instance:up:max\n"
    b"        expr: max(up)\n"
)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _settle(read, done, *, budget_s: float = 180.0):
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"no terminal value within {budget_s}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _remove_workspace(amp, workspace_id: str) -> None:
    """Delete the workspace and wait until a read no longer finds it."""
    _teardown(lambda: amp.delete_workspace(workspaceId=workspace_id), "ResourceNotFoundException")()
    deadline = time.monotonic() + 240
    while True:
        try:
            amp.describe_workspace(workspaceId=workspace_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"workspace {workspace_id!r} still readable 240s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Reusing a CreateRuleGroupsNamespace clientToken with different rules data is refused with
    ConflictException, and the namespace keeps the rules the token first created it with.
    """
    amp = ctx.client("amp")
    workspace_id = amp.create_workspace(
        alias=ctx.unique_name("sim2real-amp-rgmis-"), tags={"sim2real": CHECK}
    )["workspaceId"]
    ctx.on_cleanup(lambda: _remove_workspace(amp, workspace_id))
    assert _WORKSPACE_ID.fullmatch(workspace_id), (
        f"CreateWorkspace answered a {len(workspace_id)}-character id that is not ws-<uuid>"
    )
    _settle(
        lambda: amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"],
        lambda s: s == "ACTIVE",
    )

    name = ctx.unique_name("sim2real-rg-")
    token = ctx.unique_name("rgmis-")
    request = {"workspaceId": workspace_id, "name": name, "data": _ORIGINAL, "clientToken": token,
               "tags": {"sim2real": CHECK}}
    amp.create_rule_groups_namespace(**request)
    ctx.on_cleanup(_teardown(
        lambda: amp.delete_rule_groups_namespace(workspaceId=workspace_id, name=name),
        "ResourceNotFoundException"))

    def _namespace():
        return amp.describe_rule_groups_namespace(workspaceId=workspace_id, name=name)["ruleGroupsNamespace"]

    before = _settle(_namespace, lambda n: n["status"]["statusCode"] == "ACTIVE")

    # Positive control: the token's own arguments, resent unchanged, are accepted.
    same = amp.create_rule_groups_namespace(**request)
    assert same["name"] == name, f"the unchanged replay answered name {same['name']!r}, sent {name!r}"
    namespace_arn = _NAMESPACE_ARN.format(
        region=re.escape(ctx.region), account=ctx.account, workspace=re.escape(workspace_id), name=re.escape(name))
    assert re.fullmatch(namespace_arn, same["arn"]), (
        "CreateRuleGroupsNamespace answered an ARN not of the form "
        "arn:<partition>:aps:<region>:<account>:rulegroupsnamespace/<workspaceId>/<name>"
    )

    # The one break: the same token now carries different rules.
    got = _refusal(lambda: amp.create_rule_groups_namespace(**{**request, "data": _ALTERED}))
    assert got == (
        "ConflictException",
        "Arguments on this idempotent request are inconsistent with arguments used in previous request(s).",
    ), got

    after = _settle(_namespace, lambda n: n["status"]["statusCode"] == "ACTIVE")
    assert after["data"] == _ORIGINAL, f"after the refused reuse the rules read {after['data']!r}"
    assert after["modifiedAt"] == before["modifiedAt"], (
        f"modifiedAt moved from {before['modifiedAt']!r} to {after['modifiedAt']!r} after a refused request"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
