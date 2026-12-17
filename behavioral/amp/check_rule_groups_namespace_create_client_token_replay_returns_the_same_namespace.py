"""rule-groups-namespace-create-client-token-replay-returns-the-same-namespace."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-groups-namespace-create-client-token-replay-returns-the-same-namespace"
GROUP = "idempotency"
SERVICES = ["amp"]

_NAMESPACE_ARN = (
    r"arn:aws[-a-z]*:aps:{region}:{account}:rulegroupsnamespace/{workspace}/{name}"
)
_WORKSPACE_ID = re.compile(r"ws-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

_RULES = (
    b"groups:\n"
    b"  - name: replayed\n"
    b"    rules:\n"
    b"      - record: job:up:count\n"
    b"        expr: count(up)\n"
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


def _namespace_names(amp, workspace_id: str) -> list:
    names, kwargs = [], {"workspaceId": workspace_id}
    while True:
        page = amp.list_rule_groups_namespaces(**kwargs)
        names.extend(n["name"] for n in page["ruleGroupsNamespaces"])
        if not page.get("nextToken"):
            return names
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """CreateRuleGroupsNamespace resent with its clientToken and identical arguments answers the
    same namespace ARN and leaves one unchanged namespace; a fresh token is refused as a duplicate.
    """
    amp = ctx.client("amp")
    workspace_id = amp.create_workspace(
        alias=ctx.unique_name("sim2real-amp-rgtok-"), tags={"sim2real": CHECK}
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
    token = ctx.unique_name("rgtok-")
    request = {"workspaceId": workspace_id, "name": name, "data": _RULES, "clientToken": token,
               "tags": {"sim2real": CHECK}}
    first = amp.create_rule_groups_namespace(**request)
    ctx.on_cleanup(_teardown(
        lambda: amp.delete_rule_groups_namespace(workspaceId=workspace_id, name=name),
        "ResourceNotFoundException"))
    assert first["name"] == name, f"create answered name {first['name']!r}, sent {name!r}"
    namespace_arn = _NAMESPACE_ARN.format(
        region=re.escape(ctx.region), account=ctx.account, workspace=re.escape(workspace_id), name=re.escape(name))
    assert re.fullmatch(namespace_arn, first["arn"]), (
        "CreateRuleGroupsNamespace answered an ARN not of the form "
        "arn:<partition>:aps:<region>:<account>:rulegroupsnamespace/<workspaceId>/<name>"
    )

    def _namespace():
        return amp.describe_rule_groups_namespace(workspaceId=workspace_id, name=name)["ruleGroupsNamespace"]

    before = _settle(_namespace, lambda n: n["status"]["statusCode"] == "ACTIVE")

    replay = amp.create_rule_groups_namespace(**request)
    assert replay["arn"] == first["arn"], (
        "the replay answered a namespace ARN other than the one the first create returned"
    )
    assert replay["name"] == name, f"the replay answered name {replay['name']!r}, sent {name!r}"

    after = _settle(_namespace, lambda n: n["status"]["statusCode"] == "ACTIVE")
    assert after["data"] == _RULES, f"after the replay the rules read {after['data']!r}"
    assert after["createdAt"] == before["createdAt"], (
        f"createdAt moved from {before['createdAt']!r} to {after['createdAt']!r}: the replay created again"
    )
    assert after["modifiedAt"] == before["modifiedAt"], (
        f"modifiedAt moved from {before['modifiedAt']!r} to {after['modifiedAt']!r}: the replay wrote again"
    )
    listed = _namespace_names(amp, workspace_id)
    assert listed.count(name) == 1, f"the workspace lists {listed.count(name)} namespaces named {name!r}"

    # Control: the same create under a token never used is a second create, and is refused.
    got = _refusal(lambda: amp.create_rule_groups_namespace(**{**request, "clientToken": ctx.unique_name("rgtok-other-")}))
    assert got == ("ConflictException", f"A namespace with name {name} already exists in this workspace."), got


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
