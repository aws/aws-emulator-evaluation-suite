"""cfnuf-change-set-on-update-failed-stack-diffs-against-the-rolled-back-state."""

from __future__ import annotations

import json

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfnuf-change-set-on-update-failed-stack-diffs-against-the-rolled-back-state"
GROUP = "update-failed-change-set"
SERVICES = ["cloudformation", "lambda"]


@tags("axis:happy-path", "concern:representation", "concern:negative-classes", "concern:deploy", "plane:control", "cap:c3")
def run(ctx) -> None:
    """A change set against an UPDATE_FAILED stack diffs against the rolled-back live state: the last
    stable template yields a FAILED change set with no changes, the failed template one in-place
    Modify of the alias's FunctionVersion, and the FAILED change set cannot be executed.
    """
    stack = _Stack(ctx, ctx.unique_name("sim2real-cfnuf-"))
    assert stack.create(_template(stack.name, [None])) == "CREATE_COMPLETE", (
        f"the carved stack did not create: {stack.status()!r}")
    assert _break_aliases(stack, ["593"]) == "UPDATE_FAILED", f"status {stack.status()!r}"

    stable = _change_set(stack, "stable", _template(stack.name, [None]))
    assert stable["Status"] == "FAILED" and stable["Changes"] == [], (
        f"a change set of the last stable template is {stable['Status']!r} with changes "
        f"{_summary(stable)!r}; the live state already matches it, so it must FAIL with no change")
    failing = _change_set(stack, "failing", _template(stack.name, ["593"]))
    assert failing["Status"] == "CREATE_COMPLETE", (
        f"a change set of the failed template is {failing['Status']!r}: {failing.get('StatusReason')!r}")
    assert _summary(failing) == [("Fn0Alias", "Modify", "False", ["FunctionVersion"])], (
        f"a change set of the failed template proposes {_summary(failing)!r}; against the "
        f"rolled-back state it is one in-place Modify of FunctionVersion")

    code, msg = _error(lambda: stack.cfn.execute_change_set(
        StackName=stack.name, ChangeSetName="stable", DisableRollback=True))
    assert code == "InvalidChangeSetStatus", (
        f"executing the FAILED change set was answered {code!r}: {msg!r}")
    expected = f"ChangeSet [{stable['ChangeSetId']}] cannot be executed in its current status of [FAILED]"
    assert msg == expected, f"ExecuteChangeSet message {msg!r}, expected {expected!r}"
    assert stack.status() == "UPDATE_FAILED", f"status moved: {stack.status()!r}"


def _change_set(stack, name: str, body: str) -> dict:
    stack.cfn.create_change_set(StackName=stack.name, ChangeSetName=name, TemplateBody=body,
                                Capabilities=["CAPABILITY_IAM"])
    return _poll(lambda: stack.cfn.describe_change_set(StackName=stack.name, ChangeSetName=name),
                 lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"), timeout_s=180.0,
                 description=f"change set {name} computed")


def _summary(cs: dict) -> list:
    return [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
             c["ResourceChange"].get("Replacement"),
             [d.get("Target", {}).get("Name") for d in c["ResourceChange"].get("Details") or []])
            for c in cs.get("Changes") or []]


#: A stub handler: the alias, not the code, is under test.
_SRC = "def handler(event, context):\n    return {'statusCode': 200, 'body': 'success'}\n"

#: A per-function alias name, deliberately the reserved-looking spelling without the `$`.
_ALIAS = "LATEST"

#: The slowest stack transition, a create-time rollback deleting a function and a role, takes
#: ~181 s; a create or an alias update takes 8-40 s.
_STACK_DEADLINE_S = 600


def _template(tok: str, versions, *, description: str | None = None, second: bool = False) -> str:
    """One role and, per entry of `versions`, a function, a published Version and an alias LATEST.

    None points the alias at `!GetAtt FnNVersion.Version`; "v2" at a second Version (second=True);
    any other string is a hardcoded version number. The role has no policy, so no log group is made.
    """
    res: dict = {"Role": {"Type": "AWS::IAM::Role", "Properties": {
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}}}}
    outputs: dict = {}
    for i, v in enumerate(versions):
        fn = f"Fn{i}"
        res[fn] = {"Type": "AWS::Lambda::Function", "Properties": {
            "FunctionName": f"{tok}-fn{i}", "Runtime": "python3.11", "Handler": "index.handler",
            "Role": {"Fn::GetAtt": ["Role", "Arn"]}, "Code": {"ZipFile": _SRC}}}
        res[f"{fn}Version"] = {"Type": "AWS::Lambda::Version",
                               "Properties": {"FunctionName": {"Ref": fn}}}
        if second:
            res[f"{fn}Version2"] = {"Type": "AWS::Lambda::Version", "Properties": {
                "FunctionName": {"Ref": fn}, "Description": "redeploy"}}
        if v is None:
            ver = {"Fn::GetAtt": [f"{fn}Version", "Version"]}
        elif v == "v2":
            ver = {"Fn::GetAtt": [f"{fn}Version2", "Version"]}
        else:
            ver = v
        alias = {"FunctionName": {"Ref": fn}, "Name": _ALIAS, "FunctionVersion": ver}
        if description is not None:
            alias["Description"] = description
        res[f"{fn}Alias"] = {"Type": "AWS::Lambda::Alias", "Properties": alias}
        outputs[f"{fn}Arn"] = {"Value": {"Fn::GetAtt": [fn, "Arn"]}}
        outputs[f"{fn}AliasArn"] = {"Value": {"Ref": f"{fn}Alias"}}
        outputs[f"{fn}VersionArn"] = {"Value": {"Ref": f"{fn}Version"}}
        outputs[f"{fn}VersionNumber"] = {"Value": {"Fn::GetAtt": [f"{fn}Version", "Version"]}}
        outputs[f"{fn}AliasLogicalId"] = {"Value": f"{fn}Alias"}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": res,
                       "Outputs": outputs})


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result. Raises on the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _absent_code(fn) -> str:
    """The error code fn() raises, or "" when it succeeds — for asserting an absence."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return ""


class _Stack:
    """One stack under a unique name, its delete registered BEFORE the create."""

    def __init__(self, ctx, tok: str) -> None:
        self.ctx, self.name, self.cfn = ctx, tok, ctx.client("cloudformation")
        self._deleted: int | None = None

    def create(self, body: str, **kw) -> str:
        self.ctx.on_cleanup(self._delete_net)
        self.cfn.create_stack(StackName=self.name, TemplateBody=body,
                              Capabilities=["CAPABILITY_IAM"],
                              Tags=[{"Key": "sim2real", "Value": CHECK}], **kw)
        return self.wait()

    def update(self, body: str, **kw) -> str:
        self.cfn.update_stack(StackName=self.name, TemplateBody=body,
                              Capabilities=["CAPABILITY_IAM"], **kw)
        return self.wait()

    def status(self) -> str:
        try:
            return self.cfn.describe_stacks(StackName=self.name)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if "does not exist" in str(exc):
                return "GONE"
            raise

    def wait(self) -> str:
        """Poll to ANY terminal status, so a wrong one is reported rather than timed out."""
        return _poll(self.status, lambda s: not s.endswith("_IN_PROGRESS"),
                     timeout_s=_STACK_DEADLINE_S, interval_s=4.0,
                     description=f"stack {self.name} reached a terminal status")

    def describe(self) -> dict:
        return self.cfn.describe_stacks(StackName=self.name)["Stacks"][0]

    def outputs(self) -> dict:
        return {o["OutputKey"]: o["OutputValue"] for o in self.describe().get("Outputs") or []}

    def resources(self) -> dict:
        return {r["LogicalResourceId"]: r["ResourceStatus"] for r in
                self.cfn.describe_stack_resources(StackName=self.name)["StackResources"]}

    def events(self) -> list[dict]:
        """Every event, OLDEST first (the API pages newest first)."""
        out: list[dict] = []
        for page in self.cfn.get_paginator("describe_stack_events").paginate(StackName=self.name):
            out.extend(page["StackEvents"])
        return list(reversed(out))

    def template(self, stage: str = "Original") -> dict:
        body = self.cfn.get_template(StackName=self.name, TemplateStage=stage)["TemplateBody"]
        return body if isinstance(body, dict) else json.loads(body)

    def delete(self) -> int:
        """Idempotent-once by state; 0 when the stack no longer describes."""
        if self._deleted is not None:
            return self._deleted
        if self.status() == "GONE":
            self._deleted = 0
            return 0
        self.cfn.delete_stack(StackName=self.name)
        final = _poll(self.status, lambda s: s in ("GONE", "DELETE_FAILED"),
                      timeout_s=_STACK_DEADLINE_S, interval_s=4.0,
                      description=f"stack {self.name} deleted")
        self._deleted = 0 if final == "GONE" else 1
        return self._deleted

    def _delete_net(self) -> None:
        try:
            if self.status().endswith("_IN_PROGRESS"):
                self.wait()
            if self.delete() != 0:
                raise RuntimeError(f"stack {self.name} did not reach DELETE_COMPLETE")
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {self.name}: {type(exc).__name__}: {exc}"
                ) from exc


def _since(events: list[dict], marker_status: str, logical_id: str) -> list[dict]:
    """The events from the LAST `marker_status` event of `logical_id` onward (one operation)."""
    idx = [i for i, e in enumerate(events)
           if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == marker_status]
    assert idx, (f"no {marker_status} event for {logical_id!r}; events were "
                 f"{[(e['LogicalResourceId'], e['ResourceStatus']) for e in events]!r}")
    return events[idx[-1]:]


def _break_aliases(stack: _Stack, literals: list[str]) -> str:
    """Hardcode a nonexistent version into every alias and update with rollback disabled; return
    the terminal status."""
    return stack.update(_template(stack.name, literals), DisableRollback=True)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
