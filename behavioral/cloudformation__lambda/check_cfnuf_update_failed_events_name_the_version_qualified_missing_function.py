"""cfnuf-update-failed-events-name-the-version-qualified-missing-function."""

from __future__ import annotations

import json
import re

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfnuf-update-failed-events-name-the-version-qualified-missing-function"
GROUP = "update-failed"
SERVICES = ["cloudformation", "lambda"]


@tags("axis:happy-path", "concern:representation", "concern:deploy", "plane:control", "cap:c3", "cap:c4")
def run(ctx) -> None:
    """Each failed alias's lone UPDATE_FAILED event names the missing version's qualified ARN,
    then the alias rolls back through UPDATE_ROLLBACK_IN_PROGRESS to _COMPLETE; the version a
    log-scraping diagnosis parses from that reason matches the stack template's hardcoded literal.
    """
    stack = _Stack(ctx, ctx.unique_name("sim2real-cfnuf-"))
    assert stack.create(_template(stack.name, [None, None])) == "CREATE_COMPLETE", (
        f"the carved stack did not create: {stack.status()!r}")
    arns = {i: stack.outputs()[f"Fn{i}Arn"] for i in (0, 1)}
    want = {0: "593", 1: "268"}
    assert _break_aliases(stack, [want[0], want[1]]) == "UPDATE_FAILED", f"{stack.status()!r}"

    op = _since(stack.events(), "UPDATE_IN_PROGRESS", stack.name)
    tmpl = stack.template()
    for i in (0, 1):
        lid = f"Fn{i}Alias"
        seq = [e["ResourceStatus"] for e in op if e["LogicalResourceId"] == lid]
        assert seq == ["UPDATE_IN_PROGRESS", "UPDATE_FAILED", "UPDATE_ROLLBACK_IN_PROGRESS",
                       "UPDATE_ROLLBACK_COMPLETE"], (
            f"{lid}'s events in the failed update are {seq!r}")
        failed = [e for e in op if e["LogicalResourceId"] == lid
                  and e["ResourceStatus"] == "UPDATE_FAILED"]
        reason = failed[0].get("ResourceStatusReason") or ""
        assert f"{arns[i]}:{want[i]}" in reason, (
            f"{lid}'s UPDATE_FAILED reason does not name the qualified ARN "
            f"{arns[i] + ':' + want[i]!r}: {reason!r}")
        m = re.search(r":([0-9]+) \(Service", reason)
        derived = m.group(1) if m else None
        literal = tmpl["Resources"][lid]["Properties"]["FunctionVersion"]
        assert derived == literal == want[i], (
            f"{lid}: the event reason yields version {derived!r}, the template holds {literal!r}, "
            f"the update set {want[i]!r}")


#: A stub handler (no business logic): the alias, not the code,
#: is under test.
_SRC = "def handler(event, context):\n    return {'statusCode': 200, 'body': 'success'}\n"

#: The alias name both aliases share. A per-function name, not an account-global one, and
#: deliberately the reserved-looking spelling without the `$`.
_ALIAS = "LATEST"

#: Worst case measured for one stack transition is a create-time rollback that deletes a function
#: and a role (181 s); a create or an alias update is 8-40 s.
_STACK_DEADLINE_S = 600


def _template(tok: str, versions, *, description: str | None = None, second: bool = False) -> str:
    """The alias stack: one role, and per entry of `versions` a function, a published
    Version and an alias named LATEST.

    An entry of None points the alias at `!GetAtt FnNVersion.Version` (the correct form); the
    string "v2" points it at a second Version resource (present only with second=True); any other
    string is a hardcoded literal version number — the fault. The role carries NO policy,
    so an invocation can write no log group and nothing outlives the stack.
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
    """One carved stack under a unique name, its delete registered BEFORE the create."""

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
        if self.status().endswith("_IN_PROGRESS"):
            self.wait()
        final = self.delete()
        assert final == 0, f"stack {self.name} did not reach DELETE_COMPLETE"


def _since(events: list[dict], marker_status: str, logical_id: str) -> list[dict]:
    """The events from the LAST `marker_status` event of `logical_id` onward (one operation)."""
    idx = [i for i, e in enumerate(events)
           if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == marker_status]
    assert idx, (f"no {marker_status} event for {logical_id!r}; events were "
                 f"{[(e['LogicalResourceId'], e['ResourceStatus']) for e in events]!r}")
    return events[idx[-1]:]


def _break_aliases(stack: _Stack, literals: list[str]) -> str:
    """Breaks the stack: hardcode a nonexistent version into every alias and update with
    rollback disabled. Returns the terminal status."""
    return stack.update(_template(stack.name, literals), DisableRollback=True)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
