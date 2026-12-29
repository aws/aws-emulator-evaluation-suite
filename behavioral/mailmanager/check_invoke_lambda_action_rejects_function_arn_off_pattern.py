"""invoke-lambda-action-rejects-function-arn-off-pattern."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'invoke-lambda-action-rejects-function-arn-off-pattern'
GROUP = 'rule-actions'
SERVICES = ['mailmanager', 'lambda', 'iam']

_HANDLER = "def handler(event, context):\n    return {'seen': True}\n"
_ARN_PATTERN = "[a-zA-Z0-9:_/+=,@.#-]+"
_FIELD = "rules.1.member.actions.1.member.invokeLambda.functionArn"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the function, retrying while the new role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            resp = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip_bytes()}, Tags={"sim2real": CHECK},
            )
            return resp["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _rules(function_arn: str, role_arn: str) -> list:
    return [{
        "Name": "invoke",
        "Actions": [{"InvokeLambda": {
            "FunctionArn": function_arn, "RoleArn": role_arn, "InvocationType": "EVENT",
        }}],
    }]


def _rule_set_names(mm) -> set:
    names, token = set(), None
    while True:
        page = mm.list_rule_sets(**({"NextToken": token} if token else {}))
        names.update(r["RuleSetName"] for r in page["RuleSets"])
        token = page.get("NextToken")
        if not token:
            return names


def _deadline(ctx) -> float:
    left = ctx.time_left()
    left = 120.0 if left is None else left
    return time.monotonic() + max(5.0, min(60.0, left - 30.0))


def _refusal_once_gone(mm, rule_set_id: str, ctx) -> tuple:
    """The (code, message) GetRuleSet raises once the deleted rule set stops reading back."""
    deadline = _deadline(ctx)
    while True:
        try:
            mm.get_rule_set(RuleSetId=rule_set_id)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted rule set {rule_set_id!r} still reads back")
        time.sleep(1.0)


def _poll(read, done, ctx, what: str):
    """Re-read until done(value) holds, within the check's remaining time; raise otherwise."""
    deadline = _deadline(ctx)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A rule's InvokeLambda action whose FunctionArn holds a character outside the documented
    pattern is refused and creates no rule set, while the function's own ARN is stored as sent."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    mm = ctx.client("mailmanager")

    role_name = ctx.unique_name("sim2real-behav-mmlam-")
    fn_name = ctx.unique_name("sim2real-behav-mmlam-fn-")
    good_name = ctx.unique_name("sim2real-behav-mmlam-ok-")
    bad_name = ctx.unique_name("sim2real-behav-mmlam-bad-")
    fn_arn_form = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"

    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole",
         "Principal": {"Service": "lambda.amazonaws.com"}},
        {"Effect": "Allow", "Action": "sts:AssumeRole",
         "Principal": {"Service": "ses.amazonaws.com"},
         "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
    ]}
    role = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    role_arn = role["Role"]["Arn"]
    invoke = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn_form,
    }]}
    iam.put_role_policy(RoleName=role_name, PolicyName="invoke", PolicyDocument=json.dumps(invoke))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="invoke"), "NoSuchEntity"))

    fn_arn = _create_function(lam, fn_name, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    assert fn_arn == fn_arn_form, f"function ARN {fn_arn!r} is not of the form {fn_arn_form!r}"

    good = mm.create_rule_set(RuleSetName=good_name, Rules=_rules(fn_arn, role_arn))
    good_id = good["RuleSetId"]
    ctx.on_cleanup(_teardown(lambda: mm.delete_rule_set(RuleSetId=good_id),
                             "ResourceNotFoundException"))

    off_pattern = fn_arn + "!1"
    try:
        accepted = mm.create_rule_set(RuleSetName=bad_name, Rules=_rules(off_pattern, role_arn))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        bad_id = accepted["RuleSetId"]
        ctx.on_cleanup(_teardown(lambda: mm.delete_rule_set(RuleSetId=bad_id),
                                 "ResourceNotFoundException"))
        raise AssertionError(f"a FunctionArn holding '!' was accepted as rule set {bad_id!r}")
    want = ("ValidationException",
            f"1 validation error detected: Value at '{_FIELD}' failed to satisfy constraint: "
            f"Member must satisfy regular expression pattern: {_ARN_PATTERN}")
    assert got == want, f"off-pattern FunctionArn answered {got!r}, expected {want!r}"

    names = _poll(lambda: _rule_set_names(mm), lambda n: good_name in n, ctx,
                  f"the accepted rule set {good_name!r} to be listed")
    assert bad_name not in names, f"the refused rule set {bad_name!r} is listed"

    stored = mm.get_rule_set(RuleSetId=good_id)
    action = stored["Rules"][0]["Actions"][0]["InvokeLambda"]
    assert action["FunctionArn"] == fn_arn, (
        f"stored FunctionArn {action['FunctionArn']!r} differs from the function's {fn_arn!r}")
    assert action["RoleArn"] == role_arn, (
        f"stored RoleArn {action['RoleArn']!r} differs from the role's {role_arn!r}")
    assert action["InvocationType"] == "EVENT", (
        f"stored InvocationType {action['InvocationType']!r}, expected 'EVENT'")

    mm.delete_rule_set(RuleSetId=good_id)
    got = _refusal_once_gone(mm, good_id, ctx)
    want = ("ResourceNotFoundException", f"Rule set does not exist: {good_id}")
    assert got == want, f"reading the deleted rule set answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
