"""add-permission-grown-policy-over-20480-characters-put-back-verbatim-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-grown-policy-over-20480-characters-put-back-verbatim-rejected"
GROUP = "permissions"
SERVICES = ["lambda"]

_LIMIT = 20480
_FILL_TO = 20300
_ROLE_NOT_READY = "The role defined for the function cannot be assumed by Lambda."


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


def _refusal(fn):
    """The (code, message) AWS refuses ``fn`` with; an acceptance raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but was accepted: {result!r}")


def _statements(account: str, fn_arn: str, count: int, extra: int = 0) -> list:
    """``count`` statements whose Sids carry ``extra`` padding characters between them."""
    return [{
        "Sid": f"Describe{i:03d}" + "x" * (extra // count + (1 if i < extra % count else 0)),
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "lambda:GetFunctionConfiguration",
        "Resource": fn_arn,
    } for i in range(count)]


def _compact(stmts: list) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": stmts}, separators=(",", ":"))


def _create_function(ctx, lam, iam) -> str:
    """A function on a role of its own that grants nothing; returns the function's ARN."""
    role = ctx.unique_name("sim2real-polgrow-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", "def handler(event, context):\n    return event\n")
    name = ctx.unique_name("sim2real-polgrow-fn-")
    deadline = time.monotonic() + 90
    for attempt in range(10):
        try:
            created = lam.create_function(
                FunctionName=name, Runtime="python3.12", Handler="main.handler", Role=role_arn,
                Code={"ZipFile": buf.getvalue()}, MemorySize=128, Timeout=5,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # Lambda refuses a role IAM created moments ago until it becomes assumable.
            msg = exc.response["Error"].get("Message")
            if msg != _ROLE_NOT_READY or attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    end = time.monotonic() + 120
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return created["FunctionArn"]
        assert state == "Pending", f"the function reached {state!r} instead of Active"
        if time.monotonic() > end:
            raise AssertionError(f"the function was still {state!r} after 120 s")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddPermission may grow a function policy past 20480 characters of document text, and that
    document read back verbatim is then refused by PutResourcePolicy's 20480-character bound;
    once the added statement is removed, the read-back document is written back unchanged.
    """
    lam = ctx.client("lambda")
    fn_arn = _create_function(ctx, lam, ctx.client("iam"))
    fn = fn_arn.rsplit(":", 1)[1]

    count = 1
    while len(_compact(_statements(ctx.account, fn_arn, count + 1))) <= _FILL_TO:
        count += 1
    extra = _FILL_TO - len(_compact(_statements(ctx.account, fn_arn, count)))
    seeded = _compact(_statements(ctx.account, fn_arn, count, extra))
    assert len(seeded) == _FILL_TO, f"built a {len(seeded)}-character policy, wanted {_FILL_TO}"
    lam.put_resource_policy(ResourceArn=fn_arn, Policy=seeded)

    added = lam.add_permission(
        FunctionName=fn, StatementId="DescribeExtra", Action="lambda:GetFunction",
        Principal=ctx.account,
    )
    assert json.loads(added["Statement"])["Sid"] == "DescribeExtra", (
        f"AddPermission returned the statement {added['Statement']!r}"
    )

    grown = lam.get_resource_policy(ResourceArn=fn_arn)
    grown_text = grown["Policy"]
    grown_sids = [s["Sid"] for s in json.loads(grown_text)["Statement"]]
    assert len(grown_sids) == count + 1 and "DescribeExtra" in grown_sids, (
        f"the grown policy holds {len(grown_sids)} statements, expected {count + 1} "
        f"including DescribeExtra"
    )
    assert len(grown_text) > _LIMIT, (
        f"the grown policy document is {len(grown_text)} characters, expected over {_LIMIT}"
    )
    legacy_sids = [s["Sid"] for s in json.loads(lam.get_policy(FunctionName=fn)["Policy"])["Statement"]]
    assert sorted(legacy_sids) == sorted(grown_sids), (
        f"GetPolicy lists {len(legacy_sids)} statements, GetResourcePolicy {len(grown_sids)}"
    )

    got = _refusal(lambda: lam.put_resource_policy(ResourceArn=fn_arn, Policy=grown_text))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{grown_text}' at 'policy' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_LIMIT}",
    ), f"writing back the {len(grown_text)}-character policy was refused as {got[0]!r}: " \
       f"{str(got[1])[-200:]!r}"

    unchanged = lam.get_resource_policy(ResourceArn=fn_arn)
    assert unchanged["RevisionId"] == grown["RevisionId"], (
        f"the refused put moved the revision from {grown['RevisionId']!r} "
        f"to {unchanged['RevisionId']!r}"
    )

    lam.remove_permission(FunctionName=fn, StatementId="DescribeExtra")
    trimmed = lam.get_resource_policy(ResourceArn=fn_arn)
    trimmed_text = trimmed["Policy"]
    assert "DescribeExtra" not in [s["Sid"] for s in json.loads(trimmed_text)["Statement"]], (
        "RemovePermission left the DescribeExtra statement in the policy"
    )
    assert len(trimmed_text) <= _LIMIT, (
        f"the trimmed policy document is {len(trimmed_text)} characters, expected at most {_LIMIT}"
    )
    rewritten = lam.put_resource_policy(
        ResourceArn=fn_arn, Policy=trimmed_text, RevisionId=trimmed["RevisionId"],
    )
    final = lam.get_resource_policy(ResourceArn=fn_arn)
    assert final["RevisionId"] == rewritten["RevisionId"], (
        f"the read revision {final['RevisionId']!r} is not the put's {rewritten['RevisionId']!r}"
    )
    assert json.loads(final["Policy"]) == json.loads(trimmed_text), (
        "the policy written back from its own read-back text did not round-trip"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
