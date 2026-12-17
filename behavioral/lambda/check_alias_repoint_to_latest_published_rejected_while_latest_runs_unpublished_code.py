"""alias-repoint-to-latest-published-rejected-while-latest-runs-unpublished-code."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-repoint-to-latest-published-rejected-while-latest-runs-unpublished-code"
GROUP = "aliases"
SERVICES = ["lambda"]

_TRUST_DOC = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_NAME = "pointer"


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _zip(label: str) -> bytes:
    """Handler code answering with its own label and the version it was invoked as."""
    body = (
        "def answer(event, context):\n"
        f"    return {{'label': {label!r}, 'as': context.function_version}}\n"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("svc.py", body)
    return buf.getvalue()


def _settled(lam, fn: str, budget_s: float = 120.0) -> None:
    """Poll until State is Active and LastUpdateStatus is Successful."""
    deadline = time.monotonic() + budget_s
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn)
        if "Failed" in (cfg["State"], cfg.get("LastUpdateStatus")):
            raise AssertionError(f"the function failed to settle: {cfg.get('StateReason')!r}")
        if (cfg["State"], cfg.get("LastUpdateStatus")) == ("Active", "Successful"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"still settling after {budget_s}s: {(cfg['State'], cfg.get('LastUpdateStatus'))!r}"
            )
        time.sleep(2)


def _through_alias(lam, fn: str) -> tuple[dict, str]:
    """The handler's answer through the alias, and the version Lambda says it executed."""
    out = lam.invoke(FunctionName=fn, Qualifier=_NAME, Payload=b"{}")
    assert out["StatusCode"] == 200 and "FunctionError" not in out, (
        f"alias invoke answered {out['StatusCode']!r}, function error {out.get('FunctionError')!r}"
    )
    return json.loads(out["Payload"].read()), out["ExecutedVersion"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """With no capacity provider, UpdateAlias to $LATEST.PUBLISHED is refused as a missing version and
    the alias keeps running version 1; its neighbour $LATEST is accepted and runs unpublished code.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-aliases.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-behav-alpub-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST_DOC,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-behav-alpub-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    pause = 2.0
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.12", Handler="svc.answer",
                                Role=role_arn, Code={"ZipFile": _zip("published")},
                                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # Lambda refuses a role IAM has not yet propagated; retry with backoff.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _settled(lam, fn)
    first = lam.publish_version(FunctionName=fn)["Version"]
    lam.update_function_code(FunctionName=fn, ZipFile=_zip("unpublished"))
    _settled(lam, fn)

    made = lam.create_alias(FunctionName=fn, Name=_NAME, FunctionVersion=first)
    seen = _through_alias(lam, fn)
    assert seen == ({"label": "published", "as": "1"}, "1"), f"the new alias ran {seen!r}"

    got = _refusal(lambda: lam.update_alias(FunctionName=fn, Name=_NAME,
                                            FunctionVersion="$LATEST.PUBLISHED"))
    target = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:$LATEST.PUBLISHED"
    assert got == ("ResourceNotFoundException", f"Function not found: {target}"), (
        f"repointing to $LATEST.PUBLISHED was answered {got[0]!r}, message of {len(got[1])} chars"
    )

    after = lam.get_alias(FunctionName=fn, Name=_NAME)
    assert (after["FunctionVersion"], after["RevisionId"]) == (first, made["RevisionId"]), (
        f"after the refusal the alias reads version {after['FunctionVersion']!r}; "
        f"revision kept: {after['RevisionId'] == made['RevisionId']}"
    )
    seen = _through_alias(lam, fn)
    assert seen == ({"label": "published", "as": "1"}, "1"), f"after the refusal the alias ran {seen!r}"

    lam.update_alias(FunctionName=fn, Name=_NAME, FunctionVersion="$LATEST")
    deadline = time.monotonic() + 60
    while True:
        seen = _through_alias(lam, fn)
        if seen[1] == "$LATEST" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == ({"label": "unpublished", "as": "$LATEST"}, "$LATEST"), (
        f"after repointing to $LATEST the alias ran {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
