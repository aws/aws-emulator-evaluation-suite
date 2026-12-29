"""put-resource-policy-size-limit-counts-characters-not-utf8-bytes."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-resource-policy-size-limit-counts-characters-not-utf8-bytes"
GROUP = "resource-policy"
SERVICES = ["lambda"]

_LIMIT = 20480


def _ignore_missing(undo, *missing: str):
    """Teardown running ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _policy(ctx, fn_arn: str, pad: str) -> str:
    """A same-account GetFunction grant whose condition value is ``pad``, compactly encoded."""
    partition = fn_arn.split(":")[1]
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "PaddedGrant", "Effect": "Allow",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "lambda:GetFunction", "Resource": fn_arn,
        "Condition": {"StringEquals": {"aws:PrincipalTag/team": pad}}}]},
        separators=(",", ":"), ensure_ascii=False)


def _sized(ctx, fn_arn: str, unit: str, chars: int) -> str:
    """The policy built of repeated ``unit`` whose length is exactly ``chars`` characters."""
    overhead = len(_policy(ctx, fn_arn, ""))
    doc = _policy(ctx, fn_arn, unit * (chars - overhead))
    assert len(doc) == chars, f"built a {len(doc)}-character policy, wanted {chars}"
    return doc


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("app.py", "def handler(event, context):\n    return None\n")
    return buf.getvalue()


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """PutResourcePolicy bounds the policy at 20480 characters, not bytes: a 20480-character
    document and a shorter one over 20480 UTF-8 bytes are stored verbatim, while 20481
    characters are refused and leave the stored policy and its RevisionId as they were.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_PutResourcePolicy.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-rpsz-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-rpsz-fn-")
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(FunctionName=fn, Runtime="python3.13", Role=role_arn,
                                         Handler="app.handler", Code={"ZipFile": _zip()},
                                         Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A role IAM has just created is not yet assumable by Lambda.
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    else:
        raise AssertionError("the new execution role never became assumable by Lambda")
    ctx.on_cleanup(_ignore_missing(lambda: lam.delete_function(FunctionName=fn),
                                   "ResourceNotFoundException"))
    ctx.on_cleanup(_ignore_missing(lambda: lam.delete_resource_policy(ResourceArn=fn_arn),
                                   "ResourceNotFoundException"))

    at_limit = _sized(ctx, fn_arn, "a", _LIMIT)
    lam.put_resource_policy(ResourceArn=fn_arn, Policy=at_limit)
    read = lam.get_resource_policy(ResourceArn=fn_arn)["Policy"]
    assert read == at_limit, (
        f"a {_LIMIT}-character policy read back as {len(read)} characters, not verbatim")

    # Two-byte characters: under the character bound, over 20 KB once UTF-8 encoded.
    wide = _sized(ctx, fn_arn, "\u00e9", 12000)
    wide_bytes = len(wide.encode("utf-8"))
    assert wide_bytes > _LIMIT, f"the wide policy is only {wide_bytes} bytes"
    put = lam.put_resource_policy(ResourceArn=fn_arn, Policy=wide)
    stored = lam.get_resource_policy(ResourceArn=fn_arn)
    assert stored["Policy"] == wide, (
        f"a 12000-character, {wide_bytes}-byte policy read back as "
        f"{len(stored['Policy'])} characters, not verbatim")
    assert stored["RevisionId"] == put["RevisionId"], (
        f"GetResourcePolicy RevisionId {stored['RevisionId']!r} is not the one "
        f"PutResourcePolicy returned {put['RevisionId']!r}")

    over = _sized(ctx, fn_arn, "a", _LIMIT + 1)
    try:
        lam.put_resource_policy(ResourceArn=fn_arn, Policy=over)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"a {_LIMIT + 1}-character policy was accepted")
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'policy' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_LIMIT}",
    )
    assert got == expected, f"a {_LIMIT + 1}-character policy was refused as {got[0]!r}: {got[1][-200:]!r}"
    after = lam.get_resource_policy(ResourceArn=fn_arn)
    assert after["Policy"] == wide and after["RevisionId"] == put["RevisionId"], (
        f"the refused write changed the stored policy: {len(after['Policy'])} characters, "
        f"RevisionId {after['RevisionId']!r}, expected {put['RevisionId']!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
