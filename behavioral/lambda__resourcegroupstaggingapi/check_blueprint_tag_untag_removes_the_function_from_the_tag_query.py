"""blueprint-tag-untag-removes-the-function-from-the-tag-query."""

from __future__ import annotations

import io
import json
import time
import zipfile

from behavioral_harness import tags

CHECK = "blueprint-tag-untag-removes-the-function-from-the-tag-query"
GROUP = "tag-query"
SERVICES = ['lambda', 'resourcegroupstaggingapi']

#: The colon inside the key is part of it, not a namespace separator the service interprets.
_KEY = "lambda-console:blueprint"


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UntagResource drops the function from the key-only GetResources query while a still-tagged
    sibling stays selected and the function stays indexed under its remaining tag key.
    """
    lam = ctx.client("lambda")
    role = _role(ctx)
    keep = _function(ctx, role, ctx.unique_name("sim2real-scn-bp-keep-"), {_KEY: "true"})
    drop = _function(ctx, role, ctx.unique_name("sim2real-scn-bp-drop-"), {_KEY: "true", "other": "x"})

    _poll(lambda: _blueprint_query(ctx), lambda r: keep in r and drop in r,
          timeout_s=_INDEX_DEADLINE_S, description="both functions indexed")
    lam.untag_resource(Resource=drop, TagKeys=[_KEY])
    assert lam.list_tags(Resource=drop)["Tags"] == {"other": "x"}, (
        f"untagging one key must leave the other; ListTags gives {lam.list_tags(Resource=drop)['Tags']!r}"
    )
    after = _poll(lambda: _blueprint_query(ctx), lambda r: drop not in r,
                  timeout_s=_INDEX_DEADLINE_S, description=f"{drop} leaves the key query")
    assert keep in after, f"the still-tagged sibling {keep!r} must remain selected"
    still = _query(ctx, TagFilters=[{"Key": "other"}], ResourceTypeFilters=["lambda:function"])
    assert drop in still, "the untagged function must still be indexed under its remaining key"


_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

#: Bounded waits. A fresh role is not immediately assumable by Lambda and a new function starts
#: Pending; both are polled to the condition, never slept through.
_ROLE_DEADLINE_S = 90.0
_ACTIVE_DEADLINE_S = 120.0


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", "def handler(event, context):\n    return event\n")
    return buf.getvalue()


def _role(ctx) -> str:
    """An execution role with only the Lambda trust policy: these functions are never invoked."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-bp-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST))["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    return arn


def _function(ctx, role_arn: str, name: str, tags_: dict | None = None) -> str:
    """Create a function and wait for Active; return its unqualified ARN.

    Retries ONLY the fresh-role refusal ("cannot be assumed by Lambda"), which shares its error code
    with every other InvalidParameterValueException — so the message, not the code, decides.
    """
    from botocore.exceptions import ClientError

    lam = ctx.client("lambda")
    kwargs = {"FunctionName": name, "Runtime": "python3.12", "Role": role_arn,
              "Handler": "index.handler", "Code": {"ZipFile": _zip()}, "Timeout": 3}
    if tags_ is not None:
        kwargs["Tags"] = tags_
    deadline = time.monotonic() + _ROLE_DEADLINE_S
    while True:
        try:
            arn = lam.create_function(**kwargs)["FunctionArn"]
            break
        except ClientError as exc:
            if "cannot be assumed" in str(exc) and time.monotonic() < deadline:
                time.sleep(3.0)
                continue
            raise
    ctx.on_cleanup(lambda: _drop_function(ctx, name))
    state = _poll(lambda: lam.get_function_configuration(FunctionName=name)["State"],
                  lambda s: s in ("Active", "Failed"), timeout_s=_ACTIVE_DEADLINE_S,
                  description=f"function {name} leaves Pending")
    assert state == "Active", f"function {name} reached State={state!r}, not Active"
    return arn


def _drop_function(ctx, name: str) -> None:
    """Delete the function; one a check already deleted on purpose is not a teardown failure."""
    from botocore.exceptions import ClientError

    try:
        ctx.client("lambda").delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result); return the result, or raise AssertionError on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


#: The tagging index trails the write by a few seconds; two minutes is the bound.
_INDEX_DEADLINE_S = 120.0


def _query(ctx, region: str | None = None, **kwargs) -> dict[str, dict[str, str]]:
    """GetResources, every page, as {ARN: {tag key: value}} (the account is shared)."""
    rgt = ctx.client("resourcegroupstaggingapi", region=region)
    out: dict[str, dict[str, str]] = {}
    token = ""
    while True:
        page = rgt.get_resources(**kwargs, **({"PaginationToken": token} if token else {}))
        for m in page["ResourceTagMappingList"]:
            out[m["ResourceARN"]] = {t["Key"]: t["Value"] for t in m.get("Tags") or []}
        token = page.get("PaginationToken") or ""
        if not token:
            return out


def _blueprint_query(ctx, region: str | None = None, **extra) -> dict[str, dict[str, str]]:
    """Key-only tag filter, narrowed to Lambda functions."""
    kwargs = {"TagFilters": [{"Key": _KEY}], "ResourceTypeFilters": ["lambda:function"]}
    kwargs.update(extra)
    return _query(ctx, region=region, **kwargs)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
