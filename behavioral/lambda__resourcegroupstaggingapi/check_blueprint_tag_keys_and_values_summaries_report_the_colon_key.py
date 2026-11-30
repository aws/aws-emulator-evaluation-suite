"""blueprint-tag-keys-and-values-summaries-report-the-colon-key."""

from __future__ import annotations

import io
import json
import time
import zipfile

from behavioral_harness import tags

CHECK = "blueprint-tag-keys-and-values-summaries-report-the-colon-key"
GROUP = "tag-query"
SERVICES = ['lambda', 'resourcegroupstaggingapi']

#: A tag key containing a colon; the colon is part of the key, not a namespace separator the
#: service interprets.
_KEY = "lambda-console:blueprint"


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetTagKeys lists a key written by a Lambda tag, and GetTagValues lists its value under
    that key, with the colon in `lambda-console:blueprint` kept as part of one key rather than
    splitting it into a separate `lambda-console` key.
    """
    role = _role(ctx)
    value = ctx.unique_name("v-")
    _function(ctx, role, ctx.unique_name("sim2real-scn-bp-sum-"), {_KEY: value, **_TAGS})
    rgt = ctx.client("resourcegroupstaggingapi")

    def values():
        return [v for p in rgt.get_paginator("get_tag_values").paginate(Key=_KEY) for v in p["TagValues"]]

    got = _poll(values, lambda vs: value in vs, timeout_s=_INDEX_DEADLINE_S,
                description=f"GetTagValues({_KEY!r}) lists {value!r}")
    assert got.count(value) == 1, f"the value must be listed once; got {got.count(value)}"
    keys = [k for p in rgt.get_paginator("get_tag_keys").paginate() for k in p["TagKeys"]]
    assert _KEY in keys, f"GetTagKeys must list {_KEY!r}; it lists {len(keys)} keys without it"
    assert "lambda-console" not in keys, "the colon must not split the key into a `lambda-console` key"


_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

#: Bounded waits. A fresh role is not immediately assumable by Lambda and a new function starts
#: Pending; both are polled to the condition, never slept through.
_ROLE_DEADLINE_S = 90.0
_ACTIVE_DEADLINE_S = 120.0

_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-scn-bp"}


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", "def handler(event, context):\n    return event\n")
    return buf.getvalue()


def _role(ctx) -> str:
    """An execution role with only the Lambda trust policy: these functions are never invoked."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-bp-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                           Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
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


#: The tagging index trails the write by a few seconds (measured about 3 s); a minute is the bound.
_INDEX_DEADLINE_S = 120.0


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
