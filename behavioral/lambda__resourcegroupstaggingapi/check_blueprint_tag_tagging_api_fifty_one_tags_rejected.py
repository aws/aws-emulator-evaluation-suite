"""blueprint-tag-tagging-api-fifty-one-tags-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from behavioral_harness import tags

CHECK = "blueprint-tag-tagging-api-fifty-one-tags-rejected"
GROUP = "tag-query"
SERVICES = ['lambda', 'resourcegroupstaggingapi']

#: The tag key the task asks about, as the stack's `Tags.of(...).add(...)` call writes it. The
#: colon inside it is part of the key, not a namespace separator the service interprets.
_KEY = "lambda-console:blueprint"

#: AWS's own rendering order for {f"k{i}": "v" for i in range(51)} inside the ValidationException
#: message — not request order. Confirmed identical across two independent real TagResources calls
#: with this exact key set, so it is a known, reproducible value for this fixed input, not a guess.
_ECHOED_KEY_ORDER = (
    "k31", "k30", "k33", "k32", "k35", "k34", "k37", "k36", "k39", "k38", "k0", "k1", "k40", "k2",
    "k3", "k42", "k4", "k41", "k44", "k5", "k43", "k6", "k46", "k7", "k45", "k8", "k48", "k9", "k47",
    "k49", "k50", "k11", "k10", "k13", "k12", "k15", "k14", "k17", "k16", "k19", "k18", "k20", "k22",
    "k21", "k24", "k23", "k26", "k25", "k28", "k27", "k29",
)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResources with 51 tags is refused with ValidationException and writes none of them.

    The Tagging API caps a call at 50 tags and refuses the whole call rather than writing the
    first 50; the same call with one tag then succeeds.
    """
    lam = ctx.client("lambda")
    rgt = ctx.client("resourcegroupstaggingapi")
    role = _role(ctx)
    arn = _function(ctx, role, ctx.unique_name("sim2real-scn-bp-51-"))

    too_many = {k: "v" for k in _ECHOED_KEY_ORDER}
    code, message = _error(lambda: rgt.tag_resources(ResourceARNList=[arn], Tags=too_many))
    echoed = "{" + ", ".join(f"{k}=v" for k in _ECHOED_KEY_ORDER) + "}"
    expected_message = (
        f"1 validation error detected: Value '{echoed}' at 'tags' failed to satisfy constraint: "
        "Member must have length less than or equal to 50"
    )
    assert (code, message) == ("ValidationException", expected_message), (
        f"51 tags must be refused with ValidationException and the exact cap message; got {(code, message)!r}"
    )
    assert lam.list_tags(Resource=arn)["Tags"] == {}, (
        f"the refused call must write nothing; ListTags gives {len(lam.list_tags(Resource=arn)['Tags'])} tags"
    )
    ok = rgt.tag_resources(ResourceARNList=[arn], Tags={_KEY: "true"})
    assert ok.get("FailedResourcesMap") == {}, f"the control write must succeed; got {ok!r}"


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


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


#: The tagging index trails the write by a few seconds (measured about 3 s); a minute is the bound.
_INDEX_DEADLINE_S = 120.0


def _query(ctx, region: str | None = None, **kwargs) -> dict[str, dict[str, str]]:
    """GetResources, every page, as {ARN: {tag key: value}}. The account is shared: page one is not it."""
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
    """The task's query: key-only tag filter, narrowed to Lambda functions."""
    kwargs = {"TagFilters": [{"Key": _KEY}], "ResourceTypeFilters": ["lambda:function"]}
    kwargs.update(extra)
    return _query(ctx, region=region, **kwargs)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
