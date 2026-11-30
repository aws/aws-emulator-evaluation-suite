"""list-aliases-items-agree-with-get-alias-across-a-routing-change."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-aliases-items-agree-with-get-alias-across-a-routing-change'
GROUP = 'aliases'
SERVICES = ['lambda']

_TAG = {"sim2real": "list-aliases-agree"}
_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_SOURCE = "def handler(event, context):\n    return {{'release': {release!r}}}\n"
_FIELDS = ("AliasArn", "Description", "FunctionVersion", "Name", "RevisionId", "RoutingConfig")


def _package(release: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _SOURCE.format(release=release))
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _create_with_role_retry(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assumed" not in msg:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _settle(lam, name: str, field: str, want: str) -> dict:
    deadline = time.monotonic() + 180
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get(field) == want:
            return cfg
        if cfg.get(field) == "Failed":
            raise AssertionError(f"{field} became Failed: {cfg.get('StateReason') or cfg.get('LastUpdateStatusReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{field} never reached {want!r}; last {cfg.get(field)!r}")
        time.sleep(2)


def _listed(lam, fn: str) -> dict[str, dict]:
    """Every alias ListAliases returns, one item per page so the marker is followed."""
    pages = lam.get_paginator("list_aliases").paginate(FunctionName=fn, PaginationConfig={"PageSize": 1})
    return {a["Name"]: a for page in pages for a in page["Aliases"]}


def _view(alias: dict) -> dict:
    return {f: alias.get(f) for f in _FIELDS}


def _agree(lam, fn: str, names: tuple[str, ...]) -> dict[str, dict]:
    """Poll until each named ListAliases item equals its GetAlias view field by field."""
    deadline = time.monotonic() + 60
    while True:
        singles = {n: _view(lam.get_alias(FunctionName=fn, Name=n)) for n in names}
        items = {n: _view(a) for n, a in _listed(lam, fn).items()}
        if all(items.get(n) == singles[n] for n in names):
            return singles
        if time.monotonic() > deadline:
            raise AssertionError(f"ListAliases items {items!r} never matched GetAlias {singles!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Each ListAliases item equals the GetAlias view of the same alias on every field, weighted and
    plain alike, and still does after UpdateAlias changes the routing; the plain alias serves its version.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-aliasview-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-aliasview-fn-")
    ctx.on_cleanup(lambda f=fn: _reap_log_group(logs, f"/aws/lambda/{f}"))
    created = _create_with_role_retry(
        lam, FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _package("blue")}, Timeout=15, Tags=_TAG,
    )
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f), "ResourceNotFoundException"))
    _settle(lam, fn, "State", "Active")
    blue = lam.publish_version(FunctionName=fn)["Version"]
    lam.update_function_code(FunctionName=fn, ZipFile=_package("green"))
    _settle(lam, fn, "LastUpdateStatus", "Successful")
    green = lam.publish_version(FunctionName=fn)["Version"]
    assert blue != green, f"two different packages published as the same version {blue!r}"

    lam.create_alias(FunctionName=fn, Name="steady", FunctionVersion=blue, Description="sim2real steady")
    lam.create_alias(
        FunctionName=fn, Name="trial", FunctionVersion=green, Description="sim2real trial",
        RoutingConfig={"AdditionalVersionWeights": {blue: 0.25}},
    )
    views = _agree(lam, fn, ("steady", "trial"))
    base_arn = created["FunctionArn"]
    for name, version in (("steady", blue), ("trial", green)):
        assert views[name]["AliasArn"] == f"{base_arn}:{name}", f"alias {name} has an ARN not under the function"
        assert views[name]["FunctionVersion"] == version, (
            f"alias {name} points at {views[name]['FunctionVersion']!r}, expected {version!r}"
        )
    assert views["trial"]["RoutingConfig"] == {"AdditionalVersionWeights": {blue: 0.25}}, (
        f"trial routing reads back as {views['trial']['RoutingConfig']!r}"
    )

    updated = lam.update_alias(
        FunctionName=fn, Name="trial", Description="sim2real trial widened",
        RoutingConfig={"AdditionalVersionWeights": {blue: 0.5}},
    )
    assert updated["RevisionId"] != views["trial"]["RevisionId"], "UpdateAlias left the alias RevisionId unchanged"
    after = _agree(lam, fn, ("steady", "trial"))
    assert after["trial"]["RoutingConfig"] == {"AdditionalVersionWeights": {blue: 0.5}}, (
        f"after UpdateAlias the routing reads {after['trial']['RoutingConfig']!r}"
    )
    assert after["trial"]["Description"] == "sim2real trial widened", f"description is {after['trial']['Description']!r}"
    assert after["steady"] == views["steady"], "updating one alias changed the other alias's view"

    resp = lam.invoke(FunctionName=fn, Qualifier="steady", Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert body == {"release": "blue"}, f"the steady alias served {body!r}, expected the blue release"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
