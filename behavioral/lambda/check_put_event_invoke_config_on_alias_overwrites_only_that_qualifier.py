"""put-event-invoke-config-on-alias-overwrites-only-that-qualifier."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-event-invoke-config-on-alias-overwrites-only-that-qualifier"
GROUP = "async-invoke-config"
SERVICES = ["lambda"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_HANDLER_SRC = "def handler(event, context):\n    return {'ok': True}\n"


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
        zf.writestr("app.py", _HANDLER_SRC)
    return buf.getvalue()


def _make_function(lam, name: str, role_arn: str) -> str:
    """Create the function, retrying only while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            resp = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip_bytes()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            return resp["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            assumable = not (
                err["Code"] == "InvalidParameterValueException"
                and "cannot be assumed by Lambda" in err.get("Message", "")
            )
            if assumable or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("create_function never returned")


def _wait_active(lam, name: str) -> None:
    deadline = time.monotonic() + 120
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get("State") == "Active":
            return
        assert cfg.get("State") != "Failed", f"function went to Failed: {cfg.get('StateReason')!r}"
        assert time.monotonic() < deadline, f"function still {cfg.get('State')!r} after 120 s"
        time.sleep(2)


def _listed_configs(lam, name: str) -> dict:
    """Every async-invoke config of the function, keyed by its FunctionArn."""
    out: dict = {}
    kwargs = {"FunctionName": name}
    while True:
        page = lam.list_function_event_invoke_configs(**kwargs)
        for item in page["FunctionEventInvokeConfigs"]:
            out[item["FunctionArn"]] = item
        marker = page.get("NextMarker")
        if not marker:
            return out
        kwargs["Marker"] = marker


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Put on an alias replaces that alias's whole async config, dropping the event age it omits,
    while the version's and the unqualified function's configs keep their own values; an Update
    afterwards merges instead.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    fn = ctx.unique_name("sim2real-eic-scope-")
    role_name = ctx.unique_name("sim2real-eic-scope-role-")

    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn_arn = _make_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _wait_active(lam, fn)

    version = lam.publish_version(FunctionName=fn)["Version"]
    lam.create_alias(FunctionName=fn, Name="live", FunctionVersion=version)

    lam.put_function_event_invoke_config(
        FunctionName=fn, MaximumRetryAttempts=0, MaximumEventAgeInSeconds=600)
    lam.put_function_event_invoke_config(
        FunctionName=fn, Qualifier=version, MaximumRetryAttempts=1, MaximumEventAgeInSeconds=900)
    lam.put_function_event_invoke_config(
        FunctionName=fn, Qualifier="live", MaximumRetryAttempts=2, MaximumEventAgeInSeconds=300)

    # The second Put on the alias names only the retry count.
    lam.put_function_event_invoke_config(FunctionName=fn, Qualifier="live", MaximumRetryAttempts=0)

    alias_cfg = lam.get_function_event_invoke_config(FunctionName=fn, Qualifier="live")
    assert alias_cfg["MaximumRetryAttempts"] == 0, (
        f"alias retry count after the overwrite is {alias_cfg['MaximumRetryAttempts']!r}, expected 0"
    )
    assert "MaximumEventAgeInSeconds" not in alias_cfg, (
        f"the overwrite omitted the event age but it is still "
        f"{alias_cfg.get('MaximumEventAgeInSeconds')!r}"
    )
    assert alias_cfg["FunctionArn"] == f"{fn_arn}:live", (
        f"alias config names {alias_cfg['FunctionArn'][-12:]!r}, expected the ':live' qualifier"
    )

    version_cfg = lam.get_function_event_invoke_config(FunctionName=fn, Qualifier=version)
    assert (version_cfg["MaximumRetryAttempts"], version_cfg.get("MaximumEventAgeInSeconds")) == (
        1, 900), (
        f"the version's config changed to retries={version_cfg['MaximumRetryAttempts']!r} "
        f"age={version_cfg.get('MaximumEventAgeInSeconds')!r}, expected 1 and 900"
    )
    latest_cfg = lam.get_function_event_invoke_config(FunctionName=fn)
    assert (latest_cfg["MaximumRetryAttempts"], latest_cfg.get("MaximumEventAgeInSeconds")) == (
        0, 600), (
        f"the unqualified config changed to retries={latest_cfg['MaximumRetryAttempts']!r} "
        f"age={latest_cfg.get('MaximumEventAgeInSeconds')!r}, expected 0 and 600"
    )

    listed = _listed_configs(lam, fn)
    expected_arns = {f"{fn_arn}:$LATEST", f"{fn_arn}:{version}", f"{fn_arn}:live"}
    assert set(listed) == expected_arns, (
        f"listed {len(listed)} configs with qualifiers "
        f"{sorted(a.rsplit(':', 1)[-1] for a in listed)!r}, expected $LATEST, {version}, live"
    )
    listed_alias = listed[f"{fn_arn}:live"]
    assert "MaximumEventAgeInSeconds" not in listed_alias, (
        f"the listed alias config still carries event age "
        f"{listed_alias.get('MaximumEventAgeInSeconds')!r}"
    )

    lam.update_function_event_invoke_config(
        FunctionName=fn, Qualifier="live", MaximumEventAgeInSeconds=120)
    merged = lam.get_function_event_invoke_config(FunctionName=fn, Qualifier="live")
    assert (merged["MaximumRetryAttempts"], merged.get("MaximumEventAgeInSeconds")) == (0, 120), (
        f"after an Update naming only the event age the alias reads retries="
        f"{merged['MaximumRetryAttempts']!r} age={merged.get('MaximumEventAgeInSeconds')!r}, "
        f"expected 0 and 120"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
