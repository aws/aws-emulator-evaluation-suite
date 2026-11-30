"""layer-version-list-item-agrees-with-get-and-serves-function."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-version-list-item-agrees-with-get-and-serves-function"
GROUP = "layers"
SERVICES = ["lambda"]

_SHARED = (
    "Description",
    "LayerVersionArn",
    "Version",
    "CreatedDate",
    "CompatibleRuntimes",
    "CompatibleArchitectures",
    "LicenseInfo",
)
_ROLE_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, text in files.items():
            zf.writestr(path, text)
    return buf.getvalue()


def _quiet_if_gone(undo, *codes: str):
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _clear_log_group(logs, group: str, limit_s: float = 150.0) -> None:
    """Delete ``group`` until three consecutive reads miss it; raise if it keeps coming back."""
    stop = time.monotonic() + limit_s
    misses = 0
    while misses < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in listed):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"{group} was still being recreated after {limit_s}s")
            time.sleep(5)


def _listed_versions(lam, layer: str) -> dict:
    pages = lam.get_paginator("list_layer_versions").paginate(LayerName=layer)
    return {v["Version"]: v for page in pages for v in page["LayerVersions"]}


@tags("axis:happy-path", "cap:c3", "concern:representation", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Each ListLayerVersions item equals GetLayerVersion on the members both return, for two
    versions with different metadata, and a function built on the newer one imports its code.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    layer = ctx.unique_name("sim2real-lyrcmp-")

    specs = [
        {"Description": "helpers revision one", "LicenseInfo": "MIT",
         "CompatibleRuntimes": ["python3.12", "python3.13"],
         "CompatibleArchitectures": ["x86_64"], "token": "alpha"},
        {"Description": "helpers revision two", "LicenseInfo": "Apache-2.0",
         "CompatibleRuntimes": ["python3.13"],
         "CompatibleArchitectures": ["x86_64", "arm64"], "token": "bravo"},
    ]
    published = []
    for spec in specs:
        out = lam.publish_layer_version(
            LayerName=layer,
            Description=spec["Description"],
            LicenseInfo=spec["LicenseInfo"],
            CompatibleRuntimes=spec["CompatibleRuntimes"],
            CompatibleArchitectures=spec["CompatibleArchitectures"],
            Content={"ZipFile": _zip({"python/shared_helpers.py": f"TOKEN = {spec['token']!r}\n"})},
        )
        ctx.on_cleanup(_quiet_if_gone(
            lambda n=out["Version"]: lam.delete_layer_version(LayerName=layer, VersionNumber=n),
            "ResourceNotFoundException",
        ))
        published.append(out)
    assert [p["Version"] for p in published] == [1, 2], (
        f"a new layer published versions {[p['Version'] for p in published]!r}, expected [1, 2]"
    )

    listed = _listed_versions(lam, layer)
    sizes = {}
    assert sorted(listed) == [1, 2], f"ListLayerVersions returned versions {sorted(listed)!r}"
    for spec, pub in zip(specs, published):
        got = lam.get_layer_version(LayerName=layer, VersionNumber=pub["Version"])
        item = listed[pub["Version"]]
        for member in _SHARED:
            assert member in item and member in got, (
                f"version {pub['Version']}: {member} missing from "
                f"{'the list item' if member not in item else 'GetLayerVersion'}"
            )
            assert item[member] == got[member], (
                f"version {pub['Version']} {member}: list {item[member]!r} vs get {got[member]!r}"
            )
        for member in ("Description", "LicenseInfo"):
            assert got[member] == spec[member], (
                f"version {pub['Version']} {member} reads {got[member]!r}, published {spec[member]!r}"
            )
        for member in ("CompatibleRuntimes", "CompatibleArchitectures"):
            assert sorted(got[member]) == sorted(spec[member]), (
                f"version {pub['Version']} {member} reads {got[member]!r}, published {spec[member]!r}"
            )
        sizes[pub["Version"]] = got["Content"]["CodeSize"]
        assert got["LayerVersionArn"] == f"{got['LayerArn']}:{pub['Version']}", (
            f"LayerVersionArn does not qualify LayerArn with version {pub['Version']}"
        )

    role_name = ctx.unique_name("sim2real-lyrcmp-r-")
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_ROLE_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_quiet_if_gone(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_EXEC_POLICY)
    ctx.on_cleanup(_quiet_if_gone(
        lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=_EXEC_POLICY),
        "NoSuchEntity",
    ))

    fn = ctx.unique_name("sim2real-lyrcmp-f-")
    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{fn}"))
    handler = "import shared_helpers\n\ndef go(event, context):\n    return shared_helpers.TOKEN\n"
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="main.go",
                Code={"ZipFile": _zip({"main.py": handler})},
                Layers=[published[1]["LayerVersionArn"]], Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError("the new execution role never became assumable")
    ctx.on_cleanup(_quiet_if_gone(lambda: lam.delete_function(FunctionName=fn),
                                  "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    attached = lam.get_function_configuration(FunctionName=fn)["Layers"]
    assert [a["Arn"] for a in attached] == [published[1]["LayerVersionArn"]], (
        f"function lists {len(attached)} layer(s), not exactly the published version 2"
    )
    assert attached[0]["CodeSize"] == sizes[2], (
        f"function reports layer CodeSize {attached[0]['CodeSize']!r}, "
        f"GetLayerVersion reported {sizes[2]!r}"
    )
    result = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = result["Payload"].read()
    assert "FunctionError" not in result, f"the layer import failed: {body[:300]!r}"
    assert json.loads(body) == "bravo", f"the function read {body!r} from the layer, expected 'bravo'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
