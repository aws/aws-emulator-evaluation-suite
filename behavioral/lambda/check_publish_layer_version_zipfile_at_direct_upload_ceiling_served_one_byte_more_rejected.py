"""publish-layer-version-zipfile-at-direct-upload-ceiling-served-one-byte-more-rejected."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-layer-version-zipfile-at-direct-upload-ceiling-served-one-byte-more-rejected"
GROUP = "code_package_size"
SERVICES = ["lambda"]

_CEILING = 50 * 1024 * 1024  # the documented 50 MB direct-upload limit, in bytes
_ENTRY_TIME = (2024, 1, 1, 0, 0, 0)
_SOURCE = (
    "import hashlib\n"
    "def handler(event, context):\n"
    "    with open('/opt/filler.bin', 'rb') as fh:\n"
    "        blob = fh.read()\n"
    "    return {'filler_bytes': len(blob), 'filler_sha256': hashlib.sha256(blob).hexdigest()}\n"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_UNASSUMABLE = "The role defined for the function cannot be assumed by Lambda."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _archive(filler: int) -> bytes:
    """A stored (uncompressed) layer zip holding ``filler`` zero bytes, fixed timestamps."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr(zipfile.ZipInfo("filler.bin", _ENTRY_TIME), b"\0" * filler)
    return buf.getvalue()


def _function_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _archive_of_size(total: int) -> tuple[bytes, int]:
    """A zip exactly ``total`` bytes long and the filler length inside it."""
    filler = total - len(_archive(0))
    blob = _archive(filler)
    assert len(blob) == total, f"built a {len(blob)}-byte zip, wanted exactly {total}"
    return blob, filler


def _sha_b64(blob: bytes) -> str:
    return base64.b64encode(hashlib.sha256(blob).digest()).decode()


def _refusal(fn) -> tuple[int, str, str]:
    """(status, code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"],
                err.get("Message", ""))
    raise AssertionError(f"expected a refusal, but the call succeeded: {str(result)[:300]!r}")


def _make_role(ctx, iam) -> str:
    """An execution role with no permissions: the handler only returns a value, and without
    CloudWatch Logs access the function never creates a log group that outlives it."""
    name = ctx.unique_name("sim2real-layceil-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create(lam, **kwargs):
    """CreateFunction, retried only while the freshly made role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err.get("Message") != _UNASSUMABLE:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # IAM propagation exposes no condition to poll
    raise AssertionError("unreachable")


def _until_active(lam, name: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf["State"] == "Active" and conf.get("LastUpdateStatus") == "Successful":
            return conf
        assert conf["State"] != "Failed", f"function reached Failed: {conf.get('StateReason')!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"function still {conf['State']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _layer_versions(lam, layer: str) -> list[int]:
    pages = lam.get_paginator("list_layer_versions").paginate(LayerName=layer)
    return sorted(v["Version"] for page in pages for v in page["LayerVersions"])


def _delete_layer_versions(lam, layer: str) -> None:
    for version in _layer_versions(lam, layer):
        _teardown(lambda v=version: lam.delete_layer_version(LayerName=layer, VersionNumber=v),
                  "ResourceNotFoundException")()


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """PublishLayerVersion refuses a ZipFile one byte over 50 MB with 413 and mints no version, while
    exactly 50 MB (52428800 bytes) publishes with its size and hash and serves its files under /opt.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    over, _ = _archive_of_size(_CEILING + 1)
    exact, filler = _archive_of_size(_CEILING)
    role_arn = _make_role(ctx, iam)

    layer = ctx.unique_name("sim2real-layceil-")
    ctx.on_cleanup(lambda: _delete_layer_versions(lam, layer))
    got = _refusal(lambda: lam.publish_layer_version(
        LayerName=layer, Content={"ZipFile": over}, CompatibleRuntimes=["python3.12"]))
    want = (413, "RequestEntityTooLargeException",
            f"Zipped size must be smaller than {_CEILING} bytes")
    assert got == want, f"a {_CEILING + 1}-byte layer ZipFile answered {got!r}, expected {want!r}"
    assert _layer_versions(lam, layer) == [], (
        f"the refused publish left versions {_layer_versions(lam, layer)!r} of the layer"
    )

    published = lam.publish_layer_version(
        LayerName=layer, Content={"ZipFile": exact}, CompatibleRuntimes=["python3.12"])
    content = published["Content"]
    assert (published["Version"], content["CodeSize"], content["CodeSha256"]) == (
        1, len(exact), _sha_b64(exact)), (
        f"the publish reported version {published['Version']!r} with "
        f"({content['CodeSize']!r}, {content['CodeSha256']!r}), "
        f"expected version 1 with ({len(exact)}, {_sha_b64(exact)!r})"
    )
    read = lam.get_layer_version(LayerName=layer, VersionNumber=1)["Content"]
    assert (read["CodeSize"], read["CodeSha256"]) == (len(exact), _sha_b64(exact)), (
        f"GetLayerVersion holds ({read['CodeSize']!r}, {read['CodeSha256']!r}), "
        f"expected ({len(exact)}, {_sha_b64(exact)!r})"
    )

    fn = ctx.unique_name("sim2real-layceil-fn-")
    _create(lam, FunctionName=fn, Runtime="python3.12", Handler="app.handler", Role=role_arn,
            Code={"ZipFile": _function_zip()}, Layers=[published["LayerVersionArn"]],
            Timeout=30, MemorySize=256, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    left = ctx.time_left()
    left = 900.0 if left is None else left
    _until_active(lam, fn, max(30.0, min(180.0, left * 0.5)))

    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"the handler failed: {body!r}"
    expected = {"filler_bytes": filler,
                "filler_sha256": hashlib.sha256(b"\0" * filler).hexdigest()}
    assert body == expected, f"the function read {body!r} from the layer, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
