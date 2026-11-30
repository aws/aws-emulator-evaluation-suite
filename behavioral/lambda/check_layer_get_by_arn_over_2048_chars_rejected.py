"""layer-get-by-arn-over-2048-chars-rejected."""

from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-get-by-arn-over-2048-chars-rejected"
GROUP = "layers"
SERVICES = ["lambda"]


def _layer_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("python/arn_len_probe.py", "VALUE = 2048\n")
    return buf.getvalue()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {outcome!r}")


def _padded_version_arn(layer_arn: str, total: int) -> str:
    """A version ARN of exactly ``total`` characters naming a longer layer in the same namespace."""
    tail = ":1"
    pad = total - len(layer_arn) - len(tail)
    assert pad > 0, f"cannot pad {len(layer_arn)} characters to {total}"
    return layer_arn + "z" * pad + tail


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetLayerVersionByArn takes a well-formed 2048-character ARN past its length constraint to
    the layer-ARN check, and refuses a 2049-character one with a length validation error instead.
    """
    lam = ctx.client("lambda")
    layer = ctx.unique_name("sim2real-arnlen-")
    published = lam.publish_layer_version(LayerName=layer, Content={"ZipFile": _layer_zip()})
    version = published["Version"]
    ctx.on_cleanup(lambda: lam.delete_layer_version(LayerName=layer, VersionNumber=version))

    real = lam.get_layer_version_by_arn(Arn=published["LayerVersionArn"])
    assert (real["LayerArn"], real["Version"]) == (published["LayerArn"], version), (
        f"the published ARN resolved to {real['LayerArn']!r} version {real['Version']!r}"
    )

    at_limit = _padded_version_arn(published["LayerArn"], 2048)
    over_limit = _padded_version_arn(published["LayerArn"], 2049)

    got_at = _refusal(lambda: lam.get_layer_version_by_arn(Arn=at_limit))
    expected_at = ("InvalidParameterValueException", f"Invalid layer version {at_limit}")
    assert got_at == expected_at, (
        f"a 2048-character ARN naming an over-long layer was answered {got_at!r}, "
        f"expected {expected_at!r}"
    )

    got_over = _refusal(lambda: lam.get_layer_version_by_arn(Arn=over_limit))
    expected_over = (
        "ValidationException",
        f"1 validation error detected: Value '{over_limit}' at 'arn' failed to satisfy "
        "constraint: Member must have length less than or equal to 2048",
    )
    assert got_over == expected_over, (
        f"a 2049-character ARN was answered {got_over!r}, expected {expected_over!r}"
    )

    again = lam.get_layer_version_by_arn(Arn=published["LayerVersionArn"])
    assert again["Version"] == version, f"the real layer version now reads {again['Version']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
