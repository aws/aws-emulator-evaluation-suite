"""function-size-counts-utf8-bytes-not-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-size-counts-utf8-bytes-not-characters-rejected"
GROUP = "functions"
SERVICES = ["cloudfront"]

_QUOTA_BYTES = 10240
_PREFIX = "function handler(event) { return event.request; }\n// "


def _with_comment(char: str, total_chars: int) -> bytes:
    """UTF-8 handler whose trailing comment repeats ``char`` up to ``total_chars`` characters."""
    count = total_chars - len(_PREFIX) - 1
    assert count > 0, f"{total_chars} characters leave no room for the comment"
    return (_PREFIX + char * count + "\n").encode("utf-8")


def _refused(fn):
    """(status, code, message) of the refusal ``fn`` meets; an accepted call raises."""
    try:
        out = fn()
    except ClientError as exc:
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", ""),
        )
    raise AssertionError(f"the call was accepted, expected a refusal; it returned {out!r}")


def _drop(cf, name: str) -> None:
    """Delete function ``name``; NoSuchFunctionExists is the one code that means gone."""
    try:
        etag = cf.describe_function(Name=name)["ETag"]
        cf.delete_function(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """The 10 KB function quota counts UTF-8 bytes: 6000 characters of two-byte text (over 10240
    bytes) are refused, while 6000 ASCII characters and a 10240-byte mix of both are accepted.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cloudfront-limits.html
    """
    cf = ctx.client("cloudfront")
    config = {"Comment": "sim2real utf-8 size", "Runtime": "cloudfront-js-2.0"}

    ascii_name = ctx.unique_name("sim2real-fnascii-")
    ascii_code = _with_comment("a", 6000)
    assert len(ascii_code) == 6000, f"the ASCII code is {len(ascii_code)} bytes, expected 6000"
    cf.create_function(Name=ascii_name, FunctionConfig=config, FunctionCode=ascii_code)
    ctx.on_cleanup(lambda n=ascii_name: _drop(cf, n))
    stored_ascii = cf.get_function(Name=ascii_name, Stage="DEVELOPMENT")["FunctionCode"].read()
    assert stored_ascii == ascii_code, f"stored ASCII code is {len(stored_ascii)} bytes, not 6000"

    # The same 6000 characters with a two-byte character in the comment come to more than 10240 bytes.
    wide_name = ctx.unique_name("sim2real-fnwide-")
    wide_code = _with_comment("é", 6000)
    wide_chars = len(wide_code.decode("utf-8"))
    assert wide_chars == 6000 and len(wide_code) > _QUOTA_BYTES, (
        f"the two-byte code is {wide_chars} characters and {len(wide_code)} bytes"
    )
    ctx.on_cleanup(lambda n=wide_name: _drop(cf, n))
    got = _refused(lambda: cf.create_function(
        Name=wide_name, FunctionConfig=config, FunctionCode=wide_code))
    want = (413, "FunctionSizeLimitExceeded", "")
    assert got == want, (
        f"{wide_chars} characters in {len(wide_code)} bytes gave {got!r}, expected {want!r}"
    )
    gone = _refused(lambda: cf.describe_function(Name=wide_name))
    want_gone = (404, "NoSuchFunctionExists", "The specified function does not exist.")
    assert gone == want_gone, f"describing the refused function gave {gone!r}, expected {want_gone!r}"

    # A mix of two-byte and ASCII characters that lands on exactly 10240 bytes is accepted as sent.
    mix_name = ctx.unique_name("sim2real-fnmix-")
    head = (_PREFIX + "é" * 2000).encode("utf-8")
    mix_code = head + b"b" * (_QUOTA_BYTES - len(head) - 1) + b"\n"
    assert len(mix_code) == _QUOTA_BYTES, f"the mixed code is {len(mix_code)} bytes"
    cf.create_function(Name=mix_name, FunctionConfig=config, FunctionCode=mix_code)
    ctx.on_cleanup(lambda n=mix_name: _drop(cf, n))
    stored_mix = cf.get_function(Name=mix_name, Stage="DEVELOPMENT")["FunctionCode"].read()
    assert stored_mix == mix_code, (
        f"stored mixed code is {len(stored_mix)} bytes and differs from the {len(mix_code)} sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
