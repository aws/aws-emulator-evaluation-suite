"""image-typed-parameter-is-an-image-reference-until-it-is-deleted."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "image-typed-parameter-is-an-image-reference-until-it-is-deleted"
GROUP = "image-references"
SERVICES = ["ec2", "ssm"]

_LATEST_AL2023 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _gone(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _parameter_refs(ec2, image_id: str) -> list:
    """Every ssm:Parameter reference EC2 reports for one image, across pages."""
    refs: list = []
    kwargs = {"ImageIds": [image_id], "ResourceTypes": [{"ResourceType": "ssm:Parameter"}]}
    while True:
        page = ec2.describe_image_references(**kwargs)
        refs.extend(page["ImageReferences"])
        token = page.get("NextToken")
        if not token:
            return refs
        kwargs["NextToken"] = token


def _until(read, done, what: str, budget_s: float = 180.0):
    """Poll ``read()`` until ``done(value)`` holds; raise naming ``what`` when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _arn_of(ssm, name: str):
    """The parameter's ARN once Parameter Store serves it, else None."""
    try:
        return ssm.get_parameter(Name=name)["Parameter"]["ARN"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ParameterNotFound":
            return None
        raise


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A parameter of data type aws:ec2:image holding an AMI id is reported by EC2 as an ssm:Parameter
    reference to that image, a text parameter with the same value is not, and deleting the typed
    parameter removes the reference.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-ami-references.html
    """
    ssm = ctx.client("ssm")
    ec2 = ctx.client("ec2")
    image_id = ssm.get_parameter(Name=_LATEST_AL2023)["Parameter"]["Value"]
    base = "/" + ctx.unique_name("sim2real-xsvc-amiref-")
    typed, plain = f"{base}/typed", f"{base}/plain"
    tag = [{"Key": "sim2real", "Value": CHECK}]

    ssm.put_parameter(Name=typed, Value=image_id, Type="String", DataType="aws:ec2:image", Tags=tag)
    ctx.on_cleanup(_gone(lambda: ssm.delete_parameter(Name=typed), "ParameterNotFound"))
    ssm.put_parameter(Name=plain, Value=image_id, Type="String", DataType="text", Tags=tag)
    ctx.on_cleanup(_gone(lambda: ssm.delete_parameter(Name=plain), "ParameterNotFound"))

    # An aws:ec2:image value is validated after PutParameter returns; the read waits for it.
    typed_arn = _until(lambda: _arn_of(ssm, typed), bool, "the image-typed parameter becoming readable")
    plain_arn = _arn_of(ssm, plain)
    assert plain_arn, "the text parameter was not readable right after it was written"

    refs = _until(lambda: _parameter_refs(ec2, image_id),
                  lambda rs: any(r.get("Arn") == typed_arn for r in rs),
                  "EC2 reporting the image-typed parameter as a reference")
    mine = [r for r in refs if r.get("Arn") in (typed_arn, plain_arn)]
    assert mine == [{"ImageId": image_id, "ResourceType": "ssm:Parameter", "Arn": typed_arn}], (
        f"expected only the image-typed parameter as a reference to the image, got "
        f"{[(r.get('ResourceType'), r.get('Arn') == typed_arn) for r in mine]!r}")

    ssm.delete_parameter(Name=typed)
    after = _until(lambda: _parameter_refs(ec2, image_id),
                   lambda rs: all(r.get("Arn") != typed_arn for r in rs),
                   "the reference disappearing after the parameter was deleted")
    assert all(r.get("Arn") != plain_arn for r in after), (
        "the text parameter became an image reference once the typed one was deleted")
    assert _arn_of(ssm, typed) is None, "the deleted image-typed parameter is still readable"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
