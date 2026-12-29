"""search-users-by-unknown-user-id-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-users-by-unknown-user-id-rejected"
GROUP = "validation"
SERVICES = ["rekognition"]


def _guard(fn, *gone_codes: str):
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return call


def _refused(fn) -> tuple[str, str]:
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected SearchUsers to be refused, it returned {got!r}")


def _create_user_when_visible(rek, collection: str, user: str) -> None:
    """CreateUser on a new collection may answer ResourceNotFoundException briefly."""
    for attempt in range(8):
        try:
            rek.create_user(CollectionId=collection, UserId=user)
            return
        except rek.exceptions.ResourceNotFoundException:
            if attempt == 7:
                raise
            time.sleep(min(2.0, 0.5 * (attempt + 1)))


def _search_owned(rek, collection: str, user: str) -> dict:
    """SearchUsers by a just-created user, allowing it a few bounded attempts to become visible."""
    for attempt in range(8):
        try:
            return rek.search_users(CollectionId=collection, UserId=user)
        except rek.exceptions.InvalidParameterException:
            if attempt == 7:
                raise
            time.sleep(min(2.0, 0.5 * (attempt + 1)))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """SearchUsers by a UserId the collection never held, or by one it deleted, is refused with
    InvalidParameterException; the same search by an owned user's id answers with no matches.
    """
    rek = ctx.client("rekognition")
    collection = ctx.unique_name("sim2real-rek-susers-")
    rek.create_collection(CollectionId=collection, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_guard(lambda c=collection: rek.delete_collection(CollectionId=c),
                          "ResourceNotFoundException"))

    owned = "owned-user"
    # The user lives inside the collection, whose teardown above removes it.
    _create_user_when_visible(rek, collection, owned)

    answer = _search_owned(rek, collection, owned)
    assert answer["SearchedUser"] == {"UserId": owned}, (
        f"SearchUsers echoed SearchedUser {answer['SearchedUser']!r}, expected {owned!r}"
    )
    assert answer["UserMatches"] == [], (
        f"a user with no faces in an otherwise empty collection matched {answer['UserMatches']!r}"
    )

    refusal = ("InvalidParameterException", "Request has invalid parameters")
    got = _refused(lambda: rek.search_users(CollectionId=collection, UserId="never-created"))
    assert got == refusal, f"SearchUsers by a UserId never created answered {got!r}"

    rek.delete_user(CollectionId=collection, UserId=owned)
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    stop = time.monotonic() + budget
    while True:
        try:
            still = rek.search_users(CollectionId=collection, UserId=owned)
        except ClientError as exc:
            after = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            break
        if time.monotonic() > stop:
            raise AssertionError(f"SearchUsers still answers for a deleted user: {still!r}")
        time.sleep(2)
    assert after == refusal, f"SearchUsers by a deleted user's id answered {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
