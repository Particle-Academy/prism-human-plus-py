"""What reaches the application when its own HTTP client fails."""

from __future__ import annotations

import asyncio
import json
import traceback
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import replace
from typing import Any

import pytest

from prism_human_plus import (
    HumanPlusError,
    LegacyMcpClient,
    Participant,
    RelayResponse,
    RelayStream,
    SsePostRelayTransport,
    SurfaceAttachment,
    SurfaceInvitation,
    ToolRefused,
)

TOKEN = "secret-relay-token-0123456789"
FRAME = {"jsonrpc": "2.0", "id": 7, "method": "tools/call"}
ANSWER = 'data: {"jsonrpc":"2.0","id":7,"result":{"ok":true}}\n\n'
ATTACHMENT = SurfaceAttachment(
    "surface_x",
    "session:one",
    SurfaceInvitation(
        relay_base_url="https://8.8.8.8",
        session_id="demo_001",
        token=TOKEN,
        surface_id="sheet:budget",
        application="Budget",
    ),
    Participant("agent:one", "Agent", "#7c3aed"),
    "py_client",
)

#: The same with a line break inside the token.
BROKEN = replace(ATTACHMENT, invitation=replace(ATTACHMENT.invitation, token=f"x\n{TOKEN}"))


class ClientError(Exception):
    """The shape of a real client's error: the address in its text and on it."""

    def __init__(self, url: str) -> None:
        super().__init__(f"connect failed for {url}")
        self.request = url


def reading(chunks: list[str], failure: BaseException | None = None) -> Iterator[str]:
    yield from chunks
    if failure is not None:
        raise failure


class Http:
    def __init__(
        self,
        post: Callable[[str], BaseException] | None = None,
        stream: Callable[[str], BaseException] | None = None,
        chunks: Callable[[str], Iterable[str]] = lambda _url: [ANSWER],
        status: int = 200,
    ) -> None:
        self._post, self._stream, self._chunks, self._status = post, stream, chunks, status

    def post(self, url: str, headers: Mapping[str, str], body: str) -> RelayResponse:
        if self._post is not None:
            raise self._post(url)
        return RelayResponse(200)

    def stream(self, url: str, headers: Mapping[str, str]) -> RelayStream:
        if self._stream is not None:
            raise self._stream(url)
        return RelayStream(self._status, self._chunks(url))


def relay(http: Http, **options: Any) -> SsePostRelayTransport:
    return SsePostRelayTransport(http, ["8.8.8.8"], egress_proxy="http://proxy:3128", **options)


def exchange(http: Http) -> Any:
    return relay(http).exchange(ATTACHMENT, FRAME)


@pytest.mark.parametrize(
    "action",
    [
        pytest.param(lambda: exchange(Http(post=ClientError)), id="the post of a call"),
        pytest.param(
            lambda: relay(Http(post=ClientError)).notify(ATTACHMENT, FRAME), id="a notification"
        ),
        pytest.param(lambda: relay(Http(post=ClientError)).detach(ATTACHMENT), id="a detach"),
        pytest.param(lambda: exchange(Http(stream=ClientError)), id="opening the stream"),
        pytest.param(
            lambda: exchange(Http(chunks=lambda url: reading([], ClientError(url)))),
            id="reading the stream, before the first chunk",
        ),
        pytest.param(
            lambda: exchange(Http(chunks=lambda url: reading([": hi\n\n"], ClientError(url)))),
            id="reading the stream, after a chunk",
        ),
        pytest.param(
            lambda: exchange(Http(post=lambda url: ToolRefused(f"refused {url}"))),
            id="a client that raises an error of this package",
        ),
    ],
)
def test_an_error_of_the_client_arrives_as_one_fixed_text_and_nothing_else(
    action: Callable[[], Any],
) -> None:
    with pytest.raises(HumanPlusError) as failure:
        action()

    error = failure.value
    assert type(error) is HumanPlusError
    assert str(error) == "Fancy relay request failed."
    assert error.__cause__ is None
    assert error.__context__ is None
    assert TOKEN not in "".join(traceback.format_exception(error))


@pytest.mark.parametrize("cancel", [KeyboardInterrupt, SystemExit, asyncio.CancelledError])
@pytest.mark.parametrize("where", ["post", "stream", "chunks"])
def test_a_cancellation_passes_through(cancel: type[BaseException], where: str) -> None:
    stop = cancel()
    http = {
        "post": Http(post=lambda _url: stop),
        "stream": Http(stream=lambda _url: stop),
        "chunks": Http(chunks=lambda _url: reading([": hi\n\n"], stop)),
    }[where]

    with pytest.raises(cancel) as failure:
        exchange(http)

    assert failure.value is stop


def test_an_error_of_the_relay_itself_is_not_hidden() -> None:
    with pytest.raises(HumanPlusError, match="stream ended before the correlated response"):
        exchange(Http(chunks=lambda _url: reading([": hi\n\n"])))


@pytest.mark.parametrize(
    "words",
    [
        "{SURFACE WORDS",
        "SURFACE WORDS",
        '{"id":7,"result":"SURFACE WORDS',
        pytest.param("[" * 100_000, id="nested too deeply"),
        pytest.param('{"id":7,"result":' + "1" * 5_000 + "}", id="a number too long"),
    ],
)
def test_an_answer_that_is_not_valid_json_arrives_as_a_fixed_text(words: str) -> None:
    with pytest.raises(HumanPlusError) as failure:
        exchange(Http(chunks=lambda _url: [f"data: {words}\n\n"]))

    error = failure.value
    assert type(error) is HumanPlusError
    assert str(error) == "Fancy relay returned an answer that is not valid JSON."
    assert error.__cause__ is None
    assert error.__context__ is None


def test_half_of_a_surrogate_pair_in_a_chunk_is_no_error_of_its_own() -> None:
    chunks = [": \ud800 SURFACE WORDS\n\n", ANSWER]

    assert exchange(Http(chunks=lambda _url: chunks))["result"] == {"ok": True}


class Chunks:
    """A response that is read by iterating over it and closed with ``close``."""

    def __init__(
        self,
        chunks: list[str],
        failure: BaseException | None = None,
        on_close: BaseException | None = None,
    ) -> None:
        self._chunks, self._failure, self._on_close = chunks, failure, on_close
        self.closed = False

    def __iter__(self) -> Iterator[str]:
        return reading(self._chunks, self._failure)

    def close(self) -> None:
        self.closed = True
        if self._on_close is not None:
            raise self._on_close


@pytest.mark.parametrize(
    ("chunks", "status", "error"),
    [
        pytest.param(Chunks([ANSWER, ANSWER]), 200, None, id="an answer"),
        pytest.param(Chunks([": hi\n\n"]), 200, HumanPlusError, id="no answer"),
        pytest.param(Chunks([": hi" * 100_000]), 200, HumanPlusError, id="too many bytes"),
        pytest.param(Chunks(["data: {\n\n"]), 200, HumanPlusError, id="no JSON"),
        pytest.param(Chunks([], ClientError("u")), 200, HumanPlusError, id="a client error"),
        pytest.param(Chunks([], KeyboardInterrupt()), 200, KeyboardInterrupt, id="an interrupt"),
        pytest.param(Chunks([ANSWER]), 401, HumanPlusError, id="a refused stream"),
    ],
)
def test_the_stream_is_closed_after(
    chunks: Chunks, status: int, error: type[BaseException] | None
) -> None:
    http = Http(chunks=lambda _url: chunks, status=status)

    if error is None:
        assert exchange(http)["result"] == {"ok": True}
    else:
        with pytest.raises(error):
            exchange(http)

    assert chunks.closed


def test_a_generator_is_closed_when_the_answer_has_arrived() -> None:
    closed: list[bool] = []

    def chunks(_url: str) -> Iterator[str]:
        try:
            yield ANSWER
            yield ANSWER
        finally:
            closed.append(True)

    held: list[Iterator[str]] = []

    def hold(url: str) -> Iterator[str]:
        held.append(chunks(url))
        return held[0]

    exchange(Http(chunks=hold))

    assert closed == [True]


def test_an_answer_that_has_arrived_is_not_lost_when_closing_fails() -> None:
    chunks = Chunks([ANSWER], on_close=ClientError("u"))

    assert exchange(Http(chunks=lambda _url: chunks))["result"] == {"ok": True}


def package_frames(error: BaseException) -> str:
    """The local variables of this package's frames, as an error reporter stores them."""
    report = traceback.TracebackException(
        type(error), error, error.__traceback__, capture_locals=True
    )
    frames = [frame for frame in report.stack if "prism_human_plus" in frame.filename]
    assert frames
    assert any(frame.locals for frame in frames)
    return "\n".join(f"{frame.name}: {frame.locals}" for frame in frames)


def surface_error() -> Any:
    sent: list[dict[str, Any]] = []

    class Surface(Http):
        def post(self, url: str, headers: Mapping[str, str], body: str) -> RelayResponse:
            sent.append(json.loads(body))
            return RelayResponse(200)

        def stream(self, url: str, headers: Mapping[str, str]) -> RelayStream:
            answer = {"id": sent[-1]["id"], "error": {"code": 1, "message": "No"}}
            return RelayStream(200, [f"data: {json.dumps(answer)}\n\n"])

    return LegacyMcpClient(relay(Surface())).tools(ATTACHMENT)


def with_status(status: int, **options: Any) -> Callable[[], Any]:
    return lambda: relay(Http(status=status), **options).exchange(ATTACHMENT, FRAME)


@pytest.mark.parametrize(
    "action",
    [
        pytest.param(lambda: exchange(Http(post=ClientError)), id="a client error in post"),
        pytest.param(lambda: exchange(Http(stream=ClientError)), id="a client error in stream"),
        pytest.param(
            lambda: relay(Http(post=ClientError)).notify(ATTACHMENT, FRAME), id="a notification"
        ),
        pytest.param(lambda: relay(Http(post=ClientError)).detach(ATTACHMENT), id="a detach"),
        pytest.param(
            lambda: exchange(Http(chunks=lambda _url: ["data: {\n\n"])), id="invalid JSON"
        ),
        pytest.param(
            lambda: exchange(Http(chunks=lambda _url: ['data: {"id":8}\n\n'])), id="a wrong id"
        ),
        pytest.param(with_status(401), id="HTTP 401"),
        pytest.param(with_status(500), id="HTTP 500"),
        pytest.param(with_status(500, auth_mode="bearer"), id="HTTP 500 with a bearer token"),
        pytest.param(
            lambda: relay(Http(post=ClientError), auth_mode="bearer").exchange(ATTACHMENT, FRAME),
            id="a client error with a bearer token",
        ),
        pytest.param(surface_error, id="an error of the surface"),
        pytest.param(
            lambda: relay(Http(), auth_mode="bearer").exchange(BROKEN, FRAME),
            id="a bearer token with a line break",
        ),
    ],
)
def test_no_frame_of_this_package_holds_the_token_when_a_call_fails(
    action: Callable[[], Any],
) -> None:
    with pytest.raises(HumanPlusError) as failure:
        action()

    assert TOKEN not in package_frames(failure.value)
