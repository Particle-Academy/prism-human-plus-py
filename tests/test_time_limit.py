"""The time limit of an exchange. A clock of the test moves only when the client says so."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator, Mapping
from typing import Any

import pytest

import prism_human_plus as human

TIMED_OUT = "Fancy relay timed out before the correlated response arrived."
INVITATION = human.SurfaceInvitation(
    relay_base_url="https://8.8.8.8",
    session_id="demo_001",
    token="a" * 32,
    surface_id="sheet:budget",
    application="Budget",
)
PARTICIPANT = human.Participant("agent:one", "Agent", "#7c3aed")
ATTACHMENT = human.SurfaceAttachment(
    "surface_x", "session:one", INVITATION, PARTICIPANT, "py_client"
)
FRAME = {"jsonrpc": "2.0", "id": 7, "method": "tools/call"}


class Clock:
    now = 1000.0

    def monotonic(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(human, "time", clock, raising=False)
    return clock


class Relay:
    """A relay that works. It queues answers, as the broker does.

    ``slow`` holds the seconds a tool call spends in ``post``, ``stream`` and
    before each unrelated chunk.
    """

    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.slow: dict[str, float] = {}
        self.posts: list[str] = []
        self.streams = 0
        self.closed = 0
        self._queue: list[str] = []

    def _spend(self, where: str) -> None:
        if self.posts[-1] == "tools/call":
            self.clock.now += self.slow.get(where, 0)

    def post(self, url: str, headers: Mapping[str, str], body: str) -> human.RelayResponse:
        message = json.loads(body or "{}")
        self.posts.append(str(message.get("method")))
        self._spend("post")
        results: dict[str, Any] = {
            "initialize": {"protocolVersion": "2025-06-18"},
            "tools/list": {"tools": [{"name": "sheet_read", "inputSchema": {}}]},
            "tools/call": {"content": [{"type": "text", "text": f"answer {len(self.posts)}"}]},
        }
        if "id" in message:
            answer = {"jsonrpc": "2.0", "id": message["id"], "result": results[self.posts[-1]]}
            self._queue.append(f"data: {json.dumps(answer)}\n\n")
        return human.RelayResponse(200)

    def stream(self, url: str, headers: Mapping[str, str]) -> human.RelayStream:
        self.streams += 1
        self._spend("stream")
        return human.RelayStream(200, self._chunks())

    def _chunks(self) -> Iterator[str]:
        try:
            for _ in range(int(self.slow.get("chunks", 0))):
                self._spend("chunk")
                yield ": x\n\n"
            while self._queue:
                self._spend("answer")
                yield self._queue.pop(0)
        finally:
            self.closed += 1


def transport(http: human.RelayHttp, **options: Any) -> human.SsePostRelayTransport:
    return human.SsePostRelayTransport(http, ["8.8.8.8"], egress_proxy="http://proxy:1", **options)


def join(relay: Relay, **options: Any) -> Callable[[], str]:
    manager = human.HumanPlusManager(
        transport(relay, **options),
        human.InMemoryAttachmentStore(),
        human.TrustPolicy.every_tool(),
    )
    attachment = manager.attach("session:one", INVITATION, PARTICIPANT)
    return lambda: manager.call("session:one", attachment.id, "sheet_read")


@pytest.mark.parametrize("options", [{}, {"timeout_seconds": 0}])
def test_without_a_limit_which_is_the_default_an_answer_may_take_a_day(
    clock: Clock, options: dict[str, Any]
) -> None:
    relay = Relay(clock)
    call = join(relay, **options)
    relay.slow = {"post": 86_400, "stream": 86_400, "chunks": 3, "chunk": 86_400}

    assert "answer 4" in call()


def test_with_a_limit_a_call_in_time_gets_its_answer(clock: Clock) -> None:
    relay = Relay(clock)
    call = join(relay, timeout_seconds=30)
    relay.slow = {"post": 10, "stream": 10, "chunks": 3, "chunk": 3}

    assert "answer 4" in call()


@pytest.mark.parametrize(
    ("slow", "streams"),
    [
        pytest.param({"post": 30}, 0, id="a slow post"),
        pytest.param({"stream": 30}, 1, id="a stream that opens slowly"),
        pytest.param({"chunks": 1, "chunk": 30}, 1, id="a stream that was silent"),
        pytest.param({"chunks": 100, "chunk": 5}, 1, id="a stream of other chunks"),
    ],
)
def test_a_call_over_the_limit_ends_and_the_next_one_works(
    clock: Clock, slow: dict[str, float], streams: int
) -> None:
    relay = Relay(clock)
    call = join(relay, timeout_seconds=30)
    call()
    before, closed = relay.streams, relay.closed
    relay.slow = slow

    with pytest.raises(human.HumanPlusError) as failure:
        call()

    assert type(failure.value) is human.HumanPlusError
    assert str(failure.value) == TIMED_OUT
    # A stream is opened for tools/list, and for tools/call only within the limit.
    assert relay.streams - before == 1 + streams
    if "chunk" in slow:
        assert relay.closed - closed == 2

    relay.slow = {}
    # The late answer is still queued. The next call skips it.
    asked = len(relay.posts) + 2
    assert f"answer {asked}" in call()


def test_an_answer_that_arrived_is_returned_also_when_it_is_late(clock: Clock) -> None:
    relay = Relay(clock)
    call = join(relay, timeout_seconds=30)
    relay.slow = {"answer": 31}

    assert "answer 4" in call()


def test_a_client_that_gives_up_after_the_limit_counts_as_a_timeout(clock: Clock) -> None:
    class Http(Relay):
        def stream(self, url: str, headers: Mapping[str, str]) -> human.RelayStream:
            clock.now += 31
            raise TimeoutError("read timed out")

    with pytest.raises(human.HumanPlusError) as failure:
        transport(Http(clock), timeout_seconds=30).exchange(ATTACHMENT, FRAME)

    assert str(failure.value) == TIMED_OUT
    assert failure.value.__context__ is None


def test_a_stream_that_ends_after_the_limit_counts_as_a_timeout(clock: Clock) -> None:
    def chunks() -> Iterator[str]:
        yield ": x\n\n"
        clock.now += 31

    class Http(Relay):
        def stream(self, url: str, headers: Mapping[str, str]) -> human.RelayStream:
            return human.RelayStream(200, chunks())

    with pytest.raises(human.HumanPlusError) as failure:
        transport(Http(clock), timeout_seconds=30).exchange(ATTACHMENT, FRAME)

    assert str(failure.value) == TIMED_OUT


@pytest.mark.parametrize("operation", ["exchange", "notify", "detach"])
def test_no_request_starts_when_the_address_check_used_up_the_time(
    clock: Clock, monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    def slow(*_args: Any, **_kwargs: Any) -> Any:
        clock.now += 31
        return [(0, 0, 0, "", ("8.8.8.8", 0))]

    monkeypatch.setattr(human.socket, "getaddrinfo", slow)  # type: ignore[attr-defined]
    relay = Relay(clock)
    subject = human.SsePostRelayTransport(
        relay, ["relay.example.com"], egress_proxy="http://proxy:1", timeout_seconds=30
    )
    named = human.SurfaceAttachment(
        "surface_x",
        "session:one",
        human.SurfaceInvitation(
            "https://relay.example.com", "demo_001", "a" * 32, "sheet:budget", "Budget"
        ),
        PARTICIPANT,
        "py_client",
    )

    with pytest.raises(human.HumanPlusError) as failure:
        if operation == "detach":
            subject.detach(named)
        else:
            getattr(subject, operation)(named, FRAME)

    assert str(failure.value) == TIMED_OUT
    assert relay.posts == []


@pytest.mark.parametrize(
    "value", [-1, 0.5, 30.0, float("nan"), float("inf"), 2_147_484, "30", True, False, None]
)
def test_a_value_that_is_no_whole_number_of_seconds_is_refused(clock: Clock, value: Any) -> None:
    with pytest.raises(human.HumanPlusError) as refused:
        transport(Relay(clock), timeout_seconds=value)

    assert str(refused.value) == (
        "Human+ relay timeout_seconds must be a whole number from 0 to 2147483."
    )
