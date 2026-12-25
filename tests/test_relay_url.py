"""The relay URL that is checked is the URL that is used.

Two readers of one URL can see two hosts in it, so a URL they could read in different ways
is refused. The rows are the same in the PHP and TypeScript packages.
"""

from __future__ import annotations

from collections.abc import Mapping
from urllib.parse import urlsplit

import pytest

import prism_human_plus as human


class Recorder:
    def __init__(self) -> None:
        self.sent: list[str] = []

    def post(self, url: str, headers: Mapping[str, str], body: str) -> human.RelayResponse:
        self.sent.append(url)
        return human.RelayResponse(202)

    def stream(self, url: str, headers: Mapping[str, str]) -> human.RelayStream:
        raise AssertionError("no stream is opened for a notification")


def notified_at(
    url: str, ports: list[int], host: str = "relay.example.com", loopback: bool = False
) -> tuple[list[str], human.HumanPlusError | None]:
    """One notification to this relay URL, with every rule about its address left on."""
    http = Recorder()
    transport = human.SsePostRelayTransport(
        http, [host], allowed_relay_ports=ports, allow_unverified_egress=True
    )
    try:
        invitation = human.SurfaceInvitation(
            relay_base_url=url,
            session_id="demo_001",
            token="a" * 32,
            surface_id="sheet:one",
            application="Demo",
            allow_insecure_loopback=loopback,
        )
        participant = human.Participant("agent:one", "One", "#000000")
        transport.notify(
            human.SurfaceAttachment(
                "surface_1", "session:one", invitation, participant, "py_client"
            ),
            {"jsonrpc": "2.0", "method": "ping"},
        )
    except human.HumanPlusError as error:
        return http.sent, error
    return http.sent, None


@pytest.mark.parametrize(
    "url",
    [
        pytest.param(
            "https://relay.example.com\x5c@other.example.net/x", id="a backslash before a host"
        ),
        pytest.param("https://relay.example.com/a\x5cb", id="a backslash in the path"),
        pytest.param("https://relay.exam\tple.com", id="a tab in the host"),
        pytest.param("https://relay.exam\nple.com", id="a line feed in the host"),
        pytest.param("https://relay.exam\rple.com", id="a carriage return in the host"),
        pytest.param("https://relay.example.com/a\tb", id="a tab in the path"),
        pytest.param("https://relay.example.com/a\nb", id="a line feed in the path"),
        pytest.param("https://relay.example.com\n", id="a line feed at the end"),
        pytest.param("https://relay.example.com/a ", id="a space at the end"),
        pytest.param("https://relay.example.com/a b", id="a space in the path"),
        pytest.param("https://relay.example.com/a\0b", id="a NUL byte in the path"),
        pytest.param("https://relay.example.com/a\x7fb", id="DEL in the path"),
        pytest.param("https://relay.example.com/a\u00a0b", id="a no-break space in the path"),
        pytest.param("https://relay.example.com/a\u3000b", id="an ideographic space in the path"),
        pytest.param("https://relay.example.com?", id="an empty query"),
        pytest.param("https://relay.example.com/a?", id="an empty query after a path"),
        pytest.param("https://relay.example.com#", id="an empty fragment"),
        pytest.param("https://@relay.example.com", id="an empty user"),
        # Python refuses the last two for their host as well.
        pytest.param("https://%72elay.example.com", id="a percent-encoded host"),
        pytest.param("https:relay.example.com", id="no slashes before the host"),
    ],
)
def test_sends_nothing_to_a_relay_url_that_can_be_read_in_two_ways(url: str) -> None:
    sent, error = notified_at(url, [443])

    assert sent == []
    assert error is not None


@pytest.mark.parametrize(
    ("url", "path"),
    [
        pytest.param("https://relay.example.com", "", id="a host"),
        pytest.param("https://relay.example.com//", "", id="a slash at the end"),
        pytest.param("https://relay.example.com/Fancy/relay-v1/", "/Fancy/relay-v1", id="a path"),
        pytest.param("https://Relay.Example.com/a", "/a", id="capitals in the host"),
        pytest.param("https://relay.example.com:443/a", "/a", id="the port of https"),
        pytest.param(
            "https://relay.example.com/a%20b/c@d:e",
            "/a%20b/c@d:e",
            id="a path with an encoded space, an at sign and a colon",
        ),
    ],
)
def test_sends_to_the_host_port_and_path_that_were_checked(url: str, path: str) -> None:
    sent, error = notified_at(url, [443])

    assert error is None
    assert len(sent) == 1
    seen = urlsplit(sent[0])
    assert (seen.scheme, seen.hostname, seen.port or 443) == ("https", "relay.example.com", 443)
    assert seen.path == f"{path}/demo_001/inbox"


@pytest.mark.parametrize(
    ("url", "ports", "is_sent"),
    [
        pytest.param("http://127.0.0.1", [443], False, id="only 443 is declared"),
        pytest.param("http://127.0.0.1", [80], True, id="80 is declared"),
        pytest.param("http://127.0.0.1:8080", [8080], True, id="the port is in the URL"),
    ],
)
def test_checks_http_without_a_port_as_port_80(url: str, ports: list[int], is_sent: bool) -> None:
    sent, error = notified_at(url, ports, "127.0.0.1", loopback=True)

    assert len(sent) == (1 if is_sent else 0)
    assert (error is None) is is_sent
