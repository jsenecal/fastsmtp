"""DATA line length limit (issue #188).

aiosmtpd defaults ``line_length_limit`` to 1001 octets and answers
``500 Line too long`` to any longer DATA line, so the sending MTA bounces the
message for good. RFC 5321 4.5.3.1.6 makes 1000 octets the minimum a server
must accept, not a ceiling. FastSMTP raises the limit and keeps
``data_size_limit`` as the real bound.
"""

from collections.abc import Callable

import aiosmtplib
import pytest
import pytest_asyncio
from aiosmtpd.smtp import SMTP
from fastsmtp.config import Settings
from fastsmtp.metrics import SMTP_MESSAGES_TOTAL
from fastsmtp.smtp.server import AuthParamTolerantSMTP, SMTPServer

SENDER = "sender@example.com"
RCPT = "user@example.com"


def _message(body_line: bytes) -> bytes:
    return (
        b"From: sender@example.com\r\n"
        b"To: user@example.com\r\n"
        b"Subject: long line\r\n"
        b"Message-ID: <long-line@example.com>\r\n"
        b"\r\n" + body_line + b"\r\n"
    )


def _rejected() -> float:
    return SMTP_MESSAGES_TOTAL.labels(result="rejected")._value.get()


@pytest.fixture
def received() -> list[bytes]:
    return []


@pytest_asyncio.fixture
async def make_server(received: list[bytes]):
    servers: list[SMTPServer] = []

    async def make(settings: Settings) -> SMTPServer:
        server = SMTPServer(settings=settings)

        async def capture(_server, _session, envelope):
            received.append(envelope.original_content)
            return "250 Message accepted for delivery"

        async def accept_rcpt(_server, _session, envelope, address, _options):
            envelope.rcpt_tos.append(address)
            return "250 OK"

        # These tests exercise the SMTP protocol layer, not routing or
        # persistence. aiosmtpd binds handler hooks when each session is
        # built, so the stubs must be in place before a connection arrives.
        server.handler.handle_RCPT = accept_rcpt
        server.handler.handle_DATA = capture
        await server.start()
        servers.append(server)
        return server

    yield make
    for server in servers:
        await server.stop()


async def _send(server: SMTPServer, message: bytes) -> aiosmtplib.SMTPResponse:
    smtp = aiosmtplib.SMTP(hostname="127.0.0.1", port=server.bound_smtp_port)
    await smtp.connect()
    try:
        await smtp.ehlo()
        await smtp.mail(SENDER)
        await smtp.rcpt(RCPT)
        return await smtp.data(message)
    finally:
        await smtp.quit()


class TestLineLengthSetting:
    def test_default_is_well_above_rfc_minimum(self, make_smtp_settings: Callable[..., Settings]):
        assert make_smtp_settings().smtp_line_length_limit == 64 * 1024

    def test_below_rfc_minimum_is_refused(self, make_smtp_settings: Callable[..., Settings]):
        # RFC 5321 4.5.3.1.6: 1000 octets including CRLF must be accepted.
        with pytest.raises(ValueError, match="smtp_line_length_limit"):
            make_smtp_settings(smtp_line_length_limit=999)

    def test_above_message_size_is_refused(self, make_smtp_settings: Callable[..., Settings]):
        # The value also sizes the buffer for command and AUTH lines, before any
        # authentication; a line longer than a whole message is never needed.
        with pytest.raises(ValueError, match="smtp_line_length_limit"):
            make_smtp_settings(
                smtp_max_message_size=64 * 1024, smtp_line_length_limit=64 * 1024 + 1
            )

    def test_session_defaults_to_aiosmtpd_limit(self):
        session = AuthParamTolerantSMTP(object())
        assert session.line_length_limit == SMTP.line_length_limit


class TestDataLineLength:
    @pytest.mark.asyncio
    async def test_5000_byte_line_is_accepted_intact(
        self, make_smtp_settings: Callable[..., Settings], make_server, received
    ):
        server = await make_server(make_smtp_settings())
        line = b"<p>" + b"x" * 5000 + b"</p>"

        response = await _send(server, _message(line))

        assert response.code == 250
        assert len(received) == 1
        assert line in received[0]

    @pytest.mark.asyncio
    async def test_line_over_configured_limit_is_refused_and_counted(
        self, make_smtp_settings: Callable[..., Settings], make_server, received
    ):
        server = await make_server(make_smtp_settings(smtp_line_length_limit=2048))
        before = _rejected()

        with pytest.raises(aiosmtplib.SMTPDataError) as exc:
            await _send(server, _message(b"x" * 4096))

        assert exc.value.code == 500
        assert received == []
        assert _rejected() - before == 1

    @pytest.mark.asyncio
    async def test_too_much_data_is_counted(
        self, make_smtp_settings: Callable[..., Settings], make_server, received
    ):
        server = await make_server(
            make_smtp_settings(smtp_max_message_size=4096, smtp_line_length_limit=1024)
        )
        before = _rejected()
        body = b"\r\n".join([b"y" * 500] * 20)

        with pytest.raises(aiosmtplib.SMTPDataError) as exc:
            await _send(server, _message(body))

        assert exc.value.code == 552
        assert received == []
        assert _rejected() - before == 1

    @pytest.mark.asyncio
    async def test_command_lines_stay_bounded(
        self, make_smtp_settings: Callable[..., Settings], make_server
    ):
        # The raised limit is the stream buffer shared with the command reader;
        # aiosmtpd still enforces command_size_limit on each command line.
        server = await make_server(make_smtp_settings())
        smtp = aiosmtplib.SMTP(hostname="127.0.0.1", port=server.bound_smtp_port)
        await smtp.connect()
        try:
            await smtp.ehlo()
            local = b"a" * (SMTP.command_size_limit * 4)
            response = await smtp.execute_command(b"MAIL", b"FROM:<" + local + b"@example.com>")
            assert response.code == 500
            assert "too long" in response.message.lower()
        finally:
            await smtp.quit()
