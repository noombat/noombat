#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

"""Read the encrypted payloads waiting in a mailbox, as a mail client sees them.

Usage: fetch-probe.py HOST PORT ADDRESS PASSWORD SENDER COUNT [HEADERS_FILE]

Logs in over IMAP with implicit TLS and waits, up to a minute because
delivery is asynchronous, until INBOX holds COUNT messages from SENDER.
Prints the payload of each message's `application/octet-stream` part as
OpenPGP packets, armour taken off, base64-encoded, one per line. Exits 0
once COUNT have arrived, 1 if fewer did, and 2 if the session could not be
opened. With HEADERS_FILE, it also writes there, as JSON, the outer
headers of the first such message as delivered: every value of
`Message-ID`, `Date`, `To`, `Subject` and `Autocrypt`, and `date_unix`,
the first `Date` in Unix seconds (null when it does not parse).

The relay's certificate is not verified: this runs on the host, where the
name it was issued for does not resolve.
"""

import base64
import email
import email.message
import email.policy
import email.utils
import imaplib
import json
import ssl
import sys
import time

WAIT_SECONDS = 60


def packets(payload: bytes) -> bytes:
    """The OpenPGP packets in a payload, with any ASCII armour taken off."""
    text = payload.decode("ascii", errors="replace")
    if not text.startswith("-----BEGIN PGP MESSAGE-----"):
        return payload
    data = [
        line.strip()
        for line in text.splitlines()[1:]
        if line.strip() and not line.startswith(("-----END", "=")) and ": " not in line
    ]
    return base64.b64decode("".join(data))


HEADERS = ("Message-ID", "Date", "To", "Subject", "Autocrypt")


def outer_headers(message: email.message.EmailMessage) -> dict:
    """The headers HEADERS names, as delivered, and the first Date in Unix seconds.

    Their raw text, unfolded: the parsed values are rewritten (an address
    group loses its quotes, a day gains a leading zero).
    """
    found: dict = {name: [] for name in HEADERS}
    for name, value in message.raw_items():
        for wanted in HEADERS:
            if name.lower() == wanted.lower():
                found[wanted].append(value.replace("\r\n", "").replace("\n", "").strip())
    try:
        found["date_unix"] = int(email.utils.parsedate_to_datetime(found["Date"][0]).timestamp())
    except (IndexError, TypeError, ValueError):
        found["date_unix"] = None
    return found


def payloads(connection: imaplib.IMAP4_SSL, sender: str, headers: list) -> list[bytes]:
    connection.select("INBOX", readonly=True)
    status, data = connection.search(None, "FROM", f'"{sender}"')
    if status != "OK":
        return []
    found = []
    for number in data[0].split():
        status, fetched = connection.fetch(number, "(BODY.PEEK[])")
        if status != "OK" or not fetched or not isinstance(fetched[0], tuple):
            continue
        message = email.message_from_bytes(fetched[0][1], policy=email.policy.default)
        if not headers:
            headers.append(outer_headers(message))
        for part in message.walk():
            if part.get_content_type() == "application/octet-stream":
                found.append(part.get_payload(decode=True) or b"")
    return found


def main() -> int:
    if len(sys.argv) not in (7, 8):
        print(__doc__, file=sys.stderr)
        return 2
    host, port, address, password, sender = sys.argv[1], int(sys.argv[2]), *sys.argv[3:6]
    count = int(sys.argv[6])

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        connection = imaplib.IMAP4_SSL(host, port, ssl_context=context, timeout=20)
        connection.login(address, password)
    except Exception as error:  # noqa: BLE001 - any failure to sign in is fatal here
        print(f"could not open an IMAP session as {address}: {error}", file=sys.stderr)
        return 2

    try:
        deadline = time.monotonic() + WAIT_SECONDS
        headers: list = []
        found = payloads(connection, sender, headers)
        while len(found) < count and time.monotonic() < deadline:
            time.sleep(2)
            headers.clear()
            found = payloads(connection, sender, headers)
    finally:
        try:
            connection.logout()
        except Exception:  # noqa: BLE001 - the session may already be gone
            pass

    if len(sys.argv) == 8 and headers:
        with open(sys.argv[7], "w", encoding="utf-8") as out:
            json.dump(headers[0], out)
    for payload in found:
        print(base64.b64encode(packets(payload)).decode())
    return 0 if len(found) >= count else 1


if __name__ == "__main__":
    sys.exit(main())
