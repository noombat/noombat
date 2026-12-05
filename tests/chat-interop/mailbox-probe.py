#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

"""Fill a mailbox over IMAP, or count the messages in it not marked as seen.

Usage: mailbox-probe.py HOST PORT ADDRESS PASSWORD fill COUNT
       mailbox-probe.py HOST PORT ADDRESS PASSWORD unseen

`fill` appends COUNT encrypted messages to INBOX, from `n1@interop.invalid`
to the sender COUNT names, in that order, and halfway through them two that
are no chat messages: one that names no sender, and the plain-text request
Delta Chat sends once someone scans a member's invitation. `unseen` prints
how many messages in INBOX lack the `\\Seen` flag. Exits 0 once done.

By APPEND, since the relay limits how fast one sender may submit mail. The
relay's certificate is not verified: this runs on the host, where the name
it was issued for does not resolve.
"""

import imaplib
import pathlib
import ssl
import sys
import time

ARMOUR = pathlib.Path(__file__).parent / "fixtures" / "to-bob.asc"


def mail(sender: str | None, armour: str) -> bytes:
    """A message as the relay stores one, under the headers noombat writes."""
    lines = [
        *([f"From: <{sender}>"] if sender else []),
        'To: "hidden-recipients": ;',
        "Subject: [...]",
        "MIME-Version: 1.0",
        'Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="b"',
        "",
        "--b",
        "Content-Type: application/pgp-encrypted",
        "",
        "Version: 1",
        "",
        "--b",
        'Content-Type: application/octet-stream; name="encrypted.asc"',
        "",
        *armour.splitlines(),
        "",
        "--b--",
        "",
    ]
    return "\r\n".join(lines).encode()


def securejoin_request(sender: str) -> bytes:
    """A SecureJoin request, which the relay carries though it is plain text."""
    lines = [
        f"From: <{sender}>",
        'To: "hidden-recipients": ;',
        "Subject: [...]",
        "Secure-Join: vc-request",
        "MIME-Version: 1.0",
        'Content-Type: multipart/mixed; boundary="b"',
        "",
        "",
        "--b",
        "Content-Type: text/plain; charset=utf-8",
        "",
        "Secure-Join: vc-request",
        "--b--",
        "",
    ]
    return "\r\n".join(lines).encode()


def main() -> int:
    if sys.argv[5:] != ["unseen"] and (len(sys.argv) != 7 or sys.argv[5] != "fill"):
        print(__doc__, file=sys.stderr)
        return 2
    host, port, address, password = sys.argv[1], int(sys.argv[2]), *sys.argv[3:5]

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with imaplib.IMAP4_SSL(host, port, ssl_context=context, timeout=20) as connection:
        connection.login(address, password)
        if sys.argv[5] == "unseen":
            connection.select("INBOX", readonly=True)
            status, data = connection.search(None, "UNSEEN")
            if status != "OK":
                raise RuntimeError(f"SEARCH was refused: {data}")
            print(len(data[0].split()))
            return 0

        count = int(sys.argv[6])
        armour = ARMOUR.read_text(encoding="ascii")
        mails = [mail(f"n{n}@interop.invalid", armour) for n in range(1, count + 1)]
        no_chat = [mail(None, armour), securejoin_request("guest@interop.invalid")]
        half = count // 2
        for message in mails[:half] + no_chat + mails[half:]:
            now = imaplib.Time2Internaldate(time.time())
            status, data = connection.append("INBOX", "", now, message)
            if status != "OK":
                raise RuntimeError(f"APPEND was refused: {data}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
