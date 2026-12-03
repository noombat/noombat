#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
"""Delta Chat's half of check 20 in run.sh: a round trip between a noombat
web member and Delta Chat on the stack's relay.

It makes a mailbox on the relay through the admin sidecar, signs Delta
Chat in to it, and leaves its vCard, which carries its key, in
<dir>/deltachat.vcf. The member's half (frontend/interop/
deltachat.interop.ts) writes to it and records what it sent in
<dir>/sent.json. This half then checks what Delta Chat shows of that
message, replies, records the reply in <dir>/reply.json, and waits until
the relay has taken it.

Usage: deltachat-probe.py <dir> <admin-url> <admin-secret> <chat-domain>
Exit: 0 when every check held; 1 when one failed, each printed; 2 when it
could not run (no mailbox, no sign-in, nothing within the time limit).
Needs deltachat-rpc-client 2.69, and deltachat-rpc-server 2.69 on PATH.
"""

import json
import os
import secrets
import signal
import ssl
import sys
import time
import urllib.request
from pathlib import Path

from deltachat_rpc_client import DeltaChat, JsonRpcError, Rpc
from deltachat_rpc_client.const import ChatType

# The whole exchange, from sign-in to the reply's delivery.
LIMIT_SECS = 300
# How far Delta Chat's sent time may be from the real one: well inside the
# six days the outer Date is moved back by.
CLOCK_SLACK_SECS = 300
REPLY = "\n".join(
    [
        "Olá de volta, noombat ✓",
        "-- ",
        "after a lone marker, escaped by Delta Chat",
        "-- typed here too, not a footer",
        "--- and a rule",
    ]
)


def timed_out(_signum, _frame):
    print(f"FAIL: nothing more happened within {LIMIT_SECS} s")
    sys.exit(2)


def make_mailbox(admin: str, secret: str, domain: str) -> tuple[str, str]:
    """A new mailbox on the relay, and its password, from the admin sidecar."""
    address = f"dc{secrets.token_hex(4)}@{domain}"
    # As run.sh's check 00: the relay's name does not resolve on the host,
    # and what is tested here is Delta Chat, not the sidecar's chain.
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    request = urllib.request.Request(
        f"{admin}/admin/v1/accounts/{address}",
        method="PUT",
        headers={"Authorization": f"Bearer {secret}"},
    )
    with urllib.request.urlopen(request, context=context, timeout=30) as response:
        return address, json.load(response)["password"]


def wait_for_file(path: Path) -> str:
    while not path.exists():
        time.sleep(0.5)
    return path.read_text(encoding="utf-8")


def write_whole(path: Path, text: str) -> None:
    """Write `text` to `path` so that a reader never sees it half written."""
    partial = path.with_name(path.name + ".partial")
    partial.write_text(text, encoding="utf-8")
    os.replace(partial, path)


def main() -> int:
    if len(sys.argv) != 5:
        print(__doc__)
        return 2
    work, admin, secret, domain = Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
    signal.signal(signal.SIGALRM, timed_out)
    signal.alarm(LIMIT_SECS)

    try:
        address, password = make_mailbox(admin, secret, domain)
    except (OSError, KeyError, ValueError) as error:
        print(f"FAIL: no mailbox from the admin sidecar: {error!r}")
        return 2

    failures = []

    def check(holds: bool, what: str, seen) -> None:
        print(f"{'ok' if holds else 'FAIL'}: {what}" + ("" if holds else f" (saw {seen!r})"))
        if not holds:
            failures.append(what)

    with Rpc(accounts_dir=str(work / "accounts")) as rpc:
        deltachat = DeltaChat(rpc)
        account = deltachat.add_account()
        try:
            account.add_or_update_transport(
                {
                    "addr": address,
                    "password": password,
                    "imapServer": "localhost",
                    "imapPort": 993,
                    "imapSecurity": "ssl",
                    "smtpServer": "localhost",
                    "smtpPort": 465,
                    "smtpSecurity": "ssl",
                    # The relay's certificate names chat.test.local, signed by
                    # the stack's own authority.
                    "certificateChecks": "acceptInvalidCertificates",
                }
            )
        except JsonRpcError as error:
            print(f"FAIL: Delta Chat could not sign in as {address}: {error}")
            return 2
        account.start_io()
        write_whole(work / "deltachat.vcf", account.make_vcard([account.self_contact]))
        version = deltachat.get_system_info().deltachat_core_version
        print(f"ok: Delta Chat {version} signed in as {address}")

        message = account.wait_for_incoming_msg()
        sent = json.loads(wait_for_file(work / "sent.json"))
        shown = message.get_snapshot()
        sender = shown.sender.get_snapshot()
        check(sender.address == sent["from"], "the sender is the member", sender.address)
        check(shown.text == sent["text"], "the text shows whole, as typed", shown.text)
        check(not shown.subject, "no subject shows", shown.subject)
        check(not shown.has_html, "nothing of it is cut away", shown.has_html)
        check(shown.show_padlock, "it counts as encrypted and signed", shown.show_padlock)
        check(sender.is_key_contact, "the member is a key contact", sender.is_key_contact)
        check(not sender.status, "no typed line became the member's status", sender.status)
        check(
            abs(shown.timestamp - sent["sent_at"]) <= CLOCK_SLACK_SECS,
            "it is dated when it was sent, not by the outer Date",
            shown.timestamp - sent["sent_at"],
        )
        info = message.get_info()
        check(
            f"\nMessage-ID: {sent['message_id']}" in info,
            "Delta Chat knows it by the member's Message-ID",
            [line for line in info.splitlines() if line.startswith("Message-ID")],
        )
        chat = shown.chat
        kind = chat.get_basic_snapshot().chat_type
        check(kind == ChatType.SINGLE, "it is in a one-to-one chat", kind)
        from_member = [
            m for m in chat.get_messages() if m.get_snapshot().from_id == shown.from_id
        ]
        check(len(from_member) == 1, "it shows once", len(from_member))

        chat.accept()
        reply = chat.send_text(REPLY)
        write_whole(work / "reply.json", json.dumps({"text": REPLY}))
        reply.wait_until_delivered()
        check(reply.get_snapshot().show_padlock, "the reply went encrypted", False)

    signal.alarm(0)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
