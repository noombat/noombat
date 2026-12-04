#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
#
# Send real mail through the relay and check the two things it exists to
# guarantee. One container, because both are properties of the same
# message path.
#
# ONE. THE ENCRYPTION-ONLY INVARIANT. A 5xx reply alone is not the
# property: an after-queue filter also refuses plaintext, by accepting
# it, spooling it and mailing it back in a notification that carries it
# across the network. So this asserts the reply is 5xx, that Postfix
# logged NOQUEUE rather than a queue id, and that nothing was delivered.
#
# TWO. DKIM SIGNING. A present `DKIM-Signature:` header would pass on a
# signature over the wrong body made with a key OpenDKIM failed to load,
# so `scripts/verify-dkim.py` does the arithmetic. A relay whose signer
# has stopped must defer rather than deliver unsigned.
#
# CAPTURE. Delivery is pointed at a `pipe(8)` transport that tees to a
# file, replacing the last hop only, downstream of both the filter and
# the signer.
#
# Usage:
#   ./scripts/check-relay-invariants.sh          run and tear down
#   IMAGE=noombat-chatmail:latest ./scripts/check-relay-invariants.sh
#   KEEP=1 ./scripts/check-relay-invariants.sh   leave the container up
#
# IMAGE, noombat-chatmail:verify by default, must already be built here. It
# is never pulled.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT" || exit 1

IMAGE="${IMAGE:-noombat-chatmail:verify}"
CONTAINER="noombat-relay-invariants"
MAIL_DOMAIN="chat.localhost"
SELECTOR="noombat"
WORKDIR="$(mktemp -d)"

FAILURES=0
say() { printf '  %s\n' "$*"; }
fail() {
    printf '::error::%s\n' "$*" >&2
    FAILURES=$((FAILURES + 1))
}

cleanup() {
    if [ -z "${KEEP:-}" ]; then
        docker rm -f "$CONTAINER" >/dev/null 2>&1
    else
        say "KEEP is set, leaving $CONTAINER running"
    fi
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

in_relay() { docker exec "$CONTAINER" "$@"; }

# ..... BRING THE RELAY UP .....

# Unbound, which is what the verifier resolves through, answers the RFC
# 6761 names from built-in local zones and never asks anyone, and it
# would call the stub's unsigned answer bogus. This turns both off for
# the test domain only, and forwards to the stub.
cat > "$WORKDIR/resolver.conf" <<RESOLVER
server:
  local-zone: "localhost." nodefault
  local-zone: "127.in-addr.arpa." nodefault
  domain-insecure: "$MAIL_DOMAIN"
  val-permissive-mode: yes
forward-zone:
  name: "."
  forward-addr: 127.0.0.1@5353
RESOLVER

docker rm -f "$CONTAINER" >/dev/null 2>&1
# The admin sidecar refuses to start without a secret and s6 restarts it
# for as long as the container lives, which buries the log this gate
# reads. With no allowlist URL it never writes the sender-domain map;
# section SEVEN starts one that does.
if ! docker run -d --pull=never --name "$CONTAINER" \
    -e MAIL_DOMAIN="$MAIL_DOMAIN" \
    -e CHATMAIL_ADMIN_SECRET="relay-invariants-gate" \
    -e FILTERMAIL_RATE_PER_MINUTE=60 \
    -e FILTERMAIL_RATE_BURST=3 \
    -e CHATMAIL_DKIM_RESOLVER_CONF=/etc/opendkim-resolver-test.conf \
    -v "$WORKDIR/resolver.conf:/etc/opendkim-resolver-test.conf:ro" \
    --add-host "$MAIL_DOMAIN:127.0.0.1" \
    "$IMAGE" >/dev/null; then
    fail "could not start $IMAGE; to build it: scripts/build-image.sh Dockerfile.chatmail $IMAGE"
    exit 1
fi

# perl, not bash's /dev/tcp: the container's shell is dash, where the
# redirect is a plain "no such file" and the wait would time out however
# healthy the relay was.
port_open() {
    in_relay perl -e '
        use IO::Socket::INET;
        my $sock = IO::Socket::INET->new(
            PeerAddr => "127.0.0.1", PeerPort => $ARGV[0], Timeout => 2);
        exit($sock ? 0 : 1)
    ' "$1" >/dev/null 2>&1
}

say "waiting for the relay to answer on 25"
ready=""
for _ in $(seq 1 60); do
    if port_open 25; then
        ready=yes
        break
    fi
    sleep 1
done
if [ -z "$ready" ]; then
    fail "the relay never answered on port 25"
    docker logs "$CONTAINER" 2>&1 | tail -30 >&2
    exit 1
fi

# The filter is a separate daemon now, and Postfix answers 4xx when it
# is missing rather than admitting mail unfiltered. Check it is up, so a
# later pass is not a pass by the wrong route.
if ! port_open 10026; then
    fail "the before-queue filter is not listening on 10026"
fi

docker cp scripts/fixtures/smtp-submit.pl "$CONTAINER:/tmp/smtp-submit.pl" >/dev/null

in_relay sh -c '
    postconf -e "virtual_transport=capture:dummy"
    postconf -M "capture/unix=capture unix - n n - 10 pipe \
        flags=Rq user=nobody argv=/usr/bin/tee -a /tmp/captured.eml"
    postfix reload
' >/dev/null 2>&1
sleep 2

# Returns the captured message size, having first cleared the queue and
# the capture file so each case starts from nothing.
submit() {
    local kind="$1" tag="$2"
    in_relay sh -c 'postsuper -d ALL >/dev/null 2>&1
        : > /tmp/captured.eml
        chmod 666 /tmp/captured.eml'
    in_relay perl /tmp/smtp-submit.pl \
        --host 127.0.0.1 --port 25 --body "$kind" --tag "$tag" \
        >"$WORKDIR/$tag.log" 2>&1
    sleep 5
}

# The last reply the conversation received, and the step it came at.
# Not the reply to the message alone: a relay whose signer is down
# refuses at MAIL FROM and never reaches end-of-data, and reading only
# the last step would report that as no answer at all.
verdict_of() {
    awk 'NF > 1 { $1 = ""; sub(/^ +/, ""); last = $0 } END { print last }' "$WORKDIR/$1.log"
}
step_of() { awk 'NF > 1 { last = $1 } END { print last }' "$WORKDIR/$1.log"; }
captured_bytes() { in_relay sh -c 'wc -c < /tmp/captured.eml' | tr -d '[:space:]'; }
queued_now() { in_relay sh -c 'mailq 2>/dev/null | grep -c "^[A-F0-9]"' | tr -d '[:space:]'; }

# Drives the filter's own ports rather than Postfix's. The submission
# path needs SASL, which needs an account; the filter's ports are
# loopback-only inside the container and exercise exactly the logic
# under test.
filter() {
    in_relay perl /tmp/smtp-submit.pl --host 127.0.0.1 "$@" 2>&1 | tail -1
}

# Writes the sender-domain map in the format the admin sidecar writes and
# the filter reads (crates/noombat-chatmail-admin/src/sender_domains.rs),
# naming the domains given. Before section SEVEN no sidecar has an
# allowlist URL, so none overwrites it, and the filter reads it for every
# message.
allow_peers() {
    in_relay sh -c '{
        echo "# Generated by noombat-chatmail-admin allowlist sync. Do not edit."
        echo "<> OK"
        for domain in "$@"; do echo "$domain OK"; done
    } > /etc/postfix/noombat_sender_domains' sh "$@"
}


# ..... ONE: THE ENCRYPTION-ONLY INVARIANT .....

printf '\n== the encryption-only invariant ==\n'

# On the submission path, because the incoming one now refuses
# unsigned mail and this message has not been signed yet.
in_relay sh -c 'postsuper -d ALL >/dev/null 2>&1
                : > /tmp/captured.eml
                chmod 666 /tmp/captured.eml'
verdict="$(filter --port 10026 --from "user@$MAIL_DOMAIN" --to "dest@$MAIL_DOMAIN" \
    --body encrypted --tag ACCEPTED)"
sleep 4
if [[ "$verdict" == *" 250 "* ]]; then
    say "an encrypted message is accepted: $verdict"
else
    fail "an encrypted message was not accepted: ${verdict:-no reply at all}"
fi
accepted_bytes="$(captured_bytes)"
if [ "${accepted_bytes:-0}" -gt 0 ]; then
    say "and delivered: $accepted_bytes bytes"
    docker cp "$CONTAINER:/tmp/captured.eml" "$WORKDIR/accepted.eml" >/dev/null
else
    fail "an encrypted message was accepted but never delivered"
fi
# A member's Subject travels in clear, so the relay replaces it, and drops
# the header naming their client.
if grep -q '^Subject: \[\.\.\.\]' "$WORKDIR/accepted.eml" 2>/dev/null \
    && ! grep -qi '^Subject: ACCEPTED' "$WORKDIR/accepted.eml" \
    && ! grep -qi '^X-Mailer:' "$WORKDIR/accepted.eml"; then
    say "a member's Subject is replaced and their X-Mailer dropped"
else
    leaked="$(grep -i -E '^(Subject|X-Mailer):' "$WORKDIR/accepted.eml" 2>/dev/null | tr '\n' ' ')"
    fail "a member's Subject or X-Mailer reached delivery: $leaked"
fi

submit plain refused
verdict="$(verdict_of refused)"
if [ "${verdict:0:1}" = "5" ]; then
    say "a plaintext message is refused: $verdict"
else
    fail "a plaintext message was not refused: ${verdict:-no reply at all}"
fi

refused_bytes="$(captured_bytes)"
if [ "${refused_bytes:-1}" -eq 0 ]; then
    say "nothing was delivered, so no notification carried the plaintext back"
else
    fail "a refused message still produced $refused_bytes bytes of delivery"
fi

# The shape without the substance: PGP/MIME around something that is not
# an encrypted OpenPGP message, and plain text beside a real one. The
# filter's own port, as for the accepted message above.
for kind in fake mixed raw; do
    sleep 1   # the bucket refills one a second; refusals spend from it too
    verdict="$(filter --port 10026 --from "user@$MAIL_DOMAIN" --to "dest@$MAIL_DOMAIN" \
        --body "$kind" --tag "SHAPE-$kind")"
    if [[ "$verdict" == *" 550 "* ]]; then
        say "PGP/MIME that is $kind is refused: $verdict"
    else
        fail "PGP/MIME that is $kind was not refused: ${verdict:-no reply at all}"
    fi
done

still_queued="$(queued_now)"
if [ "${still_queued:-1}" -eq 0 ]; then
    say "and the queue is empty"
else
    fail "a refused message left $still_queued item(s) in the queue"
fi

# Postfix allocates a queue id at end-of-DATA for an after-queue filter
# and allocates none here, which is the evidence nothing was written.
#
# The log goes to a file before it is searched: `grep -q` exits at the
# first match, `docker logs` then takes SIGPIPE, and under `pipefail` a
# match is reported as failure.
docker logs "$CONTAINER" >"$WORKDIR/relay.log" 2>&1
if grep -q "proxy-reject: END-OF-MESSAGE" "$WORKDIR/relay.log"; then
    say "Postfix recorded proxy-reject at end-of-data, so no queue file was made"
else
    fail "no proxy-reject in the log; the refusal did not happen before the queue"
fi

# Thunderbird writes a fixed sentence before the first part, and other
# Chatmail relays accept it, so this one must too. Delivered before the
# DKIM section empties the capture file and expects it to stay empty.
sleep 1
verdict="$(filter --port 10026 --from "user@$MAIL_DOMAIN" --to "dest@$MAIL_DOMAIN" \
    --body preamble --tag SHAPE-thunderbird)"
if [[ "$verdict" == *" 250 "* ]]; then
    say "PGP/MIME with Thunderbird's preamble is accepted"
else
    fail "PGP/MIME with Thunderbird's preamble was refused: ${verdict:-no reply at all}"
fi
for _ in $(seq 1 10); do
    [ "$(queued_now)" = "0" ] && break
    sleep 1
done

# ..... TWO: DKIM SIGNING .....

printf '\n== DKIM signing ==\n'

if [ -f "$WORKDIR/accepted.eml" ]; then
    key_in_relay="/etc/opendkim/keys/$MAIL_DOMAIN/$SELECTOR.txt"
    docker cp "$CONTAINER:$key_in_relay" "$WORKDIR/$SELECTOR.txt" >/dev/null 2>&1
    if [ ! -s "$WORKDIR/$SELECTOR.txt" ]; then
        fail "the relay generated no $SELECTOR.txt to verify against"
    elif python3 scripts/verify-dkim.py \
        --message "$WORKDIR/accepted.eml" \
        --key-txt "$WORKDIR/$SELECTOR.txt" \
        --expect-domain "$MAIL_DOMAIN" \
        --expect-selector "$SELECTOR"; then
        say "against the key the relay generated and prints for publication"
    else
        fail "the delivered message's signature does not verify"
    fi
else
    fail "no accepted message was captured, so there is no signature to verify"
fi

# A signer that has stopped must defer, not deliver unsigned. Under
# `accept` the mail goes out unsigned and the first sign of it is a peer
# relay rejecting this domain days later.
# The absolute path matters: `docker exec` gets a PATH without
# /command, so a bare `s6-svc` is "not found" and a fallback would
# quietly test something else.
say "stopping the signer"
if ! in_relay /command/s6-svc -d /run/service/opendkim; then
    fail "could not stop the opendkim service"
fi
# Poll rather than sleep. The listening socket outlives the process by
# under a second, and a fixed wait is either a flake or dead time.
stopped=""
for _ in $(seq 1 15); do
    if ! port_open 8891; then
        stopped=yes
        break
    fi
    sleep 1
done
if [ -z "$stopped" ]; then
    fail "the signer was told to stop and is still accepting on 8891"
fi

in_relay sh -c ': > /tmp/captured.eml; chmod 666 /tmp/captured.eml'
verdict="$(filter --port 10026 --from "user@$MAIL_DOMAIN" --to "dest@$MAIL_DOMAIN" \
    --body encrypted --tag UNSIGNED-OUT)"
if [ "${verdict:0:1}" = "4" ] || [[ "$verdict" == *" 4"[0-9][0-9]" "* ]]; then
    say "with the signer stopped, mail is deferred: $verdict"
else
    fail "with the signer stopped the relay answered ${verdict:-nothing}, not a 4xx"
fi

if [ "$(captured_bytes)" -eq 0 ]; then
    say "and nothing was delivered unsigned"
else
    fail "a message was delivered while the signer was stopped"
fi

say "restarting the signer"
if ! in_relay /command/s6-svc -u /run/service/opendkim; then
    fail "could not restart the opendkim service"
fi
sleep 5

# Restart and re-test, so the deferral above is attributable to the
# signer being stopped rather than to anything else that may have gone
# wrong by then.
in_relay sh -c ': > /tmp/captured.eml; chmod 666 /tmp/captured.eml'
verdict="$(filter --port 10026 --from "user@$MAIL_DOMAIN" --to "dest@$MAIL_DOMAIN" \
    --body encrypted --tag RESUMED)"
if [[ "$verdict" == *" 250 "* ]]; then
    say "with the signer back, mail flows again: $verdict"
else
    fail "the relay did not recover after the signer restarted: ${verdict:-no reply}"
fi

# Postfix's own bounces go out signed too, as upstream's relay signs them:
# a peer that checks DKIM would refuse them otherwise. One recipient is
# routed to Postfix's error transport, so the relay accepts and signs the
# message, delivery fails at once, and the bounce to the sender lands in
# the capture file.
in_relay sh -c 'postconf -e "transport_maps=inline:{bounce-me@'"$MAIL_DOMAIN"'=error:5.1.1}"
                postfix reload
                : > /tmp/captured.eml; chmod 666 /tmp/captured.eml' >/dev/null 2>&1
sleep 2
verdict="$(filter --port 10026 --from "user@$MAIL_DOMAIN" --to "bounce-me@$MAIL_DOMAIN" \
    --body encrypted --tag BOUNCE)"
for _ in $(seq 1 15); do
    in_relay grep -q '^Content-Type: multipart/report' /tmp/captured.eml 2>/dev/null && break
    sleep 1
done
docker cp "$CONTAINER:/tmp/captured.eml" "$WORKDIR/bounce.eml" >/dev/null 2>&1
if [[ "$verdict" != *" 250 "* ]]; then
    fail "the message meant to bounce was not accepted: ${verdict:-nothing}"
elif ! grep -q '^Content-Type: multipart/report' "$WORKDIR/bounce.eml" 2>/dev/null; then
    fail "no bounce reached the capture file"
elif python3 scripts/verify-dkim.py \
    --message "$WORKDIR/bounce.eml" \
    --key-txt "$WORKDIR/$SELECTOR.txt" \
    --expect-domain "$MAIL_DOMAIN" \
    --expect-selector "$SELECTOR" >/dev/null 2>&1; then
    say "the relay's own bounce is signed, and the signature verifies"
else
    fail "the relay's own bounce carries no valid signature"
fi
in_relay sh -c 'postconf -X transport_maps; postfix reload' >/dev/null 2>&1

# ..... THREE: THE SUBMISSION CHECKS .....

sleep 5   # the sections above spend from the same rate-limit bucket
printf '\n== the submission checks ==\n'

# A member who could log in on port 25 would send past the sender binding
# and every check below, so only 465 may offer AUTH. An empty reply is a
# failure too: a missing AUTH line proves nothing if EHLO never answered.
ehlo_after_tls() {
    in_relay sh -c "(sleep 1; printf 'EHLO probe.example\r\n'; sleep 1; printf 'QUIT\r\n') |
        timeout 6 openssl s_client $1 -connect 127.0.0.1:$2 -quiet 2>/dev/null"
}
ehlo_25="$(ehlo_after_tls '-starttls smtp' 25)"
ehlo_465="$(ehlo_after_tls '' 465)"
if ! grep -q '^250 ' <<<"$ehlo_25" || ! grep -q '^250 ' <<<"$ehlo_465"; then
    fail "EHLO after TLS got no reply (port 25: ${#ehlo_25} bytes, 465: ${#ehlo_465})"
elif grep -q '^250.AUTH' <<<"$ehlo_25"; then
    fail "port 25 offers AUTH after STARTTLS, so a member could send there unchecked"
elif ! grep -q '^250.AUTH' <<<"$ehlo_465"; then
    fail "port 465 offers no AUTH, so no member could send"
else
    say "only the submission port offers AUTH"
fi

# Both listeners advertise upstream Chatmail's default message ceiling,
# exactly, so a peer's message within it is not refused here.
if grep -q -E '^250.SIZE 52428800[[:space:]]*$' <<<"$ehlo_25" \
    && grep -q -E '^250.SIZE 52428800[[:space:]]*$' <<<"$ehlo_465"; then
    say "both listeners advertise the 50 MiB ceiling"
else
    fail "a listener advertises another ceiling than 52428800 (port 25:" \
        "$(grep -o 'SIZE [0-9]*' <<<"$ehlo_25"), 465: $(grep -o 'SIZE [0-9]*' <<<"$ehlo_465"))"
fi

verdict="$(filter --port 10026 --body encrypted --tag OUT-MISMATCH \
    --from user@$MAIL_DOMAIN --header-from other@$MAIL_DOMAIN)"
if [[ "$verdict" == *" 550 "* ]]; then
    say "a submission whose From disagrees with the envelope is refused"
else
    fail "a mismatched From was not refused on submission: ${verdict:-nothing}"
fi

# Burst is 3, so the fourth in a row must be refused, and at MAIL FROM
# rather than after the body.
#
# The whole burst runs inside one `docker exec`, because one exec per
# message costs about a second and the bucket refills once a second: the
# limiter would keep pace with the test and never fire. It also uses a
# sender of its own, since the bucket is keyed on the envelope sender
# and the sections above spend from `user@`.
burst="$(in_relay sh -c '
    for i in 1 2 3 4 5 6; do
        printf "%d " "$i"
        perl /tmp/smtp-submit.pl --host 127.0.0.1 --port 10026 \
            --from ratelimit@'"$MAIL_DOMAIN"' --to dest@'"$MAIL_DOMAIN"' \
            --body encrypted --tag "RATE$i" 2>&1 | tail -1
    done')"
limited="$(echo "$burst" | awk '/ 450 / { print $1; exit }')"
if [[ -n "$limited" ]]; then
    step_name="$(echo "$burst" | awk '/ 450 / { print $2; exit }')"
    say "the rate limit refuses submission $limited, at the $step_name step"
else
    fail "six submissions in a row were all accepted with a burst of 3"
    printf '%s\n' "$burst" | sed 's/^/      /' >&2
fi

# ..... FOUR: INBOUND DKIM VERIFICATION .....

printf '\n== inbound DKIM verification ==\n'

# A relay with no domain has no zone to publish a key in, so the stub
# serves the relay's own record and the message it signed is replayed
# as if a peer had sent it. That is a real signature over a real body
# checked against the real key, with only the DNS standing in.
docker cp scripts/fixtures/dns-stub.pl "$CONTAINER:/tmp/dns-stub.pl" >/dev/null
in_relay sh -c '
    value=$(perl -0777 -ne "my @q = /\"([^\"]*)\"/g; print join(q{}, @q)" \
        /etc/opendkim/keys/'"$MAIL_DOMAIN"'/'"$SELECTOR"'.txt)
    nohup perl /tmp/dns-stub.pl \
        --record "'"$SELECTOR"'._domainkey.'"$MAIL_DOMAIN"'=$value" \
        --bind 127.0.0.1 --port 5353 >/tmp/dns-stub.log 2>&1 &
' >/dev/null 2>&1
sleep 2

# The stub speaks UDP, so a TCP connect is no test of it.
if ! in_relay grep -q "listening" /tmp/dns-stub.log 2>/dev/null; then
    fail "the DNS stub did not start, so nothing below tests verification"
fi

# The stand-in peer goes on the allowlist, or the filter would refuse
# every message below before OpenDKIM saw it.
allow_peers "$MAIL_DOMAIN"

# A fresh signed message: submitted on the outgoing port so the relay
# signs it, then replayed on the incoming one as if a peer had sent it.
sleep 6   # let the rate limit above recover
in_relay sh -c 'postsuper -d ALL >/dev/null 2>&1
                : > /tmp/captured.eml
                chmod 666 /tmp/captured.eml'
filter --port 10026 --from "user@$MAIL_DOMAIN" --to "dest@$MAIL_DOMAIN" \
    --body encrypted --tag TOSIGN >/dev/null
sleep 4
if [ "$(captured_bytes)" -eq 0 ]; then
    fail "no signed message was captured to replay"
fi
# The changed byte is in the last line of smtp-submit.pl's ciphertext, inside
# the encrypted data packet, and the armour's checksum line goes with it,
# since the filter would refuse a checksum that no longer matches: the filter
# still passes the message, so only the signature can refuse it.
in_relay sh -c 'sed "/^Return-Path:/d" /tmp/captured.eml > /tmp/replay.eml
                sed "s/z4kgkIr9/z4kgkIr8/; /^=rS9G/d" /tmp/replay.eml > /tmp/corrupt.eml
                cmp -s /tmp/replay.eml /tmp/corrupt.eml && echo "corrupt.eml is unchanged" >&2'

verdict="$(filter --port 25 --from "user@$MAIL_DOMAIN" --to "dest@$MAIL_DOMAIN" \
    --message /tmp/replay.eml)"
if [[ "$verdict" == *" 250 "* ]]; then
    say "a peer message whose signature verifies is accepted"
else
    fail "a validly signed message was refused: ${verdict:-nothing}"
fi

verdict="$(filter --port 25 --from "user@$MAIL_DOMAIN" --to "dest@$MAIL_DOMAIN" \
    --message /tmp/corrupt.eml)"
if [[ "$verdict" == *" 550 "*DKIM* ]]; then
    say "one changed byte in the body makes it refuse: $verdict"
else
    fail "a corrupted body was not refused: ${verdict:-nothing}"
fi

verdict="$(filter --port 25 --from "user@$MAIL_DOMAIN" --to "dest@$MAIL_DOMAIN" \
    --body encrypted --tag UNSIGNED)"
if [[ "$verdict" == *" 550 "* ]]; then
    say "an unsigned peer message is refused: $verdict"
else
    fail "an unsigned peer message was accepted: ${verdict:-nothing}"
fi

# OpenDKIM accepts a message when any one signature verifies. Shown here
# on the shipped binary, with a bogus aligned signature before the real
# one: accepted. That is why the filter holds every signature to the From
# domain, so the real one beside a signature claiming another domain is
# refused.
bogus_sig="DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/simple; d=$MAIL_DOMAIN; s=$SELECTOR;"
bogus_sig+=" h=from; bh=AAAA; b=AAAA"
other_sig="DKIM-Signature: v=1; a=rsa-sha256; d=other.example; s=x; h=from; bh=AAAA; b=AAAA"
in_relay sh -c "sed '1i $bogus_sig' /tmp/replay.eml > /tmp/bogus-first.eml
                sed '1i $other_sig' /tmp/replay.eml > /tmp/two-domains.eml"
verdict="$(filter --port 25 --from "user@$MAIL_DOMAIN" --to "dest@$MAIL_DOMAIN" \
    --message /tmp/bogus-first.eml)"
if [[ "$verdict" == *" 250 "* ]]; then
    say "OpenDKIM accepts when any one signature verifies, a bogus one beside it"
else
    fail "a bogus signature beside a valid one was refused; OpenDKIM changed: ${verdict:-nothing}"
fi
verdict="$(filter --port 25 --from "user@$MAIL_DOMAIN" --to "dest@$MAIL_DOMAIN" \
    --message /tmp/two-domains.eml)"
if [[ "$verdict" == *" 550 "*"does not match the From domain"* ]]; then
    say "a second signature claiming another domain is refused"
else
    fail "a signature for another domain beside the valid one passed: ${verdict:-nothing}"
fi

# OpenDKIM accepts, unverified, a message whose From its parser cannot
# read, whatever it is told to do with unsigned mail: shown by sending one
# straight to its listener, behind the filter. The filter refuses such a
# From before OpenDKIM sees it. The first case tests OpenDKIM, not the
# relay, so its failure means a stricter OpenDKIM.
bad_from="(a(b) <user@$MAIL_DOMAIN>"
verdict="$(filter --port 10028 --from "user@$MAIL_DOMAIN" --to "dest@$MAIL_DOMAIN" \
    --body encrypted --tag BADFROM-DIRECT --raw-from "$bad_from")"
if [[ "$verdict" == *" 250 "* ]]; then
    say "OpenDKIM alone accepts an unsigned message whose From it cannot read"
else
    fail "precondition broken, not the relay: OpenDKIM alone now refuses an unsigned" \
        "message whose From it cannot read, so this case no longer shows the filter's" \
        "check is needed: ${verdict:-nothing}"
fi
verdict="$(filter --port 25 --from "user@$MAIL_DOMAIN" --to "dest@$MAIL_DOMAIN" \
    --body encrypted --tag BADFROM --raw-from "$bad_from")"
if [[ "$verdict" == *" 550 "*"cannot be read"* ]]; then
    say "the filter refuses that From on arrival"
else
    fail "a From OpenDKIM cannot read was not refused: ${verdict:-nothing}"
fi

# Without this the three above would pass just as well against a
# verifier refusing everything for an unrelated reason.
if in_relay grep -q "answered" /tmp/dns-stub.log; then
    say "and the key came from the stub, so the signature was really checked"
else
    fail "the stub was never queried; the verifier is not resolving through it"
fi

# The strip, which needs a message that also passes verification and the
# allowlist: a listed peer's valid signature with an envelope sender that
# disagrees with From. Section FIVE refuses the same message once its
# From domain is off the allowlist.
in_relay sh -c ': > /tmp/captured.eml; chmod 666 /tmp/captured.eml'
verdict="$(filter --port 25 --from "other@$MAIL_DOMAIN" --to "dest@$MAIL_DOMAIN" \
    --message /tmp/replay.eml)"
sleep 4
if [[ "$verdict" == *" 250 "* ]] \
    && in_relay grep -q "^Return-Path: <MAILER-DAEMON>" /tmp/captured.eml; then
    say "a listed peer's message whose From disagrees is kept, with the sender stripped"
else
    fail "an incoming mismatch was not stripped: ${verdict:-nothing}"
fi

# ..... FIVE: THE INBOUND ALLOWLIST .....

printf '\n== the inbound allowlist ==\n'

# From any host, Postfix's sender map admits the null sender and a listed
# peer's address as envelope sender, as `permit_mynetworks` admits all mail
# from here, so in both cases the filter is the only check. The replayed
# message carries a signature that verifies and names its From domain, the
# stand-in's, so with that domain off the allowlist nothing else can refuse
# it.
allow_peers peer.localhost
in_relay sh -c 'postsuper -d ALL >/dev/null 2>&1
                : > /tmp/captured.eml
                chmod 666 /tmp/captured.eml'
for sender in "" "someone@peer.localhost"; do
    verdict="$(filter --port 25 --from "$sender" --to "dest@$MAIL_DOMAIN" \
        --message /tmp/replay.eml)"
    if [[ "$verdict" == *" 550 "*"not on this relay's allowlist"* ]]; then
        say "signed mail from a domain off the allowlist is refused, sent from <$sender>"
    else
        fail "mail off the allowlist sent from <$sender> was not refused: ${verdict:-nothing}"
    fi
done
sleep 4
if [ "$(captured_bytes)" -eq 0 ]; then
    say "and none of it was delivered"
else
    fail "mail from a domain off the allowlist was delivered"
fi

# A listed peer's own bounce: the one the relay sent in section TWO, From
# its mailer daemon at the stand-in's domain and signed for it, replayed
# with the null sender a bounce carries.
allow_peers peer.localhost "$MAIL_DOMAIN"
in_relay sh -c 'postsuper -d ALL >/dev/null 2>&1
                : > /tmp/captured.eml
                chmod 666 /tmp/captured.eml'
if ! grep -q '^Content-Type: multipart/report' "$WORKDIR/bounce.eml" 2>/dev/null; then
    fail "section TWO captured no bounce to replay as a peer's"
else
    docker cp "$WORKDIR/bounce.eml" "$CONTAINER:/tmp/bounce-captured.eml" >/dev/null
    in_relay sh -c "sed '1{/^Return-Path:/d;}' /tmp/bounce-captured.eml > /tmp/peer-bounce.eml"
    verdict="$(filter --port 25 --from "" --to "dest@$MAIL_DOMAIN" \
        --message /tmp/peer-bounce.eml)"
    sleep 4
    if [[ "$verdict" == *" 250 "* ]] \
        && in_relay grep -q '^Content-Type: multipart/report' /tmp/captured.eml; then
        say "a listed peer's own bounce still arrives"
    else
        fail "a listed peer's signed bounce did not arrive: ${verdict:-nothing}"
    fi
fi

# Unsigned, From a listed domain, below a line that is not a header field.
# The filter's parser reads past such a line; Postfix ends the headers
# there and reads the rest as body, so OpenDKIM gets no From, and the
# Resent-From above keeps Postfix from adding one. Shown accepted straight
# on OpenDKIM's listener, behind the filter, and refused on arrival. As in
# section FOUR, the first case tests OpenDKIM, not the relay.
in_relay sh -c "{
    printf '%s\n' 'Resent-From: <x@evil.example>' 'X-Junk' \
        'From: <alice@peer.localhost>' 'To: <dest@$MAIL_DOMAIN>'
    sed -n '/^Content-Type: multipart\/encrypted/,\$p' /tmp/replay.eml
} > /tmp/junk-line.eml"
verdict="$(filter --port 10028 --from "" --to "dest@$MAIL_DOMAIN" \
    --message /tmp/junk-line.eml)"
if [[ "$verdict" == *" 250 "* ]]; then
    say "OpenDKIM alone accepts an unsigned message whose From Postfix reads as body"
else
    fail "precondition broken, not the relay: OpenDKIM alone now refuses an unsigned" \
        "message whose From Postfix reads as body, so this case no longer shows the" \
        "filter's check is needed: ${verdict:-nothing}"
fi
verdict="$(filter --port 25 --from "" --to "dest@$MAIL_DOMAIN" \
    --message /tmp/junk-line.eml)"
if [[ "$verdict" == *" 550 "*"header is malformed"* ]]; then
    say "the filter refuses a From that Postfix would read as body"
else
    fail "a From below a line that is not a header field was not refused: ${verdict:-nothing}"
fi

# ..... SIX: SENDING TO ANOTHER RELAY .....

printf '\n== sending to another relay ==\n'

# The roots the relay verifies peers against are the image's own, read
# from a file no volume covers.
roots="$(in_relay sh -c \
    'f="$(postconf -h smtp_tls_CAfile)"; echo "$f"; grep -c "BEGIN CERTIFICATE" "$f"' 2>/dev/null)"
if [[ "$(head -1 <<<"$roots")" == "/etc/postfix/peer-roots.pem" ]] \
    && [ "$(tail -1 <<<"$roots")" -gt 100 ] 2>/dev/null; then
    say "peers are verified against the image's roots: $(tail -1 <<<"$roots") certificates"
else
    fail "the roots peers are verified against are not the image's: ${roots:-nothing}"
fi

# The peer is this relay again, on a second listener greeting under
# another name, since Postfix will not deliver to itself. It serves the
# relay's own certificate, signed by the CA the entrypoint generated,
# which the roots do not hold, and is reached as `[chat.localhost]:2525`
# so the name checked is the one the certificate carries; as
# `[localhost]:2525`, a name it does not carry. Host lookup is native
# alone: no DNS answers for these names, and a failing resolver would
# read as a TLS fault. `--add-host` maps the first.
in_relay sh -c '
    postconf -M "2525/inet=2525 inet n - n - - smtpd -o myhostname=relay-peer.localhost"
    maps="peer.localhost=smtp:['"$MAIL_DOMAIN"']:2525, wrongname.localhost=smtp:[localhost]:2525"
    postconf -e "transport_maps=inline:{$maps}" "smtp_host_lookup=native"
    postsuper -d ALL
    postfix reload' >/dev/null 2>&1
sleep 2

# The last delivery attempt logged for recipient $1, read from a file for
# the reason given in section ONE.
peer_status() {
    docker logs "$CONTAINER" >"$WORKDIR/relay.log" 2>&1
    grep "to=<$1>.*status=" "$WORKDIR/relay.log" | tail -1
}

# On the path a member's mail takes: the filter, then the re-injection
# listener, which has to relay it without a SASL login.
verdict="$(filter --port 10026 --from "outbound@$MAIL_DOMAIN" --to someone@peer.localhost \
    --body encrypted --tag OUTBOUND)"
if [[ "$verdict" == *" 250 "* ]]; then
    say "a message to another relay is accepted for delivery: $verdict"
else
    fail "a message to another relay was refused: ${verdict:-nothing}"
fi

status=""
for _ in $(seq 1 15); do
    status="$(peer_status someone@peer.localhost)"
    [ -n "$status" ] && break
    sleep 1
done
if [[ "$status" == *"status=deferred (Server certificate not verified)"* ]]; then
    say "a peer whose certificate does not verify is not sent the message; it waits"
else
    fail "a peer with an unverifiable certificate was not refused: ${status:-no attempt logged}"
fi

# With the CA among the roots `smtp_tls_CAfile` reads, the same peer is
# reached: its refusal of a recipient it does not host comes back from
# RCPT TO, which only a verified connection gets to send.
in_relay sh -c 'cat /etc/ssl/chatmail-ca/ca.crt >> /etc/postfix/peer-roots.pem
                postfix reload
                postqueue -f' >/dev/null 2>&1
for _ in $(seq 1 15); do
    status="$(peer_status someone@peer.localhost)"
    [[ "$status" == *"status=bounced"* ]] && break
    sleep 1
done
bounced="status=bounced (host ${MAIL_DOMAIN}[127.0.0.1] said: "
if [[ "$status" == *"$bounced"*"(in reply to RCPT TO command))"* ]]; then
    say "a peer whose certificate verifies is reached"
else
    fail "a peer with a verifiable certificate was not reached: ${status:-no attempt logged}"
fi

# The same peer and CA under a name its certificate does not carry: the
# certificate is valid, but not for the host this relay meant to reach.
verdict="$(filter --port 10026 --from "outbound@$MAIL_DOMAIN" --to someone@wrongname.localhost \
    --body encrypted --tag WRONGNAME)"
status=""
for _ in $(seq 1 15); do
    status="$(peer_status someone@wrongname.localhost)"
    [ -n "$status" ] && break
    sleep 1
done
if [[ "$status" == *"status=deferred (Server certificate not verified)"* ]]; then
    say "a peer whose certificate names another host is not sent the message"
else
    fail "a peer was sent mail under a name its certificate lacks:" \
        "${status:-no attempt logged} (${verdict:-not accepted})"
fi

# ..... SEVEN: THE MAP THE SIDECAR WRITES .....

printf '\n== the allowlist the sidecar writes ==\n'

# Every case above writes the sender-domain map by hand. Here the sidecar
# writes it from an allowlist served on loopback, and mail from a domain
# only that write lists must be delivered, which needs filtermail, under
# its own user, to read the map. Under umask 022 a new file is readable by
# all whether or not the sidecar sets its mode, so it runs under 077,
# started by hand once the supervised one has stopped.
#
# The stand-in peer is this relay's own domain, which the transport map
# the sidecar writes would route out by SMTP. main.cf has named no file
# map since section TWO dropped `transport_maps`; dropping section SIX's
# inline one leaves it naming none, so the mail is delivered here.
sender_map=/etc/postfix/noombat_sender_domains
allow_peers peer.localhost
in_relay sh -c 'postconf -X transport_maps; postfix reload' >/dev/null 2>&1
inode_before="$(in_relay stat -c %i "$sender_map")"

docker cp scripts/fixtures/http-stub.pl "$CONTAINER:/tmp/http-stub.pl" >/dev/null
allowlist="{\"domains\": [\"peer.localhost\", \"$MAIL_DOMAIN\"]}"
in_relay sh -c 'nohup perl /tmp/http-stub.pl --path /chatmail-allowlist.json \
    --body "$1" --port 8099 >/tmp/http-stub.log 2>&1 &' sh "$allowlist" >/dev/null 2>&1
for _ in $(seq 1 10); do
    in_relay grep -q "listening" /tmp/http-stub.log 2>/dev/null && break
    sleep 1
done

if ! in_relay /command/s6-svc -d /run/service/chatmail-admin; then
    fail "could not stop the chatmail-admin service"
fi
stopped=""
for _ in $(seq 1 15); do
    if ! port_open 9100; then
        stopped=yes
        break
    fi
    sleep 1
done
if [ -z "$stopped" ]; then
    fail "the supervised sidecar was told to stop and still accepts on 9100"
fi
in_relay sh -c 'umask 077
    CHATMAIL_ALLOWLIST_URL=http://127.0.0.1:8099/chatmail-allowlist.json \
        RUST_LOG=info NO_COLOR=1 nohup /usr/local/bin/noombat-chatmail-admin \
        >/tmp/sidecar.log 2>&1 &' >/dev/null 2>&1

rewritten=""
for _ in $(seq 1 30); do
    if in_relay grep -q "allowlist maps regenerated" /tmp/sidecar.log 2>/dev/null; then
        rewritten=yes
        break
    fi
    sleep 1
done
if [ -n "$rewritten" ]; then
    say "the sidecar, under umask 077, fetched the allowlist and rewrote the map"
else
    fail "the sidecar never rewrote the map from the allowlist served to it"
    in_relay sh -c 'tail -5 /tmp/sidecar.log /tmp/http-stub.log' >&2
fi

# A map written over in place could be read half written, refusing the
# peers not yet in it.
inode_after="$(in_relay stat -c %i "$sender_map")"
if [ -n "$inode_before" ] && [ -n "$inode_after" ] && [ "$inode_after" != "$inode_before" ] \
    && ! in_relay test -e "$sender_map.new"; then
    say "as a new file renamed into place"
else
    fail "the map was not renamed into place: inode $inode_before," \
        "then ${inode_after:-none}, or its partial file was left behind"
fi

sleep 2   # the sidecar's reload
in_relay sh -c 'postsuper -d ALL >/dev/null 2>&1
                : > /tmp/captured.eml
                chmod 666 /tmp/captured.eml'
verdict="$(filter --port 25 --from "" --to "dest@$MAIL_DOMAIN" --message /tmp/replay.eml)"
sleep 4
delivered="$(captured_bytes)"
mode="$(in_relay stat -c '%a %U' "$sender_map")"
if [[ "$verdict" == *" 250 "* ]] && [ "${delivered:-0}" -gt 0 ]; then
    say "and filtermail reads it (mode $mode): mail from a domain only it lists is delivered"
else
    fail "mail from a domain the sidecar listed was not delivered (map mode $mode):" \
        "${verdict:-nothing}"
fi


# ..... VERDICT .....

printf '\n'
if [ "$FAILURES" -gt 0 ]; then
    printf '::error::%d relay invariant failure(s)\n' "$FAILURES" >&2
    docker logs "$CONTAINER" 2>&1 | tail -40 >&2
    exit 1
fi

say "the relay carries only encrypted mail, signs what it carries," \
    "and sends it only over verified TLS"
