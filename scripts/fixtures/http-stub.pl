#!/usr/bin/perl
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
#
# An HTTP server that answers a GET for one path with a fixed JSON body,
# and anything else with 404. It stands in for the published allowlist,
# so the admin sidecar's synchronisation can be tested with no network.
#
# Perl because the relay image has perl and no python.
#
# Usage:
#   http-stub.pl --path PATH --body TEXT [--bind ADDR] [--port N]
#
# Prints one line per request, so a test can show what was asked for.

use strict;
use warnings;
use IO::Socket::INET;

my ($path, $body);
my $bind = "127.0.0.1";
my $port = 80;

while (@ARGV) {
    my $flag = shift @ARGV;
    if ($flag eq "--path") {
        $path = shift @ARGV;
    } elsif ($flag eq "--body") {
        $body = shift @ARGV;
    } elsif ($flag eq "--bind") {
        $bind = shift @ARGV;
    } elsif ($flag eq "--port") {
        $port = shift @ARGV;
    } else {
        die "unknown option: $flag\n";
    }
}
die "--path and --body are both needed\n" unless defined $path && defined $body;

my $server = IO::Socket::INET->new(
    LocalAddr => $bind,
    LocalPort => $port,
    Proto     => "tcp",
    Listen    => 5,
    ReuseAddr => 1,
) or die "bind $bind:$port: $!\n";

# A client that hangs up before the answer must not end the server.
$SIG{PIPE} = "IGNORE";
$| = 1;
print "http-stub: listening on $bind:$port\n";

while (my $client = $server->accept) {
    my $request = <$client> // "";
    while (defined(my $line = <$client>)) {
        last if $line =~ /^\r?\n\z/;
    }
    my ($method, $target) = split " ", $request;
    $method //= "";
    $target //= "";
    my ($status, $text) =
        $method eq "GET" && $target eq $path ? ("200 OK", $body) : ("404 Not Found", "");
    print $client "HTTP/1.1 $status\r\n",
        "Content-Type: application/json\r\n",
        "Content-Length: " . length($text) . "\r\n",
        "Connection: close\r\n\r\n",
        $text;
    close $client;
    print "answered $method $target with $status\n";
}
