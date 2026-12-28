#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
#
# Reject physical-direction utilities in markup, and physical-direction
# properties in stylesheets.
#
# `ml-4` is always a left margin; `ms-4` is a margin on the side the text
# starts, which follows the `dir` attribute. Nothing in a right-to-left
# locale rewrites the first form, so a page written with it stays
# left-to-right while its text runs the other way.
#
# This gate exists because the convention is invisible: both forms
# compile, render and pass every other check, so the only thing keeping a
# page consistent is whether the person writing it happened to know.
#
# Usage: check-logical-properties.sh [DIR...]
#        Defaults to the template tree and the island sources. The
#        folders must hold markup and stylesheets between them.
#
# Exit 0 clean, 1 violations found, 2 no markup or no stylesheet found, or
# a stylesheet that could not be read.

set -eu

if [ "$#" -gt 0 ]; then
    DIRS="$*"
else
    DIRS="crates/noombat-api/templates frontend/src"
fi

for d in $DIRS; do
    if [ ! -d "$d" ]; then
        echo "::error::directory not found: $d" >&2
        exit 1
    fi
done

# shellcheck disable=SC2086
FILES=$(find $DIRS -type f \( -name '*.html' -o -name '*.ts' -o -name '*.tsx' \) -print | sort)
COUNT=$(printf '%s\n' "$FILES" | grep -c . || true)

# A scan that reaches no file would otherwise read as a clean tree.
if [ "$COUNT" -eq 0 ]; then
    echo "::error::no markup found under $DIRS, so this check proves nothing" >&2
    exit 2
fi

# The physical half of each pair, and the logical utility to use instead.
# `mr`/`pr` are the end side and `ml`/`pl` the start side, which is why
# the replacement is not a rename of the same letter.
RULES="ml-:ms- mr-:me- pl-:ps- pr-:pe- text-left:text-start text-right:text-end"

VIOLATIONS=0
for rule in $RULES; do
    physical=${rule%%:*}
    logical=${rule##*:}

    # A utility ends at a quote or whitespace, and may carry a variant
    # prefix (`hover:`, `md:`). Matching the bare token would also match
    # the middle of a longer class, so the boundary is explicit.
    case "$physical" in
        *-) pattern="(^|[\"' ])([a-z-]+:)?${physical}[0-9a-z.]+" ;;
        *)  pattern="(^|[\"' ])([a-z-]+:)?${physical}([\"' ]|$)" ;;
    esac

    hits=$(printf '%s\n' "$FILES" | while IFS= read -r f; do
        [ -n "$f" ] || continue
        grep -HnE "$pattern" "$f" || true
    done)

    if [ -n "$hits" ]; then
        echo "::error::physical-direction utility ${physical} (use ${logical})"
        printf '%s\n' "$hits" | sed 's/^/    /'
        VIOLATIONS=$((VIOLATIONS + 1))
    else
        echo "  ok  ${physical} (use ${logical}): none found"
    fi
done

# Stylesheets: the physical properties and values, and the logical forms
# to use instead. A pattern starts where a declaration can (after `{`,
# `;` or whitespace) and names a property with its colon, so a selector
# or a value such as `transition: left` does not match. Comments are
# blanked first, keeping their lines, so a comment cannot break the rule.
#
# Not checked: text inside strings, a `var()` standing for several values,
# and transforms, which have no logical form: a `translateX` beside a
# logical offset needs a `[dir="rtl"]` rule of its own, as the chat's
# drawer has.
# shellcheck disable=SC2086
CSS=$(find $DIRS -type f -name '*.css' -print | sort)
CSS_COUNT=$(printf '%s\n' "$CSS" | grep -c . || true)

if [ "$CSS_COUNT" -eq 0 ]; then
    echo "::error::no stylesheet found under $DIRS, so this check proves nothing" >&2
    exit 2
fi

# Prints a stylesheet with its comments blanked and its lines kept. Perl
# opens the file itself because `perl -p`, given a file it cannot open,
# only warns and exits 0, which would pass the file unread.
# shellcheck disable=SC2016
BLANK='open(my $fh, "<", $ARGV[0]) or die "$ARGV[0]: $!\n";
local $/; my $s = <$fh>; defined $s or die "$ARGV[0]: $!\n";
$s =~ s{/\*.*?\*/}{$& =~ s/[^\n]/ /gr}gse; print $s;'

blank_comments() {
    perl -e "$BLANK" "$1" || {
        echo "::error::could not read $1" >&2
        return 2
    }
}

TAB=$(printf '\t')
while IFS="$TAB" read -r pattern logical; do
    [ -n "$pattern" ] || continue
    hits=$(printf '%s\n' "$CSS" | while IFS= read -r f; do
        [ -n "$f" ] || continue
        blanked=$(blank_comments "$f") || exit 2
        printf '%s\n' "$blanked" | grep -nE "(^|[;{[:space:]])${pattern}" |
            while IFS= read -r line; do printf '%s:%s\n' "$f" "$line"; done
    done) || exit 2
    if [ -n "$hits" ]; then
        echo "::error::physical-direction property (use ${logical})"
        printf '%s\n' "$hits" | sed 's/^/    /'
        VIOLATIONS=$((VIOLATIONS + 1))
    else
        echo "  ok  ${logical}: no physical form found"
    fi
done <<EOF
(scroll-)?(margin|padding)-(left|right)[[:space:]]*:	the -inline-start and -inline-end forms
border-(left|right)(-[a-z]+)?[[:space:]]*:	border-inline-start and border-inline-end
(left|right)[[:space:]]*:	inset-inline-start and inset-inline-end
text-align(-last)?[[:space:]]*:[[:space:]]*(left|right)	start and end
justify-(content|items|self)[[:space:]]*:([^;}]*[^-_a-z0-9])?(left|right)	start and end
(float|clear)[[:space:]]*:[[:space:]]*(left|right)	float and clear: inline-start and inline-end
border-(top|bottom)-(left|right)-radius[[:space:]]*:	border-start-start-radius and its kin
EOF

# Shorthands that list sides or corners in a fixed physical order:
# `margin: 0 1rem 0 0` gives the right side second and the left last, and
# `border-radius` runs clockwise from the top-left corner. Either is safe
# only while its left and right match; otherwise the logical longhands
# say which side is meant. Values are compared as written.
# shellcheck disable=SC2016
SIDES='my $f = shift; local $/; $_ = <STDIN>;
sub parts {
    my ($s, $sep) = @_;
    my @out; my $cur = ""; my $depth = 0;
    for my $ch (split //, $s) {
        $depth++ if $ch eq "(";
        $depth-- if $ch eq ")";
        if ($depth == 0 && ($sep eq " " ? $ch =~ /\s/ : $ch eq $sep)) {
            push @out, $cur; $cur = ""; next;
        }
        $cur .= $ch;
    }
    push @out, $cur;
    return grep { length } map { s/^\s+|\s+$//gr } @out;
}
while (/(?:^|[;{\s])
        ((?:scroll-)?(?:margin|padding)|inset|border-(?:width|style|color|radius))
        \s*:([^;{}]*)/gx) {
    my ($prop, $value, $at) = ($1, $2, $-[1]);
    $value =~ s/!\s*important\s*$//i;
    my $same = 1;
    if ($prop eq "border-radius") {
        for my $axis (parts($value, "/")) {
            my @c = parts($axis, " ");
            @c = @c == 1 ? (@c) x 4 : @c == 2 ? (@c, @c) : @c == 3 ? (@c, $c[1]) : @c;
            $same &&= $c[0] eq $c[1] && $c[2] eq $c[3];
        }
    } else {
        my @v = parts($value, " ");
        $same = !(@v == 4 && $v[1] ne $v[3]);
    }
    next if $same;
    my $line = 1 + (substr($_, 0, $at) =~ tr/\n//);
    (my $shown = "$prop:$value") =~ s/\s+/ /g;
    print "$f:$line:$shown\n";
}'

hits=$(printf '%s\n' "$CSS" | while IFS= read -r f; do
    [ -n "$f" ] || continue
    blanked=$(blank_comments "$f") || exit 2
    printf '%s\n' "$blanked" | perl -e "$SIDES" "$f" || exit 2
done) || exit 2
if [ -n "$hits" ]; then
    echo "::error::shorthand whose left and right differ (use the logical longhands)"
    printf '%s\n' "$hits" | sed 's/^/    /'
    VIOLATIONS=$((VIOLATIONS + 1))
else
    echo "  ok  shorthands: left and right match throughout"
fi

# Vite's CSS minifier rewrites `:dir(rtl)` as a list of right-to-left
# languages, which follows `lang`, not the `dir` the server puts on
# <html>, so the two can disagree; `[dir="rtl"]` reads the attribute.
hits=$(printf '%s\n' "$CSS" | while IFS= read -r f; do
    [ -n "$f" ] || continue
    blanked=$(blank_comments "$f") || exit 2
    printf '%s\n' "$blanked" | grep -nF ':dir(' |
        while IFS= read -r line; do printf '%s:%s\n' "$f" "$line"; done
done) || exit 2
if [ -n "$hits" ]; then
    echo "::error:::dir() in a stylesheet (use [dir=\"rtl\"])"
    printf '%s\n' "$hits" | sed 's/^/    /'
    VIOLATIONS=$((VIOLATIONS + 1))
else
    echo "  ok  [dir=\"rtl\"]: no :dir() found"
fi

if [ "$VIOLATIONS" -gt 0 ]; then
    echo "::error::${VIOLATIONS} physical-direction rule(s) broken" >&2
    exit 1
fi

echo "Scanned $COUNT markup file(s) and $CSS_COUNT stylesheet(s) under $DIRS:" \
    "direction is expressed logically throughout."
