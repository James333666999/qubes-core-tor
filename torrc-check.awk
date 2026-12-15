# torrc-check.awk - allow-list for the extra torrc lines of the Tor gateway.
#
#   awk -f torrc-check.awk FILE      exit 0 = accepted, 1 = problems (listed on stdout)
#
# Used by mktor.sh (before it packs anything) and by qtor on the gateway (before
# it hands any line to Tor), so a hand-made volume gets no further than a
# mktor.sh one. Everything not listed here is refused: Tor can run programs
# (ClientTransportPlugin ... exec), include files (%include), open listeners
# (SocksPort, ControlPort, HiddenServicePort), change its user or write logs
# anywhere. The gateway owns those.
#
# Accepted, one per line (every key once, except Bridge: up to 32 lines):
#   UseBridges 0|1
#   StrictNodes 0|1
#   Bridge IPV4:PORT [40-HEX-FINGERPRINT]      plain bridges only (no transports are
#                                              bundled, and IPv6 is switched off)
#   EntryNodes | ExitNodes | ExcludeNodes | ExcludeExitNodes  SPEC,SPEC,...
#       SPEC = $FINGERPRINT[~|=nick] | {cc} | nickname | IPV4[/BITS]
#   ReachableAddresses [accept|reject] ADDR[:PORTS],...   ADDR = * | IPV4[/BITS]
# Keys are case-insensitive, as in Tor. Comments are whole lines starting with #.
# No backslashes, quotes, control or non-ASCII characters, at most 300 lines.
#
# Written for any POSIX awk (mawk, gawk, busybox): no regex intervals.

function fail(msg) {
	printf "line %d: %s\n", NR, msg
	bad = 1
}

function trim(s) {
	sub(/^[ \t]+/, "", s)
	sub(/[ \t]+$/, "", s)
	return s
}

function isnum(s, max) {
	return (s ~ /^(0|[1-9][0-9]*)$/ && length(s) <= 5 && s + 0 <= max)
}

function isv4(s,   a, n, i) {
	n = split(s, a, ".")
	if (n != 4) return 0
	for (i = 1; i <= 4; i++)
		if (a[i] !~ /^(0|[1-9][0-9]*)$/ || length(a[i]) > 3 || a[i] + 0 > 255) return 0
	return 1
}

# IPv4 or IPv4/bits
function isnet(s,   p, n) {
	n = split(s, p, "/")
	if (n == 1) return isv4(s)
	return (n == 2 && isv4(p[1]) && isnum(p[2], 32))
}

function ishex(s, len) {
	return (length(s) == len && s ~ /^[0-9A-Fa-f]+$/)
}

# $FP | $FP~nick | $FP=nick | {cc} | nickname | IPv4[/bits]
function nodespec(s,   p) {
	if (substr(s, 1, 1) == "$") {
		s = substr(s, 2)
		if (index(s, "~") || index(s, "=")) {
			split(s, p, "[~=]")
			return (ishex(p[1], 40) && p[2] ~ /^[A-Za-z0-9]+$/ && length(p[2]) <= 19)
		}
		return ishex(s, 40)
	}
	if (s ~ /^\{[A-Za-z?][A-Za-z?]\}$/) return 1
	if (s ~ /^[A-Za-z0-9]+$/) return (length(s) <= 19)
	return isnet(s)
}

function nodelist(v,   a, n, i) {
	n = split(v, a, ",")
	if (n < 1 || n > 64) return 0
	for (i = 1; i <= n; i++)
		if (!nodespec(trim(a[i]))) return 0
	return 1
}

# [accept|reject] (*|IPv4[/bits])[:(*|port|port-port)]
function reachable(v,   a, n, i, item, addr, ports, hp, np, npp, pr) {
	n = split(v, a, ",")
	if (n < 1 || n > 32) return 0
	for (i = 1; i <= n; i++) {
		item = trim(a[i])
		if (item ~ /^(accept|reject)[ \t]/) {
			sub(/^(accept|reject)[ \t]+/, "", item)
		}
		np = split(item, hp, ":")
		if (np > 2 || np < 1) return 0
		addr = hp[1]
		if (addr != "*" && !isnet(addr)) return 0
		if (np == 2) {
			ports = hp[2]
			if (ports == "*") continue
			npp = split(ports, pr, "-")
			if (npp == 1) {
				if (!isnum(ports, 65535) || ports + 0 < 1) return 0
			} else if (npp == 2) {
				if (!isnum(pr[1], 65535) || !isnum(pr[2], 65535)) return 0
				if (pr[1] + 0 < 1 || pr[1] + 0 > pr[2] + 0) return 0
			} else return 0
		}
	}
	return 1
}

BEGIN { bad = 0; nlines = 0 }

{
	if (++nlines > 300) { fail("more than 300 lines"); exit }
	line = $0
	if (line ~ /[^ -~\t]/) { fail("control or non-ASCII character"); next }
	if (index(line, "\\") || index(line, "\"")) { fail("backslash and quote characters are not allowed"); next }
	line = trim(line)
	if (line == "" || substr(line, 1, 1) == "#") next
	if (index(line, "#")) { fail("put comments on their own line"); next }
	gsub(/[ \t]+/, " ", line)
	sp = index(line, " ")
	if (sp == 0) { fail("'" line "' has no value"); next }
	key = tolower(substr(line, 1, sp - 1))
	val = substr(line, sp + 1)

	if (key == "usebridges" || key == "strictnodes") {
		if (val !~ /^[01]$/) fail(substr(line, 1, sp - 1) " must be 0 or 1")
	} else if (key == "bridge") {
		if (++nbridge > 32) { fail("more than 32 Bridge lines"); next }
		n = split(val, b, " ")
		if (n < 1 || n > 2) { fail("Bridge: expected IPV4:PORT [FINGERPRINT] (pluggable transports are not bundled)"); next }
		if (split(b[1], hp, ":") != 2 || !isv4(hp[1]) || !isnum(hp[2], 65535) || hp[2] + 0 < 1) { fail("Bridge: '" b[1] "' is not IPV4:PORT"); next }
		if (n == 2 && !ishex(b[2], 40)) fail("Bridge: the fingerprint must be 40 hex digits")
	} else if (key == "entrynodes" || key == "exitnodes" || key == "excludenodes" || key == "excludeexitnodes") {
		if (seen[key]++) fail(substr(line, 1, sp - 1) " is given twice")
		else if (!nodelist(val)) fail(substr(line, 1, sp - 1) ": not a list of fingerprints, {cc}, nicknames or IPv4 networks")
	} else if (key == "reachableaddresses") {
		if (seen[key]++) fail("ReachableAddresses is given twice")
		else if (!reachable(val)) fail("ReachableAddresses: expected [accept|reject] IPV4[/BITS]|*[:PORT[-PORT]|*],...")
	} else {
		fail("'" substr(line, 1, sp - 1) "' is not allowed here (allowed: UseBridges Bridge StrictNodes EntryNodes ExitNodes ExcludeNodes ExcludeExitNodes ReachableAddresses)")
	}
}

END { exit (bad ? 1 : 0) }
