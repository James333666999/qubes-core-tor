#!/bin/sh
# Runs every test. Needs root (network namespaces), nft, unshare, python3, gcc, flock; cpio is
# optional (a stand-in is used without it).
# Run 'make' first, or use 'make test'.
cd "$(dirname "$0")/.." || exit 1
fail=0

echo "== qvif against a fake xenstore"
python3 tests/test_qvif.py || fail=1

echo "== qtor / mktor / fetch / build flow (real nft, stub Tor)"
unshare -n sh tests/test_flow.sh || fail=1

echo "== qvif-up / qvif-down (real nft, stub ifconfig/route)"
unshare -n sh tests/test_qvif_scripts.sh || fail=1

echo "== qinit.sh: order of events, validation (real qtor/nft, stub mount/ifconfig/route)"
unshare -n sh tests/test_qinit.sh || fail=1

echo "== firewall in three network namespaces (real kernel, forwarding off)"
unshare -n python3 tests/test_netns.py || fail=1
echo "== same, with ip_forward switched ON"
QTOR_TEST_FORWARD=1 unshare -n python3 tests/test_netns.py || fail=1

[ "$fail" -eq 0 ] && echo "ALL TESTS PASSED" || echo "TESTS FAILED"
exit $fail
