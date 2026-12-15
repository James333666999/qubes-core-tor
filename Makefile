# Builds the small static helper that goes into the gateway image.
#   make          -> ./qvif
#   make strict   -> the same with -Werror (what a contributor should build with)
#   make test     -> strict build, then flow + network-namespace tests (needs root,
#                    nft, unshare, python3)
#   make clean
# Static linking matters: Tiny Core's userland has no glibc of its own to rely on.
CC     ?= cc
CFLAGS ?= -O2 -Wall -Wextra

all: qvif

qvif: qvif.c
	$(CC) $(CFLAGS) -static -o $@ $<

# -Werror only here: a newer compiler's new warning must not stop someone who just
# wants to build the image.
strict:
	$(CC) $(CFLAGS) -Werror -static -o qvif qvif.c

test: strict
	sh tests/run.sh

clean:
	rm -f qvif ov2.gz initramfs.gz

.PHONY: all strict test clean
