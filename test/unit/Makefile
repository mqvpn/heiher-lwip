# Unit tests for the lwIP core, written for the check framework
# (https://libcheck.github.io/check/, Debian/Ubuntu package "check").
#
#   make -C test/unit check
#   make -C test/unit check CC=clang \
#     CFLAGS="-O1 -g -fsanitize=address,undefined -fno-sanitize=alignment"

LWIPDIR := ../../src

CFLAGS ?= -O1 -g

# The warnings upstream lwIP builds its unit tests with
# (contrib/ports/Common.allports.mk and contrib/ports/unix/check/Makefile).
WARNINGS := -Wall -pedantic -Werror \
	-Wparentheses -Wsequence-point -Wswitch-default \
	-Wextra -Wundef -Wshadow -Wpointer-arith -Wcast-qual \
	-Wc++-compat -Wwrite-strings -Wold-style-definition -Wcast-align \
	-Wmissing-prototypes -Wnested-externs \
	-Wunreachable-code -Wuninitialized \
	-Wredundant-decls -Waggregate-return -Wlogical-not-parentheses \
	-Wno-error=format-extra-args
ifeq (,$(findstring clang,$(CC)))
WARNINGS += -Wlogical-op -Wc90-c99-compat -Wtrampolines
else
WARNINGS += -Wdocumentation -Wno-documentation-deprecated-sync \
	-Wno-gnu-zero-variadic-macro-arguments
endif

# This directory comes first so that its lwipopts.h, not the port's, is used.
CPPFLAGS := -I. -I$(LWIPDIR)/include -I$(LWIPDIR)/ports/include \
	-DLWIP_DEBUG -DLWIP_NOASSERT_ON_ERROR

CHECK_CFLAGS := $(shell pkg-config --cflags check)
CHECK_LIBS := $(shell pkg-config --libs check)

LWIPSRCS := $(wildcard $(LWIPDIR)/core/*.c $(LWIPDIR)/core/ipv4/*.c \
	$(LWIPDIR)/core/ipv6/*.c) $(LWIPDIR)/netif/ethernet.c
TESTSRCS := lwip_unittests.c tcp/tcp_helper.c tcp/test_tcp_in.c
HEADERS := $(wildcard *.h tcp/*.h $(LWIPDIR)/include/lwip/*.h \
	$(LWIPDIR)/include/lwip/priv/*.h $(LWIPDIR)/include/lwip/prot/*.h)

.PHONY: all check clean

all: lwip_unittests

lwip_unittests: $(LWIPSRCS) $(TESTSRCS) $(HEADERS)
	$(CC) $(CPPFLAGS) $(CHECK_CFLAGS) $(WARNINGS) $(CFLAGS) \
		-o $@ $(LWIPSRCS) $(TESTSRCS) $(LDFLAGS) $(CHECK_LIBS)

check: lwip_unittests
	./lwip_unittests

clean:
	$(RM) lwip_unittests
