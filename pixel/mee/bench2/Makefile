CC = cc
CFLAGS = -O2 -Wall -Wextra
NDK_CC = $(NDK)/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android31-clang
COMMON = ../mee.c ../crypto.c
HEADERS = ../mee.h ../crypto.h

.PHONY: all android clean
all: bench2 test_mee

bench2: bench2.c $(COMMON) $(HEADERS) FORCE
	$(CC) $(CFLAGS) -std=c11 -I.. -o $@ bench2.c $(COMMON)

test_mee: ../test_mee.c $(COMMON) $(HEADERS) FORCE
	$(CC) $(CFLAGS) -std=c11 -I.. -o $@ ../test_mee.c $(COMMON)

android:
	test -n "$(NDK)" && test -x "$(NDK_CC)"
	$(MAKE) CC="$(NDK_CC)" CFLAGS="$(CFLAGS) -march=armv8.2-a+crypto" all

.PHONY: FORCE
FORCE:

clean:
	rm -f bench2 test_mee
