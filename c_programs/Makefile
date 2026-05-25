CC     = gcc
# macOS clang doesn't support -z execstack or -no-pie; use what's available
CFLAGS = -m64 -fno-stack-protector -w

all: format_string buffer_overflow

format_string: format_string.c
	$(CC) $(CFLAGS) -o format_string format_string.c

buffer_overflow: buffer_overflow.c
	$(CC) $(CFLAGS) -o buffer_overflow buffer_overflow.c -Wno-deprecated-declarations

clean:
	rm -f format_string buffer_overflow
