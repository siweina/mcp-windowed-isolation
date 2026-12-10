CC = gcc
CFLAGS = -O2 -Wall -Wextra -Werror
FUSE_CFLAGS = $(shell pkg-config --cflags fuse3 2>/dev/null || echo -I/usr/include/fuse3)
FUSE_LIBS = $(shell pkg-config --libs fuse3 2>/dev/null || echo -lfuse3 -lpthread)

all: s1a_windowed_fuse s1a_landlock_exec

s1a_windowed_fuse: s1a_windowed_fuse.c
	$(CC) $(CFLAGS) $(FUSE_CFLAGS) -o $@ $< $(FUSE_LIBS) -lpthread

s1a_landlock_exec: s1a_landlock_exec.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f s1a_windowed_fuse s1a_landlock_exec
