CC = gcc
CFLAGS = -O2 -Wall -Wextra
FUSE_CFLAGS = $(shell pkg-config --cflags fuse3)
FUSE_LIBS   = $(shell pkg-config --libs fuse3) -lpthread

all: s03_windowed_fuse s03_landlock_exec

s03_windowed_fuse: s03_windowed_fuse.c
	$(CC) $(CFLAGS) $(FUSE_CFLAGS) -o $@ $< $(FUSE_LIBS)

s03_landlock_exec: s03_landlock_exec.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f s03_windowed_fuse s03_landlock_exec
