CC = gcc
CFLAGS = -O2 -Wall -Wextra
LDFLAGS = -lpthread

all: p1_unotify_connect

p1_unotify_connect: p1_unotify_connect.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -f p1_unotify_connect
