CC = gcc
CFLAGS = -O2 -Wall -Wextra $(shell pkg-config --cflags fuse3)
LDFLAGS = $(shell pkg-config --libs fuse3) -lpthread

all: p2_fuse_broker

p2_fuse_broker: p2_fuse_broker.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -f p2_fuse_broker
