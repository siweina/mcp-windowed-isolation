CC = gcc
CFLAGS = -O2 -Wall -Wextra -Werror

all: s1b_net_supervisor

s1b_net_supervisor: s1b_net_supervisor.c
	$(CC) $(CFLAGS) -o $@ $< -lpthread

clean:
	rm -f s1b_net_supervisor
