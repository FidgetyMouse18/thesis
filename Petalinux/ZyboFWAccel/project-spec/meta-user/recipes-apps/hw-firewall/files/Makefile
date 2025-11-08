BINS = hw-firewall

CFLAGS += -Wall -Wextra -O2
LDFLAGS += -lpthread

# Default target
all: $(BINS)

hw-firewall: hw-firewall.c
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

clean:
	rm -f $(BINS)

install: $(BINS)
	install -d $(DESTDIR)$(bindir)
	install -m 0755 $(BINS) $(DESTDIR)$(bindir)/

.PHONY: all clean install