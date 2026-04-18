CC = gcc
CFLAGS = -O2 -Wall -Wextra -Wpedantic
LDFLAGS = -lpthread

PREFIX = $(HOME)/.local
SYSTEMD_USER = $(HOME)/.config/systemd/user
EXT_DIR = $(HOME)/.local/share/gnome-shell/extensions/netmon@xecaz

.PHONY: all clean install install-daemon install-extension uninstall

all: daemon/netmond

daemon/netmond: daemon/netmond.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -f daemon/netmond

install-daemon: daemon/netmond
	install -Dm755 daemon/netmond $(PREFIX)/bin/netmond
	install -Dm644 daemon/netmond.service $(SYSTEMD_USER)/netmond.service
	systemctl --user daemon-reload
	systemctl --user enable netmond.service
	systemctl --user start netmond.service

install-extension:
	mkdir -p $(EXT_DIR)
	cp extension/netmon@xecaz/metadata.json $(EXT_DIR)/
	cp extension/netmon@xecaz/extension.js $(EXT_DIR)/
	cp extension/netmon@xecaz/stylesheet.css $(EXT_DIR)/
	@echo "Extension installed. Enable with: gnome-extensions enable netmon@xecaz"

install: install-daemon install-extension

uninstall:
	-systemctl --user stop netmond.service
	-systemctl --user disable netmond.service
	rm -f $(SYSTEMD_USER)/netmond.service
	rm -f $(PREFIX)/bin/netmond
	rm -rf $(EXT_DIR)
	systemctl --user daemon-reload
