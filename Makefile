VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
PREFIX  ?= /usr/local

.PHONY: build test release install install-service clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o nabiz ./cmd/nabiz

test:
	go vet ./...
	go test ./...

release:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/nabiz-linux-amd64 ./cmd/nabiz
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/nabiz-linux-arm64 ./cmd/nabiz

install: build
	install -m 0755 nabiz $(PREFIX)/bin/nabiz

install-service: install
	install -m 0644 dist/nabiz.service /etc/systemd/system/nabiz.service
	systemctl daemon-reload
	systemctl enable --now nabiz

clean:
	rm -rf nabiz bin
