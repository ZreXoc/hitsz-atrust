.PHONY: dist source
source:
	mkdir -p dist
	LC_ALL=C tar --sort=name --format=gnu --mtime=@0 --owner=0 --group=0 --mode='u=rwX,go=rX' --transform='s,^,hitsz-atrust/,' -czf dist/hitsz-atrust-src.tar.gz go.mod main.go atrust/*.go webvpn/*.go LICENSE.hitsz-srun-login

dist: source
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -o dist/hitsz-atrust-linux-amd64 .
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -o dist/hitsz-atrust-linux-arm64 .
	cd dist && sha256sum hitsz-atrust-linux-amd64 hitsz-atrust-linux-arm64 hitsz-atrust-src.tar.gz > SHA256SUMS
