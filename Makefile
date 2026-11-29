# Ownership mark on built images (podman label owner=<agent>).
OWNER ?= local
IMAGE ?= registry.example.com/static-rolegate
# Optional extra repositories to mirror every push to (empty by default).
MIRRORS ?=
TAG   ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)

.PHONY: test image push
test:
	go vet ./... && go test ./...

# Build only; pushing is a separate, explicit step (make push).
image:
	podman build --label owner=$(OWNER) -t $(IMAGE):$(TAG) -f Containerfile .

# Push the built tag to IMAGE and to every MIRRORS repo (same digest).
push:
	podman push $(IMAGE):$(TAG)
	for m in $(MIRRORS); do skopeo copy --all --preserve-digests docker://$(IMAGE):$(TAG) docker://$$m:$(TAG) || exit 1; done
