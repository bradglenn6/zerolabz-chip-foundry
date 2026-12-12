FROM debian:bookworm-slim AS builder

ARG WIRE_SRC_DIR=""

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        cmake \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt ./
COPY include ./include
COPY adapters ./adapters
COPY shell ./shell
COPY bench ./bench
COPY zerolabz-ai-breaker-chip ./zerolabz-ai-breaker-chip
# COPY third_party/lattice-wire-native ./third_party/lattice-wire-native

RUN cmake -B /build -S /src \
        -DCMAKE_BUILD_TYPE=Release \
        -DZEROLABZ_WIRE_SRC_DIR="${WIRE_SRC_DIR}" \
    && cmake --build /build --parallel \
    && ctest --test-dir /build --output-on-failure

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /build/lattice-chip-shell   /usr/local/bin/lattice-chip-shell
COPY --from=builder /build/lattice-daemon-shell /usr/local/bin/lattice-daemon-shell
COPY --from=builder /build/lattice-udp-gateway  /usr/local/bin/lattice-udp-gateway
COPY --from=builder /build/zerolabz-ai-breaker-chip/zlb-breaker-daemon /usr/local/bin/zlb-breaker-daemon

USER 65532:65532

ENTRYPOINT ["/usr/local/bin/lattice-chip-shell"]
CMD ["--shm", "/zerolabz-lattice-chip0", "--arena-mb", "16", "--mlock-mb", "64"]