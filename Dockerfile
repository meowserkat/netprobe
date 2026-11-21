FROM rust:1-slim-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends libssl-dev pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
# OpenSSL is linked into the binary, so nothing extra is installed here.
RUN mkdir /data && chown 65534:65534 /data
COPY --from=build /src/target/release/netprobe /usr/local/bin/netprobe
USER 65534
VOLUME /data
EXPOSE 9000/tcp 9001/udp
ENTRYPOINT ["netprobe", "serve", "--data-dir", "/data"]
