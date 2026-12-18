# Reproducible x86-64 Linux sandbox image for Spec 3 (`rattle-diff-fuzz`)
# Requires a host Linux kernel >= 6.7 (ideally 6.18.66 for strict CLAIM.md testing).
FROM --platform=linux/amd64 debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    curl \
    procps \
    util-linux \
    && rm -rf /var/lib/apt/lists/*

# Install Rust toolchain for building rattle-diff-fuzz inside the image
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
ENV PATH="/root/.cargo/bin:${PATH}"
ENV RATTLE_DIFF_FUZZ_SANDBOX_CONTAINER=1

WORKDIR /workspace/rattle-kit
ENTRYPOINT ["/workspace/rattle-kit/crates/diff-fuzz/docker/run_in_container.sh"]
