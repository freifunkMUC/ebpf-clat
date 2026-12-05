ARG SDK_IMAGE
FROM ${SDK_IMAGE}

USER root
RUN sed -i 's|http://deb.debian.org/debian|http://archive.debian.org/debian|g' /etc/apt/sources.list \
    && apt-get update && apt-get install -y ca-certificates curl gnupg \
    && curl -fsSL https://apt.llvm.org/llvm-snapshot.gpg.key | gpg --dearmor -o /usr/share/keyrings/llvm.gpg \
    && . /etc/os-release \
    && echo "deb [signed-by=/usr/share/keyrings/llvm.gpg] https://apt.llvm.org/${VERSION_CODENAME}/ llvm-toolchain-${VERSION_CODENAME}-20 main" > /etc/apt/sources.list.d/llvm.list \
    && apt-get update && apt-get install -y clang-20 libelf-dev zlib1g-dev \
    && ln -s /usr/bin/clang-20 /usr/local/bin/clang \
    && git clone --branch v7.5.0 --depth 1 --recurse-submodules --shallow-submodules https://github.com/libbpf/bpftool.git /tmp/bpftool \
    && make -C /tmp/bpftool/src VMLINUX_BTF= VMLINUX_BTF_PATHS= \
    && install /tmp/bpftool/src/bpftool /usr/local/bin/bpftool \
    && rm -r /tmp/bpftool
USER buildbot
