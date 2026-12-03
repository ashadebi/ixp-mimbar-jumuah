FROM debian:bookworm-slim AS builder
ARG BIRD_VERSION=2.19.2
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl build-essential flex bison libreadline-dev libncurses-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /build
RUN curl --fail --location --retry 3 "https://bird.nic.cz/download/bird-${BIRD_VERSION}.tar.gz" -o bird.tar.gz && tar xzf bird.tar.gz --strip-components=1 && ./configure --prefix=/usr --sysconfdir=/etc/bird --localstatedir=/var --disable-libssh && make -j2 && make install DESTDIR=/out
FROM alicelg/birdwatcher:latest AS bw
FROM debian:bookworm-slim
ENV TZ=Asia/Jakarta
RUN apt-get update && apt-get install -y --no-install-recommends libreadline8 libtinfo6 python3 supervisor openssh-server sudo tzdata && ln -snf /usr/share/zoneinfo/$TZ /etc/localtime && echo $TZ > /etc/timezone && rm -rf /var/lib/apt/lists/*
COPY --from=builder /out/usr/sbin/bird /usr/sbin/bird
COPY --from=builder /out/usr/sbin/birdc /usr/sbin/birdc
COPY --from=bw /usr/bin/birdwatcher /usr/bin/birdwatcher
COPY --from=bw /etc/birdwatcher/birdwatcher.conf /etc/birdwatcher/birdwatcher.conf
COPY dashboard/remote-agent.py /usr/local/sbin/mimbar-deploy
RUN mkdir -p /etc/bird /var/lib/mimbar /etc/birdwatcher /run/sshd /run/bird && chmod 755 /usr/local/sbin/mimbar-deploy && useradd -m -s /bin/bash mimbar && mkdir -p /home/mimbar/.ssh && chmod 700 /home/mimbar/.ssh && chown -R mimbar:mimbar /home/mimbar/.ssh && echo 'mimbar ALL=(ALL) NOPASSWD: /usr/local/sbin/mimbar-deploy' > /etc/sudoers.d/mimbar-deploy && chmod 440 /etc/sudoers.d/mimbar-deploy
RUN printf '%s\n' 'log stderr all;' 'router id 192.0.2.1;' 'protocol device {}' > /etc/bird/bird.conf && sed -i 's#^config = .*#config = "/etc/bird/bird.conf"#' /etc/birdwatcher/birdwatcher.conf && sed -i 's#^birdc.*#birdc = "birdc -s /run/bird.ctl"#' /etc/birdwatcher/birdwatcher.conf && sed -i 's#^reconfig_timestamp_source = "bird"#reconfig_timestamp_source = "config_modified"#' /etc/birdwatcher/birdwatcher.conf
RUN printf '%s\n' '[supervisord]' 'nodaemon=true' '[unix_http_server]' 'file=/run/supervisor.sock' '[supervisorctl]' 'serverurl=unix:///run/supervisor.sock' '[rpcinterface:supervisor]' 'supervisor.rpcinterface_factory = supervisor.rpcinterface:make_main_rpcinterface' '[program:bird]' 'command=/usr/sbin/bird -f -c /etc/bird/bird.conf -s /run/bird.ctl' 'priority=10' '[program:birdwatcher]' 'command=/usr/bin/birdwatcher -config /etc/birdwatcher/birdwatcher.conf' 'priority=20' '[program:sshd]' 'command=/usr/sbin/sshd -D' 'priority=30' > /etc/supervisord.conf
EXPOSE 22 29999 29186
USER root
ENTRYPOINT ["/usr/bin/supervisord", "-c", "/etc/supervisord.conf"]
