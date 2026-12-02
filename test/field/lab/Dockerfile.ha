# 랩용 HA 앞단: Kamailio dispatcher (Debian 패키지만, Dockerfile.sbc 와 같은 방식)
FROM debian:bookworm-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends kamailio procps \
 && rm -rf /var/lib/apt/lists/*
COPY ha/kamailio.cfg /etc/kamailio/kamailio.cfg
COPY ha/dispatcher.list /etc/kamailio/dispatcher.list
# 설정 문법과 모듈 존재를 빌드 때 확인한다
RUN kamailio -c -f /etc/kamailio/kamailio.cfg
ENTRYPOINT ["kamailio", "-DD", "-E", "-f", "/etc/kamailio/kamailio.cfg"]
