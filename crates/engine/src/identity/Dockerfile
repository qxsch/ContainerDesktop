FROM alpine:3
RUN apk add --no-cache python3 nftables
COPY agent.py /usr/local/bin/agent.py
ENTRYPOINT ["python3", "-u", "/usr/local/bin/agent.py"]
