# Oficjalny obraz z podmienionym jednym plikiem: hbbs. hbbr zostaje oryginalny.
ARG BASE
FROM ${BASE}
COPY --chmod=755 hbbs /usr/bin/hbbs
