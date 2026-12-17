# Zecnero solo mining stratum server and dashboard for umbrelOS.

FROM python:3.12-slim-bookworm AS build

RUN apt-get update \
	&& apt-get install -y --no-install-recommends build-essential ca-certificates cmake git \
	&& rm -rf /var/lib/apt/lists/*

# The RandomX that zecnerod is built with (the submodule of its randomx-rs-zecnero), to check the
# miners' shares. The tip of the zecnero branch is not it: that has no RandomX v2, which Mainnet uses.
ARG RANDOMX_COMMIT=2d9d3524229d14d90dae20edba3b11cf6469a882
WORKDIR /src/randomx
RUN git init -q . \
	&& git fetch -q --depth 1 https://gitlab.com/zecnero/randomx-zecnero.git "${RANDOMX_COMMIT}" \
	&& git checkout -q FETCH_HEAD \
	&& test "$(git rev-parse HEAD)" = "${RANDOMX_COMMIT}" \
	# ARCH stays at its default (no -march=native): the image must run on other CPUs of the same kind
	&& cmake -B build -DBUILD_SHARED_LIBS=ON -DCMAKE_BUILD_TYPE=Release \
	&& cmake --build build --target randomx -j "$(nproc)" \
	&& install -D -m 0644 build/librandomx.so /out/librandomx.so \
	&& strip --strip-unneeded /out/librandomx.so

# The tests check a real Mainnet block's proof of work with this library
COPY server /app/server
COPY tests /app/tests
RUN cd /app && ZMR_RANDOMX_LIB=/out/librandomx.so python3 -m unittest discover -s tests

FROM python:3.12-slim-bookworm

RUN apt-get update \
	&& apt-get install -y --no-install-recommends libstdc++6 \
	&& rm -rf /var/lib/apt/lists/*

COPY --from=build /out/librandomx.so /usr/local/lib/librandomx.so
COPY server /app

ENV RANDOMX_LIB=/usr/local/lib/librandomx.so \
	PYTHONUNBUFFERED=1 \
	PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
USER 1000:1000
EXPOSE 3000 3339
VOLUME /data

CMD ["python3", "server.py"]
