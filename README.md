# umbrel-zecnero-datum

A solo-mining stratum server for Zecnero (ZMR) with a dashboard, for umbrelOS 1.x and Umbrel 0.5.4. It mines on the block templates of the [Zecnero Node](https://github.com/dwarner5522/umbrel-zecnero) app. The app itself is `dwarner-zecnero-datum` in [dwarner5522/umbrel-app-store](https://github.com/dwarner5522/umbrel-app-store).

- `server/zmr_solo_stratum.py` is zmr-solo-stratum 1.1.0, unchanged.
- `server/server.py` adds the payout address, the checks around it and the dashboard.

```sh
./xmrig -a rx/zecnero2 -o umbrel.local:3339 -u rig1 -p x
```

The login only names the miner. For a fixed difficulty use the password `d=20000`.

## Who gets paid

zecnerod builds the coinbase, so the address is part of its configuration. Saving an address here hands it to Zecnero Node, which checks it with zecnerod and restarts it. Before miners get work from a template:

- Zecnero Node must report that zecnerod runs with the saved address. If not, for example after it was reinstalled, the address is set again.
- For an `N1…` address, the template's coinbase must have an output to it. Payouts to `nu1…` addresses are shielded and can't be read from the template.

Use a Zecnero Node for one payout address only.

## Build and test

```sh
python3 -m unittest discover -s tests
```

With `ZECNEROD`, `RANDOMX_LIB` and `NODE_APP` set (see `tests/test_datum.py`), this also mines blocks end to end on a Regtest node. Pushing a tag such as `v1.0.0-1` builds and pushes `ghcr.io/dwarner5522/umbrel-zecnero-datum` for amd64 and arm64.
