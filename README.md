# Bitcoin mining on a Radxa Cubie A7Z

A 1 GB ARM board, a copper heat sink and a 128 × 128 LCD. The board receives real Stratum jobs, hashes Bitcoin block headers on its CPU and shows the pool's responses on the display. Once configured, it runs independently of the computer used to set it up.

**What does an accepted share mean?** The pool acknowledged a hash that met its share target. In this solo setup the share counter can keep climbing while the payout stays at zero. A reward requires a valid block that makes it onto the chain.

## How the miner works

1. [The Stratum client](stratum.py) subscribes to a pool and builds a candidate header from each job. The supplied service checks the coinbase against the configured Taproot receiving address before scanning.
2. [The C engine](sha256d.c) hashes the first 64 bytes of the 80-byte header once per batch. Changing the nonce at the end of the header lets the engine reuse that intermediate state.
3. [The ARM64 loop](scan2.S) interleaves two nonce candidates per worker. [The coordinator](engine.py) assigns distinct ranges and verifies hits independently with Python's `hashlib` before submission.
4. [The display](dashboard.py) reads live measurements from RAM. [The counter store](totals.py) saves only the aggregate hash and share counts.

The service uses CPUs 0–5 and two candidates per worker. That is a starting configuration for this board. Sustained throughput depends on cooling, CPU clocks and other work running on the device.

[The two-lane SHA256d implementation](KERNEL.md) explains the ARM instructions, measurements and correctness tests. The miner logs a network candidate separately from an ordinary share, including the header, hash and pool response when available. Confirm that hash on the Bitcoin chain before counting a reward.

## Build and test

Use an A7Z running 64-bit Linux with ARM SHA2 instructions, Python 3.9 or later, GCC, GNU Make, util-linux and systemd. The engine expects both `cpul_thermal_zone` and `cpub_thermal_zone` in Linux sysfs. The LCD is optional.

The service files assume user `radxa` and directory `/home/radxa/radxa-bitcoin`. Adjust the units and controller if yours differ. On a fresh board, run the following as that user.

```sh
sudo apt-get install git build-essential python3 util-linux ca-certificates
git clone https://github.com/tetsuo-ai/radxa-bitcoin.git ~/radxa-bitcoin
cd ~/radxa-bitcoin
make
make test
```

Tests use historical Bitcoin data, private sockets and temporary state directories. They do not submit shares to a public pool. On a Mac or x86 Linux machine, `python3 -B -m unittest` runs the portable tests and skips the native ones.

## Connect to a solo pool

Create the worker file outside the checkout. The commands below preserve an existing configuration.

```sh
install -d -m 700 ~/.config/radxa-btc
cfg="$HOME/.config/radxa-btc/worker.env"
test -e "$cfg" || install -m 600 worker.env.example "$cfg"
nano "$cfg"
```

Set `BTC_WORKER` to a **public Bitcoin mainnet Taproot receiving address**. Never enter private keys or a recovery phrase. The service defaults to `stratum+tcp://pool.nerdminer.io:3333`, which uses plaintext transport. The pool and network can see the worker address. To select a compatible provider, set `BTC_POOL` in the same file. The client supports `stratum+tls://` when the provider offers TLS.

The supplied service requires a single spendable coinbase output paying the configured address. A template with a separate fee output will fail this check. [Payout verification](payout.py) cannot guarantee that the server will relay a solution.

```sh
sudo install -m 644 radxa-btc-miner.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now radxa-btc-miner.service
journalctl -u radxa-btc-miner.service -b -f
```

Look for a verified block height and fresh hash counts. A share may take a while. To stop mining until the next boot, use `sudo systemctl stop radxa-btc-miner`. To keep it off across boots, use `sudo systemctl disable --now radxa-btc-miner`.

## Recovery and counter semantics

| Condition | Behavior |
| --- | --- |
| Boot or network outage | systemd launches the enabled service. The client retries the connection with backoff. After exhausting retries, the service tries again after 30 seconds. |
| Warm CPU | Workers pause at 71 °C and resume once both sensors read 69 °C or less. At 75 °C or on sensor failure, scanning stops. A new session waits for both sensors to read 68 °C or less. |
| Pool acknowledgement | A matching, pending share response updates the totals immediately. The store writes a temporary file, syncs it and atomically replaces the previous checkpoint. Duplicate replies are ignored. |
| Restart or power loss | Each new connection starts from the saved totals. A clean stop flushes the latest sample. An abrupt power loss can lose up to about five minutes of hash counts since the previous checkpoint and any response still in flight. |
| Damaged counter file | The miner refuses to overwrite an invalid file. Stop the service and inspect the file or restore a known good backup. |

The configured service stores `hashes`, `accepted` and `rejected` in `~/.local/state/radxa-btc/totals.json` with mode 0600. These totals belong to this board's configured miner and span worker changes. Rates and elapsed time describe the current connection. The lock prevents two service instances from counting the same work. Use a single writer for these totals.

## Optional LCD

The driver targets the Seengreat 1.44-inch ST7735S rev 1.3. It expects SPI1 at `/dev/spidev1.0` and the A7Z GPIO labels in [lcd.py](lcd.py). The display uses physical header pins 13, 22 and 18 for reset, data/command and backlight. Check the board's pin configuration before enabling the unit. It requires the `gpio` and `spidev` groups, Python gpiod 2.x, spidev, NumPy, Pillow and DejaVu Sans fonts.

```sh
python3 -c 'import gpiod.line, spidev, numpy, PIL'
sudo install -m 644 radxa-btc-display.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now radxa-btc-display.service
```

**OK** and **REJ** show cumulative pool responses. **HASHES** is cumulative, **RUN** is the current connection time, and **MH/s** is the recent rate. The second page fetches public block data from mempool.space. Press K4 for the backlight, press the joystick center to rotate 180°, or use a direction to switch pages.

## Remote controls

The optional controller uses a previously verified SSH host alias. Configure the alias and key outside this repository. For start and stop, the remote account needs noninteractive permission for the corresponding systemctl commands.

```sh
export RADXA_HOST=radxa
./radxa-btc status
./radxa-btc watch --seconds 60
./radxa-btc stop
./radxa-btc start
```

## Offline tools

Stop the miner before using the CPU for a benchmark. `bench.py` measures different scanning loops, `replay.py` replays historical block 1 over a local socket, and `coste.py` calculates an illustrative annual estimate from user-supplied rates. Its fixed defaults are examples. None of these tools contributes to the saved live mining totals.
