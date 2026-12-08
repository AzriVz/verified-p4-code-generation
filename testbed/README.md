# Testbed (Member 3)

One switch (`s1`, BMv2 `simple_switch_grpc`) and four hosts, in the
`p4lang/tutorials` topology format (`topology.json`):

| Host | IP          | Switch port | Gateway (fake) |
|------|-------------|-------------|----------------|
| h1   | 10.0.1.1/24 | 1           | 10.0.1.254     |
| h2   | 10.0.2.1/24 | 2           | 10.0.2.254     |
| h3   | 10.0.3.1/24 | 3           | 10.0.3.254     |
| h4   | 10.0.4.1/24 | 4           | 10.0.4.254     |

Dataset tests should use a `dst` that is a real host IP (so the packet can be
sniffed there). `src` can be any address in the sender's subnet; scapy spoofs
it. `src` and `dst` must be behind different hosts.

## How it works

| File | What |
|---|---|
| `network.py` | Builds the topology: each host is a network namespace `nl2dp-hN` with `eth0`, linked by a veth pair to switch port `s1-ethN`, then starts `simple_switch_grpc --no-p4`. This is the mechanism Mininet uses, without the Mininet Python package (which is awkward from a venv). |
| `packet.py` | Runs inside a host namespace: sends test packets or sniffs for them. Each packet carries a unique token in its payload. |
| `p4runtime_lib/` | Copied unmodified from p4lang/tutorials (see `VENDORED.md`). |
| `../nl2dp/deploy.py` | P4Runtime client: pushes P4Info + BMv2 JSON and writes table entries. |
| `../experiments/run_tests.py` | Sends an intent's `tests`, sniffs on the destination hosts, compares with `expect`. A packet not seen within `testbed.sniff_timeout_s` counts as dropped. |

## Setup on the testbed machine (Ubuntu 22.04/24.04, native or VM)

Not WSL2. Everything that touches the testbed needs root.

1. Install BMv2 with gRPC so that `simple_switch_grpc --version` works, and
   iproute2 (`ip`, installed by default). The easiest source is the p4lang
   packages (`p4lang-bmv2`, `p4lang-p4c`) from the openSUSE Build Service
   `home:p4lang` repo. p4c and P4Testgen can also come from Docker (see the
   root README).
2. Python setup as in the root README (`.venv` + `requirements.txt`).
3. Run the Member 3 tests, including the end-to-end test on the real switch.
   It needs p4c (native or Docker):

```bash
sudo .venv/bin/python -m pytest -q tests/test_member3.py
```

`test_end_to_end_*` must say `passed`, not `skipped`. They bring the testbed
up, deploy `templates/base_acl.p4` with reference entries for every dataset
intent, and check that every test packet behaves as expected.

## Running

The experiment runner starts and stops the testbed itself:

```bash
sudo .venv/bin/python -m experiments.run_all
```

To try a program by hand, start the testbed in one terminal:

```bash
sudo .venv/bin/python -m testbed.network up
```

Then, in another terminal, run one intent through the whole pipeline against it:

```bash
sudo .venv/bin/python -m experiments.run_all --external-testbed --runs 1 --modes K3 dataset/intents/D05.json
```

Or replay an intent's test packets against whatever program is on the switch:

```bash
sudo .venv/bin/python -m experiments.run_tests dataset/intents/D05.json
```

After a crash, remove leftover namespaces and the switch process:

```bash
sudo .venv/bin/python -m testbed.network down
```

Switch logs go to `experiments/logs/testbed/` (`s1.log`, `s1.stdout.log`).


## WSL2 instead of a separate Linux machine (untested as root)

The testbed uses network namespaces and veth pairs, not Mininet, and the WSL2
kernel has both. What WSL2 usually lacks is a BMv2 package, so take the switch
from the p4lang/p4c Docker image instead. Running it in a container doesn't
work: Docker Desktop's network namespace is separate from WSL's.

```bash
testbed/wsl/setup_bmv2.sh
sudo ln -sf "$PWD/testbed/wsl/simple_switch_grpc" /usr/local/bin/simple_switch_grpc
```

`setup_bmv2.sh` copies `simple_switch_grpc` and the libraries it was built
with into `build/bmv2/`; the wrapper runs it with those libraries. Then check
the testbed as above (`test_end_to_end_*` must pass). Keep Docker Desktop
running: p4c and P4Testgen still come from Docker.
