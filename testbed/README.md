# Testbed (Member 3)

One switch (`s1`, BMv2 `simple_switch_grpc`) and four hosts, in the
`p4lang/tutorials` topology format:

| Host | IP          | Switch port | Gateway (fake) |
|------|-------------|-------------|----------------|
| h1   | 10.0.1.1/24 | 1           | 10.0.1.254     |
| h2   | 10.0.2.1/24 | 2           | 10.0.2.254     |
| h3   | 10.0.3.1/24 | 3           | 10.0.3.254     |
| h4   | 10.0.4.1/24 | 4           | 10.0.4.254     |

Dataset tests should use a `dst` that is a real host IP (so the packet can be
sniffed there). `src` can be any address in the sender's subnet; scapy spoofs it.

## p4runtime_lib

Not vendored yet. Copy it from p4lang/tutorials:

```bash
git clone --depth 1 https://github.com/p4lang/tutorials /tmp/p4-tutorials
cp -r /tmp/p4-tutorials/utils/p4runtime_lib testbed/p4runtime_lib
```

Run the testbed on a native/VM Ubuntu 22.04 machine, not WSL2 (Mininet needs
kernel features WSL2 often lacks).
