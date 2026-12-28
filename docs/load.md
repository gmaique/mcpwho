# Load: 100, 500 and 1,000 people signed in

What one mcpwho process does with many people calling at once, measured on one laptop. It is a figure for a single process. It says nothing about running several replicas, which mcpwho does not support (its state is per process; see the README's limitations).

## What was run

`examples/loadtest` signs N people in and has each of them call a tool. Every person goes through the whole sign-in with its own cookies and its own e-mail address: the consent page, the identity provider, the token exchange, then `initialize`. After that each person calls `demo__echo` through the aggregate address, in its own MCP session, with its own access token. So each call has an ES256 token verified, a session looked up, policy evaluated for that person's group, an identity assertion signed, a second HTTP hop made with a pooled credential, the response inspected, and an audit record hashed and appended.

The setup is the one in "Try sign-in locally" in the README, with `examples/login.yaml` unchanged:

```sh
ulimit -n 65536   # in each shell: a thousand people are a thousand sockets, on both sides
go run ./examples/fakemcp --listen 127.0.0.1:19101 --bearer demo-upstream-token &
go run ./examples/fakeidp --listen 127.0.0.1:19102 &
go run ./cmd/mcpwho serve --config examples/login.yaml &

go run ./examples/loadtest --users 1000 --duration 30s               # one call per second each
go run ./examples/loadtest --users 1000 --duration 20s --interval 0  # as fast as answers come
```

The load generator, mcpwho, the stand-in MCP server and the stand-in identity provider all ran on the same machine, an Apple M3 Pro (11 cores) with macOS 27.2 and Go 1.26, over loopback. They compete for the same cores, and the laptop was not idle (its load average was about 10 during the series), so read the figures as what was seen on that day and not as limits. The upstream answers at once; a real MCP server takes far longer than the proxy does, and then the proxy's share of a call is smaller than here.

## Each person calling once per second

| People | Calls per second | Failed | p50 | p95 | p99 | Slowest | Memory of mcpwho |
|---|---|---|---|---|---|---|---|
| 100 | 100 | 0 of 2,998 | 2.0 ms | 3.4 ms | 4.1 ms | 9.6 ms | 25 MB |
| 500 | 500 | 0 of 14,988 | 1.1 ms | 5.7 ms | 19.2 ms | 101.6 ms | 28 MB |
| 1,000 | 999 | 0 of 29,967 | 1.4 ms | 10.6 ms | 19.4 ms | 71.8 ms | 33 MB |

Signing 1,000 people in, 50 at a time, took under a second; one sign-in took 20 to 30 ms at the median, against a provider that answers at once.

One call per second, every second, is more than a person or an agent working for one usually makes, so this is heavier than 1,000 people at work.

## Each person calling as fast as answers come

This is saturation: there is no pause, so the rate is whatever the four processes sharing the machine can do. The generator starts the people over two seconds instead of all in the same instant; before it did that, a run at 1,000 people lost 1,105 of 310,218 calls to reset connections right at the start.

| People | Calls per second | Failed | p50 | p95 | p99 | Slowest | Memory of mcpwho |
|---|---|---|---|---|---|---|---|
| 100 | 10,809 | 0 of 216,182 | 7.5 ms | 16.7 ms | 37.5 ms | 230.2 ms | 41 MB |
| 500 | 11,591 | 386 of 232,241 | 35.3 ms | 87.8 ms | 142.1 ms | 296.1 ms | 80 MB |
| 1,000 | 12,737 | 0 of 254,784 | 64.6 ms | 141.8 ms | 206.8 ms | 635.2 ms | 118 MB |

The rate stays between 10 and 16 thousand calls per second from run to run (another run of the same series gave 15,862 at 500 people and 15,940 at 1,000, with no failures), and latency grows with the number of people because they queue for the same cores.

The 386 failures were HTTP 502 in the first two seconds of that run, while mcpwho was opening its connections to the upstream: its log shows `connect: connection reset by peer` for them. The likely cause is the listening queue of the stand-in server overflowing (macOS allows 128 pending connections by default), but that was not confirmed. mcpwho does not retry a call whose connection to the upstream could not be opened; the client gets 502 and the audit record says `upstream_error`.

After the whole series the audit log held 759,170 records and `mcpwho audit verify` passed on it.

## What the test found

The first saturation run at 1,000 people failed 12% of its calls and managed 4,900 per second. mcpwho kept at most 32 idle connections to each upstream, so with a thousand calls in flight it closed and reopened connections until the machine ran out of local ports (`connect: can't assign requested address`). The pool now keeps up to 1,024 idle connections per upstream, which is what the tables above were measured with.

## What this does not show

- Several replicas. Not supported, not tested.
- A real identity provider. The stand-in answers in microseconds; Google does not. That affects sign-in only, not calls.
- A real MCP server, long SSE streams, or large responses.
- `audit.sync: true`, which waits for the disk on every record and will be slower.
- Hours of running. Each series lasted minutes.
