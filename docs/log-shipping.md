# Sending the audit log somewhere else

mcpwho writes its audit log to one local file, one JSON object per line, and does nothing else with it. A copy outside the host is worth having for two reasons: the records become searchable next to your other logs, and the hash chain can then be checked against a place that someone who can write the file cannot reach (see "The hash chain is tamper-evident, not tamper-proof" in the README).

The way to get that copy is a log collector tailing the file. Nothing in mcpwho changes.

## Tried here: Vector to Loki

[`compose.logs.yaml`](../compose.logs.yaml) adds [Vector](https://vector.dev) and [Loki](https://grafana.com/oss/loki/) to the Compose trial. Vector reads the audit file from the same volume, read-only, and pushes each line to Loki as it was written ([`examples/compose/vector.yaml`](../examples/compose/vector.yaml)).

```sh
docker compose -f compose.yaml -f compose.logs.yaml up --build
```

Make some calls, then read the records back. In LogQL, `{app="mcpwho", log="audit"} | json | decision="deny"` lists the refusals, for example. With curl:

```sh
curl -sG http://localhost:3100/loki/api/v1/query_range \
  --data-urlencode 'query={app="mcpwho",log="audit"}' \
  --data-urlencode 'limit=5000' --data-urlencode 'direction=forward' \
  | jq -r '.data.result[].values[] | .[1]' > from-loki.jsonl
```

Because the lines arrive unchanged, the copy verifies like the file does. Sort it by `seq` first, since Loki orders by arrival time and not by record, and sort the lines themselves instead of re-encoding them:

```sh
python3 -c 'import sys, json; sys.stdout.writelines(sorted(sys.stdin, key=lambda line: json.loads(line)["seq"]))' < from-loki.jsonl > sorted.jsonl
mcpwho audit verify sorted.jsonl
docker compose exec mcpwho mcpwho audit verify /var/lib/mcpwho/audit.jsonl
```

When this was run, with a log of 314 records from earlier trials plus the sign-ins and calls of 20 people, both commands printed the same record count and the same head hash.

Vector logs `Healthcheck failed` with a 503 once at start, because Loki is not ready yet when it checks; it sends the records anyway once Loki answers.

Two things to keep when adapting it:

- Send the line as it is (`codec: raw_message` in Vector). A collector that parses the JSON and writes it again may change how a number is written, and then the hash no longer matches.
- The Loki in that file has no authentication and no retention settings. It is there to try the setup.

## Not tried: Datadog and others

The same idea applies to any collector that can tail a file: the Datadog Agent with a `logs` entry of `type: file` pointing at the audit file, Vector's `datadog_logs` sink in place of `loki`, Promtail or Grafana Alloy, Fluent Bit. None of these was run against mcpwho. A service that parses the JSON on arrival may not give the lines back byte for byte; then the copy is good for searching but not for `audit verify`, and it is worth recording the head (`seq` and `hash`) separately if you want to check the file against it later with `--expect-head`.

## More than one replica

mcpwho runs as one process, so there is one file. This page does not change that.
