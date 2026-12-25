# elastic-ingest-splunk-forwarders

An Elasticsearch plugin that receives **Splunk forwarder** data directly. Universal and heavy forwarders (8.1 to
10.6) keep their inputs; only `outputs.conf` changes, from `[tcpout]` to `[httpout]`.

> **Community project**, not an official Elastic product, and not affiliated with or endorsed by Splunk. Each zip
> works with exactly one Elasticsearch version. Splunk is a trademark of Splunk LLC; Elastic and Elasticsearch are
> trademarks of Elasticsearch B.V.

Four ways in, all ending in `[httpout]` to Elasticsearch:

```mermaid
flowchart LR
  UF1["Universal forwarder"] -->|"[httpout]"| ES
  HF1["Heavy forwarder"] -->|"[httpout]"| ES
  UF2["Universal forwarders"] -->|"S2S over TCP<br/>[tcpout] :9997"| HF2["Heavy forwarder"] -->|"[httpout]"| ES
  UF3["Universal forwarders"] -->|"S2S over HTTP<br/>[httpout] to HEC :8088"| HF3["Heavy forwarder"] -->|"[httpout]"| ES
  ES[("Elasticsearch<br/>ingest-splunk-forwarders")]
```

Forwarders already sending to a heavy forwarder, over TCP or HTTP, stay as they are; only the heavy forwarder's
`outputs.conf` changes.

Inside Elasticsearch:

```mermaid
flowchart LR
  F["Forwarder<br/>[httpout]"] -->|"S2S over HTTPS<br/>Authorization: Splunk token"| P
  subgraph ES["Elasticsearch"]
    P["ingest-splunk-forwarders<br/>checks the token, decodes S2S,<br/>one document per event"] --> D
    subgraph D["logs-splunk.s2s@default-pipeline (managed)"]
      direction TB
      G["global@custom"] --> L["logs@custom"] --> C["logs-splunk.s2s@custom<br/><b>your processors</b>"]
    end
    D --> T[("logs-splunk.s2s-default")]
  end
```

The `@custom` pipelines run only if they exist; yours is where parsing goes.

## Install

Download the zip for your Elasticsearch version from [Releases](../../releases/latest).

* **Self-managed:** `bin/elasticsearch-plugin install file:///path/to/ingest-splunk-forwarders-<version>-es<es>.zip` on every node, then a rolling restart.
* **Elastic Cloud:** Extensions → create a *plugin* extension with the zip, then enable it on the deployment.

## Set up

Let forwarders reach the plugin (user settings or `elasticsearch.yml`). The role is built in and has no privileges:

```yaml
xpack.security.authc.anonymous.username: s2s_anonymous
xpack.security.authc.anonymous.roles: splunk_forwarders_anonymous
xpack.security.authc.anonymous.authz_exception: false
```

Give the plugin a key to write with, and store its `encoded` value in the keystore as `splunk_forwarders.api_key`
(Cloud: Security → Elasticsearch keystore), then `POST _nodes/reload_secure_settings`:

```
POST _security/api_key
{"name":"splunk-forwarders","role_descriptors":{"writer":{"indices":[{"names":["logs-splunk.s2s-*","metrics-splunk.s2s-*"],"privileges":["create_doc","auto_configure"]}]}}}
```

The key can write the plugin's own streams and nothing else. A target, or a `reroute` destination, outside
`logs-splunk.s2s-*` and `metrics-splunk.s2s-*` needs its name added to the key's `names`.

Create a token. Elasticsearch stores only its SHA-256; the name becomes `splunk.token_name`. The token must be
random, 128 bits or more as here, never a word or a name: a token that can be guessed can be found from its
fingerprint by whoever gets hold of that. The settings APIs don't show the fingerprints (see [Security](#security)),
so keep the list yourself: each `PUT` replaces all of it.

```bash
TOKEN=$(python3 -c "import uuid, secrets; print(uuid.UUID(bytes=secrets.token_bytes(16)))"); printf %s "$TOKEN" | sha256sum
```

```
PUT _cluster/settings
{"persistent":{"splunk_forwarders.token_sha256":["dc1-linux=<sha256>"]}}
```

Point the forwarders at it, in an app of its own (`etc/apps/to_elastic/local/outputs.conf`):

```ini
[httpout]
httpEventCollectorToken = <token>
uri = https://<elasticsearch-endpoint>:443
batchSize = 65536
batchTimeout = 5
```

A universal forwarder also needs `[thruput] maxKBps = 0` in `limits.conf` (its default cap is 256 KB/s). A heavy
forwarder also needs `[indexAndForward] index = false`.

## Test it

```bash
curl https://<elasticsearch-endpoint>/services/collector/s2s/health      # {"text":"HEC is healthy","code":17}
curl -X POST -H "Authorization: Splunk $TOKEN" https://<elasticsearch-endpoint>/services/collector/s2s
                                                                          # {"text":"Success","code":0}: token and key work
```

```esql
FROM logs-splunk.s2s-default | STATS events = COUNT(*) BY splunk.host, splunk.sourcetype
```

## Documents

Events land in `logs-splunk.s2s-default`. `message` is the event as the forwarder sent it; host, source,
sourcetype, index and channel come from the S2S protocol into `splunk.*`. `agent.type` is the
sender's product as Splunk names it, `splunkforwarder` or `splunk`; events a heavy forwarder relays, over TCP or
HTTP, carry the heavy forwarder's (`splunk`): Splunk passes on no field naming the originating product. `splunk.host`
is still the originating host. `event.module` is `splunk_forwarders`: the plugin that received it. Nothing is lost when
Elasticsearch is busy: the forwarder keeps a batch until it is all indexed, and a resend never duplicates.
Parse in the `logs-splunk.s2s@custom` ingest pipeline, which the plugin's default pipeline calls for every event.
An event Elasticsearch rejects (your pipeline fails, a mapping conflict) is not resent: it goes to the stream's
failure store, `logs-splunk.s2s-default::failures`, on by default for `logs-*-*`; with the failure store off it is
dropped, with a warning in the Elasticsearch log.

A request body that doesn't decode is not resent either: the events before the problem are indexed, and the body
is kept (up to 10 MB) in a document with `event.kind: pipeline_error`. That includes what no forwarder sends: a body
that inflates to more than 64 MB, an event with more than 100,000 indexed fields, or with extracted fields more than
four times its text (plus 64 KB), and a record of raw text whose indexed fields, repeated on each of its lines,
come to more than 64 MB. A request the node has no memory for is answered 503, and the forwarder resends it.
Warnings about such requests are logged once a minute, not once a request.

`@timestamp` is Splunk's `_time` (also in `splunk.time`) for events the forwarder parsed: `INDEXED_EXTRACTIONS`,
and everything a heavy forwarder sends. For raw text a universal forwarder sends, Splunk finds the time at the
indexer, so `@timestamp` is when the forwarder read the line: parse the event's own time in your pipeline.
Raw text becomes one event per line; an indented line (a stack trace) continues the event before it.

`splunk.fields` is flattened: one field whatever indexed fields a forwarder sends; query keys as
`splunk.fields.<key>` (in ES|QL, with `KQL()` or `QSTR()`).

## Metrics

Metric events (a heavy forwarder's log-to-metrics, such as its own `_metrics`) carry `event.kind: metric`, with
their measurements as numbers in `splunk.fields`. Send them to a metrics stream from your pipeline; the key above
can write there, and Elasticsearch's built-in `metrics` template maps the measurements as numbers:

```
PUT _ingest/pipeline/logs-splunk.s2s@custom
{"processors":[{"reroute":{"if":"ctx.event?.kind == 'metric'","destination":"metrics-splunk.s2s-default"}}]}
```

Shape them before the `reroute`, with the same `if`: the processors after it don't run for those events, and the
built-in `metrics` template has no pipeline of its own. A universal forwarder sends statsd or collectd lines as
raw text, not metric events; parse those in the same pipeline and reroute them too.

## Security

**What a token may write.** An entry of `splunk_forwarders.token_sha256` can end in a scope, the destinations its
token may write to: `[<name>=]<sha256>[:<pattern>[|<pattern>...]]`, each pattern an index or data stream name with
`*` for any run of characters. An entry without one is as before: any destination.

```
PUT _cluster/settings
{"persistent":{
  "splunk_forwarders.target":"logs-splunk.s2s-{index}",
  "splunk_forwarders.token_sha256":["web=<sha256>:logs-splunk.s2s-web*|logs-splunk.s2s-nginx","ops=<sha256>"]}}
```

The destination is the one the plugin works out for each event: `splunk_forwarders.target` with its placeholders
filled in, so the Splunk index or sourcetype in lowercase, anything but letters, digits, `_` and `.` as `_`, and
`x` before a leading `_` or `.` (index `_internal` is `logs-splunk.s2s-x_internal` above). A scope therefore tells
events apart only where the target has a placeholder; with one fixed target a token can write all of its events or
none. A `reroute` in your pipeline comes later, with the API key's privileges, and no scope applies to it: to keep
a token out of `metrics-splunk.s2s-*`, give the `reroute` an `if` of its own.

An event outside its token's scope is dropped, and the request is still answered 200 for the events that were
indexed. That is what already happens to an event Elasticsearch rejects, and for the same reason: a forwarder
that is refused sends the same batch again, forever, and nothing it reads afterwards, in scope or not, would
arrive. Refusing would turn one stray input on a forwarder into that forwarder going silent. Dropped events are
not in the failure store; the Elasticsearch log has a warning, once a minute at most, with how many were dropped,
the token's name, the sender's address and a destination that was refused. A body that doesn't decode is kept
as a document only if its destination is in scope; it has no index or sourcetype, so its placeholders are `unknown`.

**Fingerprints stay out of the settings APIs.** `GET _cluster/settings`, `GET _nodes/settings` and the cluster state
leave `splunk_forwarders.token_sha256` out, and Elasticsearch logs a change to it without the value. It is still a
cluster setting, changed with `PUT _cluster/settings` at any time; what was set can't be read back, though the
answer to a `PUT` repeats what that request set. An entry that is refused is named by its position, never quoted.

**Where a request came from.** `X-Forwarded-For` is written by whoever sends the request, so it is ignored unless
the connection comes from a proxy listed in `splunk_forwarders.trusted_proxies` (IP addresses and CIDR blocks).
Then the sender is the last entry that is not itself one of those proxies: the one the outermost trusted proxy
added; entries before it come from the client. This is the address in warnings and, with
`splunk_forwarders.metadata: full`, in `network.forwarded_ip`; `splunk.request.x_forwarded_for` is recorded only
from a trusted proxy. Without trusted proxies both say who connected, which behind a proxy or load balancer is
the proxy.

```
PUT _cluster/settings
{"persistent":{"splunk_forwarders.trusted_proxies":["10.0.0.0/8","2001:db8::/32"]}}
```

### Upgrading from 0.9.4

* `X-Forwarded-For` is now ignored unless `splunk_forwarders.trusted_proxies` is set. Until it is, behind a proxy
  (Elastic Cloud included) `network.forwarded_ip` and the address in warnings are the proxy's, and
  `splunk.request.x_forwarded_for` is absent. Both fields exist only with `splunk_forwarders.metadata: full`; the
  header as sent is still in `splunk.request.headers`. Nothing else about receiving events changes.
* `splunk_forwarders.token_sha256` is no longer shown by `GET _cluster/settings` or `GET _nodes/settings`. The
  tokens set before the upgrade keep working, and entries without a scope mean what they did.

## Settings

| setting | default | |
|---|---|---|
| `splunk_forwarders.token_sha256` | — | allowed tokens, `name=<sha256>`, optionally `name=<sha256>:<pattern>\|<pattern>` to limit where one writes; each `PUT` replaces the list; not shown by the settings APIs |
| `splunk_forwarders.trusted_proxies` | — | IP addresses and CIDR blocks of the proxies whose `X-Forwarded-For` is believed; empty: the header is ignored |
| `splunk_forwarders.target` | `logs-splunk.s2s-default` | data stream; `{sourcetype}` / `{index}` placeholders |
| `splunk_forwarders.metadata` | `minimal` | `full`: also record the S2S stream state and request details |
| `splunk_forwarders.templates.enabled` | `true` | `false`: manage the `logs-splunk.s2s-*` index template yourself |
| `splunk_forwarders.api_key` | — | keystore; the identity events are indexed as |

All but the keystore entry are cluster settings: change one at any time, no restart.

The plugin's index template (flattened `splunk.fields`, the default pipeline) covers `logs-splunk.s2s-*`. For one
stream per sourcetype keep it by putting the placeholder in the namespace, `logs-splunk.s2s-{sourcetype}`. A
target outside `logs-splunk.s2s-*`, such as `logs-splunk.{sourcetype}-default`, gets Elasticsearch's built-in `logs`
template instead: every indexed field becomes a field of its own, and of the `@custom` pipelines only `logs@custom`
runs, not `logs-splunk.s2s@custom`.

With a placeholder, whoever holds a token picks the stream: the forwarder sets the sourcetype and the index, and
every new value creates a data stream. Use one only where the key is scoped as narrowly as the target, as
`logs-splunk.s2s-*` above is for `logs-splunk.s2s-{sourcetype}`, and give each token a scope of its own
([Security](#security)) where not every forwarder should reach every stream.

```
# the key must be able to write it: add "logs-myapp-default" to its names
PUT _cluster/settings
{"persistent":{"splunk_forwarders.target":"logs-myapp-default"}}

# back to the default
PUT _cluster/settings
{"persistent":{"splunk_forwarders.target":null}}
```

`GET _cluster/settings?include_defaults&filter_path=*.splunk_forwarders*` shows them, all but the tokens.

## Build

```bash
./build-plugin.sh                     # Elasticsearch 9.5.4 -> dist/ (Docker only; runs the tests)
ES_VERSION=9.5.5 ./build-plugin.sh
```
