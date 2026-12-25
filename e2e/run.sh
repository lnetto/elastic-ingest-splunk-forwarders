#!/usr/bin/env bash
# End-to-end test: the plugin in a real Elasticsearch, for every supported version, fed by real
# Splunk forwarders (splunk/universalforwarder and splunk/splunk, SPLUNK_VERSION, default 10.6.2.5).
#   e2e/run.sh                 every release from minEsVersion on, with the published zips
#   e2e/run.sh 9.5.4 9.6.0     those versions
#   e2e/run.sh --local 9.6.0   one version, built from this checkout
# Sets Elasticsearch up exactly as the README's "Set up" says, then for every version writes new,
# uniquely marked files that four forwarders monitor, one per path in the README:
#   uf   universal forwarder -> [httpout] -> es            (raw text, and INDEXED_EXTRACTIONS=json)
#   hf   heavy forwarder     -> [httpout] -> es            (raw text, parsed on the heavy forwarder)
#   uf2  universal forwarder -> [tcpout] hf:9997 -> hf -> [httpout] -> es
#   uf3  universal forwarder -> [httpout] hf:8088 (HEC) -> hf -> [httpout] -> es
# and checks every event arrives once, with the fields the README promises. The forwarders start
# once per run; each version's es container takes over the service name they send to. Last, one
# request body is sent by hand to check what no forwarder shows: a token's scope, X-Forwarded-For.
# Needs Docker, jq, python3 and gh.
ZIP_PREFIX=ingest-splunk-forwarders
export SPLUNK_VERSION=${SPLUNK_VERSION:-10.6.2.5}
source "$(dirname "$0")/lib.sh"
export E2E_WORK="$WORK"

N_LINES=50        # raw lines per file, plus one three-line stack trace event
N_JSON=20         # INDEXED_EXTRACTIONS=json events
WAIT_SECS=${WAIT_SECS:-300}
DS=logs-splunk.s2s-default
RUN_ID=$(date +%s)

# --- the forwarders ---------------------------------------------------------------------------

splunk_home() { case $1 in hf) echo /opt/splunk ;; *) echo /opt/splunkforwarder ;; esac; }

wait_healthy() {  # wait_healthy <service> <seconds>
  local id i st
  id=$(compose ps -q "$1")
  for i in $(seq 1 "$(($2 / 5))"); do
    st=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$id" 2>/dev/null || echo gone)
    [ "$st" = healthy ] && return 0
    [ "$st" = exited ] || [ "$st" = gone ] && break
    sleep 5
  done
  echo "$1 did not become healthy ($st):" >&2; compose logs --tail 40 "$1" >&2; return 1
}

backends_up() {
  # README "Set up": a token, of which Elasticsearch gets only the SHA-256
  TOKEN=$(python3 -c "import uuid; print(uuid.uuid4())")
  TOKEN_SHA=$(printf %s "$TOKEN" | sha256sum | cut -d' ' -f1)
  export TOKEN_SHA
  # the heavy forwarder's own HEC token, for uf3
  HEC_TOKEN=$(python3 -c "import uuid; print(uuid.uuid4())")
  export HEC_TOKEN

  # the apps each forwarder gets, and the directories it monitors (written per version)
  rm -rf "$WORK/splunk" "$WORK/data"
  local s
  for s in uf hf uf2 uf3; do
    mkdir -p "$WORK/splunk/$s" "$WORK/data/$s"
    cp -r "$E2E_DIR/splunk/$s/." "$WORK/splunk/$s/"
  done
  for s in uf hf; do
    mkdir -p "$WORK/splunk/$s/to_elastic/local"
    sed "s/@TOKEN@/$TOKEN/" "$E2E_DIR/splunk/to_elastic/local/outputs.conf" >"$WORK/splunk/$s/to_elastic/local/outputs.conf"
  done
  cp "$E2E_DIR/splunk/to_elastic/local/limits.conf" "$WORK/splunk/uf/to_elastic/local/"
  sed -i "s/@HEC_TOKEN@/$HEC_TOKEN/" "$WORK/splunk/uf3/e2e_inputs/local/outputs.conf"
  chmod -R a+rX "$WORK/splunk" "$WORK/data"

  log "Splunk $SPLUNK_VERSION forwarders: uf, hf, uf2, uf3"
  compose up -d uf hf uf2 uf3 >/dev/null 2>&1 || compose up -d uf hf uf2 uf3
  for s in uf uf2 uf3 hf; do wait_healthy "$s" 600 || return 1; done
  # install the apps and restart splunkd to load them
  for s in uf uf2 uf3 hf; do
    compose exec -T -u splunk "$s" sh -c "cp -r /e2e/apps/. $(splunk_home "$s")/etc/apps/ && $(splunk_home "$s")/bin/splunk restart" \
      >"$OUT/$s-restart.log" 2>&1 || { echo "$s: restart failed, see $OUT/$s-restart.log" >&2; return 1; }
  done
  for s in uf uf2 uf3 hf; do wait_healthy "$s" 300 || return 1; done
  for s in uf hf; do
    compose exec -T -u splunk "$s" "$(splunk_home "$s")/bin/splunk" btool outputs list httpout >"$OUT/$s-btool-httpout.txt" 2>&1 || true
  done
  log "  forwarders up"
}

# splunkd.log lines about the outputs, for the record
forwarder_logs() {
  local s
  for s in uf hf uf2 uf3; do
    compose exec -T -u splunk "$s" sh -c "grep -hiE 'httpout|HttpOutput|tcpout|TcpOutput|S2S' $(splunk_home "$s")/var/log/splunk/splunkd.log | tail -200" \
      >"$OUT/$s-splunkd-$1.log" 2>&1 || true
  done
}

# --- data ---------------------------------------------------------------------------------------

BASE_EPOCH=$(date -u -d 2026-01-02T03:04:05Z +%s)
ts_line() { date -u -d "@$((BASE_EPOCH + $1))" +%FT%T.250+0000; }   # as written in the event
ts_iso() { date -u -d "@$((BASE_EPOCH + $1))" +%FT%T.250Z; }        # as Elasticsearch shows it

# write_raw <file> <marker> <who>: N_LINES lines with a three-line stack trace in the middle; prints
# the expected events as JSON lines {message, ts}. Written under another name and renamed, so the
# forwarder reads it whole.
raw_events() {  # raw_events <marker> <who>: the events, one per line, newlines in them as \n
  local m=$1 who=$2 i
  for i in $(seq 1 "$N_LINES"); do
    printf '%s %s %s line=%03d\n' "$(ts_line "$i")" "$m" "$who" "$i"
    if [ "$i" -eq $((N_LINES / 2)) ]; then
      printf '%s %s %s ERROR boom\\n\\tat e2e.Main.run(Main.java:42)\\n\\tat e2e.Main.main(Main.java:7)\n' "$(ts_line 0)" "$m" "$who"
    fi
  done
}
write_raw() {
  local f=$1 m=$2 who=$3 ev
  raw_events "$m" "$who" | while IFS= read -r ev; do printf '%b\n' "$ev"; done >"$f.tmp"
  mv "$f.tmp" "$f"
  raw_events "$m" "$who" | while IFS= read -r ev; do
    # the event's time is the one at its start
    jq -nc --arg msg "$(printf '%b' "$ev")" --arg ts "$(date -u -d "${ev:0:28}" +%FT%T.250Z)" '{message: $msg, ts: $ts}'
  done
}

write_json() {  # write_json <file> <marker>: N_JSON JSON events, expected as above
  local f=$1 m=$2 i
  for i in $(seq 1 "$N_JSON"); do
    jq -nc --arg ts "$(ts_line "$i")" --arg m "$m" --argjson n "$i" '{ts: $ts, marker: $m, user: "alice", n: $n}'
  done >"$f.tmp"
  mv "$f.tmp" "$f"
  i=0
  while IFS= read -r line; do
    i=$((i + 1))
    jq -nc --arg msg "$line" --arg ts "$(ts_iso "$i")" '{message: $msg, ts: $ts}'
  done <"$f"
}

# --- queries ------------------------------------------------------------------------------------

count_src() {  # count_src <index> <host> <source>
  es POST "/$1/_count" "$(jq -nc --arg h "$2" --arg s "$3" \
    '{query: {bool: {filter: [{term: {"splunk.host": $h}}, {term: {"splunk.source": $s}}]}}}')" | jq -r '.count // 0'
}
docs_src() {  # docs_src <host> <source>: the documents' _source, as a JSON array
  es POST "/$DS/_search" "$(jq -nc --arg h "$1" --arg s "$2" \
    '{size: 1000, query: {bool: {filter: [{term: {"splunk.host": $h}}, {term: {"splunk.source": $s}}]}}}')" \
    | jq -c '[.hits.hits[]?._source]'
}
s2s() {  # s2s <path> [curl args]: a request to the plugin, as a forwarder (anonymous) would make it
  local p=$1; shift
  curl -s "$ES_URL$p" "$@"
}

by_token() {  # by_token <token name>: the _source of the documents that token sent, as a JSON array
  es POST "/$DS/_search" "$(jq -nc --arg t "$1" '{size: 10, query: {term: {"splunk.token_name": $t}}}')" | jq -c '[.hits.hits[]?._source]'
}

# check_path <name> <host> <source> <expected jsonl> <agent.type> <sourcetype> <time rule: parsed|read>
check_path() {
  local name=$1 host=$2 src=$3 exp=$4 atype=$5 st=$6 rule=$7 d n
  n=$(wc -l <"$exp")
  d=$(docs_src "$host" "$src")
  check "$name: events" "$n" "$(jq length <<<"$d")"
  check "$name: no duplicates" "0" "$(jq 'length - ([.[].message] | unique | length)' <<<"$d")"
  check "$name: messages exactly as written" "" \
    "$(jq -r --slurpfile e "$exp" '([$e[].message] - [.[].message]) as $miss | ([.[].message] - [$e[].message]) as $extra
        | if ($miss + $extra) == [] then "" else "missing \($miss | length): \($miss[0:2]); unexpected \($extra | length): \($extra[0:2])" end' <<<"$d")"
  check "$name: splunk.host" "$host" "$(jq -r '[.[].splunk.host] | unique | join(",")' <<<"$d")"
  check "$name: splunk.sourcetype" "$st" "$(jq -r '[.[].splunk.sourcetype] | unique | join(",")' <<<"$d")"
  check "$name: splunk.index" "e2e" "$(jq -r '[.[].splunk.index] | unique | join(",")' <<<"$d")"
  check "$name: host.name, log.file.path" "$host $src" "$(jq -r '[.[] | "\(.host.name) \(.log.file.path)"] | unique | join(",")' <<<"$d")"
  check "$name: agent.type" "$atype" "$(jq -r '[.[].agent.type] | unique | join(",")' <<<"$d")"
  check "$name: agent.version" "$SPLUNK_VERSION" "$(jq -r '[.[].agent.version] | unique | join(",")' <<<"$d")"
  check "$name: event.module" "splunk_forwarders" "$(jq -r '[.[].event.module] | unique | join(",")' <<<"$d")"
  check "$name: splunk.token_name" "e2e" "$(jq -r '[.[].splunk.token_name] | unique | join(",")' <<<"$d")"
  if [ "$rule" = parsed ]; then
    # README: @timestamp is Splunk's _time (also splunk.time) for events the forwarder parsed
    check "$name: @timestamp = splunk.time = the event's time" "" \
      "$(jq -r --slurpfile e "$exp" '($e | map({(.message): .ts}) | add) as $t
          | [.[] | select(."@timestamp" != $t[.message] or .splunk.time != $t[.message])
                 | "\(.message[0:60]): @timestamp \(."@timestamp") splunk.time \(.splunk.time) want \($t[.message])"] | .[0:3] | join("; ")' <<<"$d")"
  else
    # README: for raw text from a universal forwarder, @timestamp is when the forwarder read the line
    check "$name: @timestamp = read time, no splunk.time" "" \
      "$(jq -r --argjson since "$((V_START - 5))" '[.[] | select((."@timestamp" | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601) < $since or .splunk.time != null)
          | "\(.message[0:60]): @timestamp \(."@timestamp") splunk.time \(.splunk.time)"] | .[0:3] | join("; ")' <<<"$d")"
  fi
}

# --- one version --------------------------------------------------------------------------------

test_version() {
  local v=$1 tag r
  tag="e2e-${v//./_}-$RUN_ID"
  V_START=$(date +%s)
  local exp="$WORK/expected/$tag"
  mkdir -p "$exp"
  # README "Nothing is lost": files read while Elasticsearch is down (the previous version's es is
  # stopped, this one not started) wait in the forwarders, through connection errors and then 503s
  # until the key is in the keystore, and must arrive exactly once
  write_raw "$WORK/data/uf/$tag-early.log" "$tag-early" uf >"$exp/uf-early.jsonl"
  write_raw "$WORK/data/hf/$tag-early.log" "$tag-early" hf >"$exp/hf-early.jsonl"
  chmod a+r "$WORK"/data/*/"$tag"-early.*

  es_up || return 1
  check "plugin installed" "$ZIP_PREFIX" "$(es GET '/_cat/plugins?h=component' | sort -u | grep -x "$ZIP_PREFIX" || true)"

  # README "Set up". The token is in the node's settings from the start too (compose.yml), so that
  # what the forwarders send before the key is there is answered 503 (resend), not 403.
  r=$(es PUT /_cluster/settings "{\"persistent\":{\"splunk_forwarders.token_sha256\":[\"e2e=$TOKEN_SHA\"]}}")
  check "token_sha256 setting" "true" "$(jq -r '.acknowledged // .' <<<"$r")"
  check "no key yet: busy, the forwarder keeps the batch" '{"text":"Server is busy","code":9} 503' \
    "$(s2s /services/collector/s2s -X POST -H "Authorization: Splunk $TOKEN" -w ' %{http_code}')"
  # Polled: with anonymous access on, every user also gets the anonymous role, which Elasticsearch
  # looks up in the native role store first; until .security-7 is searchable that fails with a 500.
  local key="" i
  for i in $(seq 1 30); do
    r=$(es POST /_security/api_key '{"name":"splunk-forwarders","role_descriptors":{"writer":{"indices":[{"names":["logs-splunk.s2s-*","metrics-splunk.s2s-*"],"privileges":["create_doc","auto_configure"]}]}}}')
    key=$(jq -r '.encoded // empty' <<<"$r")
    [ -n "$key" ] && break
    sleep 2
  done
  check "API key created" "~^[A-Za-z0-9+/=]{20,}$" "${key:-$(err <<<"$r")}"
  [ -n "$key" ] || return 1
  # README "Metrics": metric events to a metrics stream (before the key, so it sees every event)
  r=$(es PUT /_ingest/pipeline/logs-splunk.s2s@custom '{"processors":[{"reroute":{"if":"ctx.event?.kind == '"'"'metric'"'"'","destination":"metrics-splunk.s2s-default"}}]}')
  check "README metrics pipeline" "true" "$(jq -r '.acknowledged // .' <<<"$r")"
  printf %s "$key" | compose exec -T es bin/elasticsearch-keystore add -x -f splunk_forwarders.api_key >/dev/null 2>&1
  r=$(es POST /_nodes/reload_secure_settings)
  check "reload_secure_settings" "1/0" "$(jq -r '"\(._nodes.successful)/\(._nodes.failed)"' <<<"$r")"

  # README "Test it"
  check "health" '{"text":"HEC is healthy","code":17}' "$(s2s /services/collector/s2s/health)"
  check "token and key work" '{"text":"Success","code":0}' "$(s2s /services/collector/s2s -X POST -H "Authorization: Splunk $TOKEN")"
  check "wrong token refused" '{"text":"Invalid token","code":4} 403' \
    "$(s2s /services/collector/s2s -X POST -H "Authorization: Splunk 00000000-0000-0000-0000-000000000000" -w ' %{http_code}')"
  check "no token refused" '{"text":"Token is required","code":2} 401' "$(s2s /services/collector/s2s -X POST -w ' %{http_code}')"

  # new files for this version, one per path
  write_raw "$WORK/data/uf/$tag.log" "$tag" uf >"$exp/uf.jsonl"
  write_json "$WORK/data/uf/$tag.json" "$tag" >"$exp/uf-json.jsonl"
  write_raw "$WORK/data/hf/$tag.log" "$tag" hf >"$exp/hf.jsonl"
  write_raw "$WORK/data/uf2/$tag.log" "$tag" uf2 >"$exp/uf2.jsonl"
  write_raw "$WORK/data/uf3/$tag.log" "$tag" uf3 >"$exp/uf3.jsonl"
  chmod a+r "$WORK"/data/*/"$tag".*

  # wait (polling) until every path has delivered at least what was written
  local paths=("e2e-uf /e2e/data/$tag-early.log $exp/uf-early.jsonl" "e2e-hf /e2e/data/$tag-early.log $exp/hf-early.jsonl"
               "e2e-uf /e2e/data/$tag.log $exp/uf.jsonl" "e2e-uf /e2e/data/$tag.json $exp/uf-json.jsonl"
               "e2e-hf /e2e/data/$tag.log $exp/hf.jsonl" "e2e-uf2 /e2e/data/$tag.log $exp/uf2.jsonl" "e2e-uf3 /e2e/data/$tag.log $exp/uf3.jsonl")
  local deadline=$(($(date +%s) + WAIT_SECS)) p h s e pending
  while :; do
    pending=""
    for p in "${paths[@]}"; do
      read -r h s e <<<"$p"
      [ "$(count_src "$DS" "$h" "$s")" -ge "$(wc -l <"$e")" ] || pending+=" $h:$(basename "$s")"
    done
    [ -z "$pending" ] && break
    [ "$(date +%s)" -ge "$deadline" ] && { log "  still waiting for:$pending after ${WAIT_SECS}s"; break; }
    sleep 3
  done
  log "  delivered $(($(date +%s) - V_START))s after the version's first file was written"
  # a resend or a late duplicate would come within a batchTimeout (5 s): look again after it
  sleep 7
  es POST "/$DS/_refresh" >/dev/null

  check_path "uf raw, sent while es was down" e2e-uf "/e2e/data/$tag-early.log" "$exp/uf-early.jsonl" splunkforwarder e2e_raw read
  check_path "hf raw, sent while es was down" e2e-hf "/e2e/data/$tag-early.log" "$exp/hf-early.jsonl" splunk e2e_raw parsed
  check_path "uf raw" e2e-uf "/e2e/data/$tag.log" "$exp/uf.jsonl" splunkforwarder e2e_raw read
  check_path "uf json" e2e-uf "/e2e/data/$tag.json" "$exp/uf-json.jsonl" splunkforwarder e2e_json parsed
  check_path "hf raw" e2e-hf "/e2e/data/$tag.log" "$exp/hf.jsonl" splunk e2e_raw parsed
  # README: events a heavy forwarder relays carry its agent.type, over TCP and HTTP alike
  check_path "uf2 via hf (tcp)" e2e-uf2 "/e2e/data/$tag.log" "$exp/uf2.jsonl" splunk e2e_raw parsed
  check_path "uf3 via hf (http)" e2e-uf3 "/e2e/data/$tag.log" "$exp/uf3.jsonl" splunk e2e_raw parsed

  # stack traces: one event, its indented lines kept
  local d
  for p in "e2e-uf uf" "e2e-hf hf" "e2e-uf2 uf2" "e2e-uf3 uf3"; do
    read -r h s <<<"$p"
    d=$(docs_src "$h" "/e2e/data/$tag.log")
    check "$s: stack trace is one event of 3 lines" "1 3" \
      "$(jq -r '[.[] | select(.message | contains("ERROR boom"))] | "\(length) \(.[0].message | split("\n") | length)"' <<<"$d")"
  done

  # indexed fields from INDEXED_EXTRACTIONS=json, in flattened splunk.fields
  d=$(docs_src e2e-uf "/e2e/data/$tag.json")
  check "uf json: splunk.fields user/marker/n" "" \
    "$(jq -r --arg m "$tag" '[.[] | select(.splunk.fields.user != "alice" or .splunk.fields.marker != $m
        or (.splunk.fields.n | tostring) != (.message | fromjson | .n | tostring)) | .splunk.fields] | .[0:2] | map(tostring) | join("; ")' <<<"$d")"
  r=$(esql "FROM $DS | WHERE KQL(\"splunk.fields.marker: \\\"$tag\\\"\") | STATS n = COUNT(*)")
  check "ESQL KQL() on splunk.fields" "$N_JSON" "$(col n <<<"$r")$(err <<<"$r")"

  # README "Test it" ES|QL; every version's Elasticsearch is new, so the counts are this version's alone
  r=$(esql "FROM $DS | WHERE splunk.sourcetype LIKE \"e2e_*\" | STATS events = COUNT(*) BY splunk.host, splunk.sourcetype | SORT splunk.host, splunk.sourcetype")
  check "README ESQL: events per host and sourcetype (this version's data only)" \
    "e2e-hf/e2e_raw=$((2 * (N_LINES + 1))) e2e-uf/e2e_json=$N_JSON e2e-uf/e2e_raw=$((2 * (N_LINES + 1))) e2e-uf2/e2e_raw=$((N_LINES + 1)) e2e-uf3/e2e_raw=$((N_LINES + 1))" \
    "$(jq -r '[.values[]? | "\(.[1])/\(.[2])=\(.[0])"] | join(" ")' <<<"$r")$(err <<<"$r")"

  # README "Metrics": the heavy forwarder's own _metrics arrive as metric events, rerouted
  local mdeadline=$(($(date +%s) + 120)) mc=0
  while [ "$(date +%s)" -lt "$mdeadline" ]; do
    mc=$(es POST '/metrics-splunk.s2s-default/_count' '{"query":{"term":{"splunk.host":"e2e-hf"}}}' | jq -r '.count // 0')
    [ "$mc" -ge 1 ] && break
    sleep 5
  done
  check "metric events from hf rerouted to metrics-splunk.s2s-default" ">=1" "$mc"
  r=$(es POST '/metrics-splunk.s2s-default/_search' '{"size":1,"query":{"term":{"splunk.host":"e2e-hf"}}}')
  check "metric event: event.kind, a number in splunk.fields" "metric true" \
    "$(jq -r '.hits.hits[0]._source | "\(.event.kind) \([(.splunk.fields // {}) | to_entries[] | .value | numbers] | length > 0)"' <<<"$r")"
  check "no metric events left in $DS" "0" "$(es POST "/$DS/_count" '{"query":{"term":{"event.kind":"metric"}}}' | jq -r '.count')"

  # README "Security". One request body a universal forwarder sent (its telemetry event, Splunk index
  # _introspection; the unit tests' sample) goes in by hand, each time with a token of its own: the
  # token is part of the document id, so each makes a new document, found by its splunk.token_name.
  local body="$REPO_DIR/plugin/src/test/resources/bodies/uf-10.6.2.5-telemetry-no-time.bin" t n sha_in sha_out sha_xff
  local t_in t_out t_xff
  for n in in out xff; do
    t=$(python3 -c "import uuid; print(uuid.uuid4())")
    printf -v "t_$n" %s "$t"
    printf -v "sha_$n" %s "$(printf %s "$t" | sha256sum | cut -d' ' -f1)"
  done
  send_body() {  # send_body <token> [curl args]
    local tok=$1; shift
    s2s /services/collector/s2s -X POST -H "Authorization: Splunk $tok" -H 'Content-Type: application/octet-stream' --data-binary "@$body" "$@"
  }
  # full metadata, so that the documents say where the plugin thinks they came from
  r=$(es PUT /_cluster/settings "$(jq -nc --arg e "e2e=$TOKEN_SHA" --arg i "e2e-in=$sha_in:logs-other-*|logs-splunk.s2s-*" \
    --arg o "e2e-out=$sha_out:logs-other-*|metrics-splunk.s2s-*" --arg x "e2e-xff=$sha_xff" \
    '{persistent: {"splunk_forwarders.metadata": "full", "splunk_forwarders.token_sha256": [$e, $i, $o, $x]}}')")
  check "scoped token_sha256 entries" "true" "$(jq -r '.acknowledged // .' <<<"$r")"
  # README: the fingerprints are not shown, in the cluster's settings or the node's (compose.yml sets one there)
  check "token_sha256 is not shown by the settings APIs" "" \
    "$({ es GET '/_cluster/settings?include_defaults=true&flat_settings=true'; es GET '/_nodes/settings?flat_settings=true'; } | grep -oE "token_sha256|$TOKEN_SHA|$sha_in" | sort -u | tr '\n' ' ')"
  check "the other settings are shown" "full" "$(es GET '/_cluster/settings?flat_settings=true' | jq -r '.persistent["splunk_forwarders.metadata"]')"
  r=$(es PUT /_cluster/settings "{\"persistent\":{\"splunk_forwarders.token_sha256\":[\"e2e=$TOKEN_SHA:Not A Scope\"]}}")
  check "a bad scope is refused, the entry named by its position" "~scope of entry 1" "$(err <<<"$r")"
  check "and not sent back" "0" "$(grep -c 'Not A Scope' <<<"$r" || true)"
  # a token whose scope the destination is outside of: answered 200 (a refusal would be resent forever), nothing indexed
  check "out-of-scope token: answered success" '{"text":"Success","code":0} 200' "$(send_body "$t_out" -w ' %{http_code}')"
  # X-Forwarded-For from anyone is ignored: no trusted_proxies yet
  check "X-Forwarded-For, no trusted proxies: answered success" '{"text":"Success","code":0}' "$(send_body "$t_xff" -H 'X-Forwarded-For: 203.0.113.9')"
  # and believed from a trusted proxy: the address this test's requests arrive from, as the document just
  # indexed has it. This token's scope has the destination in it.
  es POST "/$DS/_refresh" >/dev/null
  local peer
  peer=$(by_token e2e-xff | jq -r '.[0].splunk.request.remote_address // empty')
  r=$(es PUT /_cluster/settings "$(jq -nc --arg p "$peer" '{persistent: {"splunk_forwarders.trusted_proxies": [$p, "192.0.2.0/24"]}}')")
  check "trusted_proxies setting" "true" "$(jq -r '.acknowledged // .' <<<"$r")"
  check "in-scope token, X-Forwarded-For from a trusted proxy: answered success" '{"text":"Success","code":0}' \
    "$(send_body "$t_in" -H 'X-Forwarded-For: 198.51.100.1, 203.0.113.9, 192.0.2.7')"
  r=$(es PUT /_cluster/settings '{"persistent":{"splunk_forwarders.trusted_proxies":["not-an-address"]}}')
  check "a trusted_proxies entry that is no address or block is refused" "400" "$(jq -r '.status // .' <<<"$r")"
  r=$(es PUT /_cluster/settings "{\"persistent\":{\"splunk_forwarders.metadata\":null,\"splunk_forwarders.trusted_proxies\":null,\"splunk_forwarders.token_sha256\":[\"e2e=$TOKEN_SHA\"]}}")
  check "settings back as they were" "true" "$(jq -r '.acknowledged // .' <<<"$r")"
  es POST "/$DS/_refresh" >/dev/null
  check "in-scope token: its event is indexed" "1 _introspection" "$(by_token e2e-in | jq -r '"\(length) \([.[].splunk.index] | unique | join(","))"')"
  check "out-of-scope token: nothing indexed" "0" "$(by_token e2e-out | jq length)"
  check "out-of-scope events are warned about in the Elasticsearch log" ">=1" \
    "$(compose logs es 2>&1 | grep -c 'outside the scope of their token.*token \[e2e-out\]' || true)"
  # the address is the connection's (not the header's), and the request records no chain
  check "X-Forwarded-For ignored by default: forwarded_ip is the peer, no x_forwarded_for" "1 true null" \
    "$(by_token e2e-xff | jq -r '"\(length) \(.[0].network.forwarded_ip != null and .[0].network.forwarded_ip == .[0].splunk.request.remote_address) \(.[0].splunk.request.x_forwarded_for)"')"
  check "X-Forwarded-For from a trusted proxy: forwarded_ip is the last entry that is no proxy" "203.0.113.9 198.51.100.1, 203.0.113.9, 192.0.2.7" \
    "$(by_token e2e-in | jq -r '"\(.[0].network.forwarded_ip) \(.[0].splunk.request.x_forwarded_for)"')"

  # nothing rejected, nothing failed in the plugin
  check "failure store empty" "0" "$(es GET "/$DS::failures/_count" | jq -r '.count // (.error.type // .)')"
  check "no plugin errors in the Elasticsearch log" "" \
    "$(compose logs es 2>&1 | grep -E 'splunk_forwarders' | grep -E 'docs failed|request failed|undecodable|check failed' | head -3)"
  forwarder_logs "$v"
  # down until the next version's es starts: what the forwarders read meanwhile must wait for it
  compose stop es >/dev/null 2>&1
}

main
