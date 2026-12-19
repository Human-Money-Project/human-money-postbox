#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVER_BIN=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin)
      SERVER_BIN="${2:-}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--bin /path/to/human-money-postbox]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if ! command -v php >/dev/null 2>&1; then
  echo "Error: 'php' (>= 8.1 + ext-sodium) is required." >&2
  exit 1
fi

PHP_OK="$(php -r 'echo (PHP_VERSION_ID >= 80100 && function_exists("sodium_crypto_sign_detached") && in_array("sha3-256", hash_algos(), true)) ? "ok" : "fail";' 2>/dev/null || echo "fail")"
if [[ "$PHP_OK" != "ok" ]]; then
  echo "Error: PHP >= 8.1 with ext-sodium and sha3-256 is required." >&2
  exit 1
fi

if [[ -z "$SERVER_BIN" ]]; then
  SERVER_BIN="${ROOT_DIR}/rust/target/debug/human-money-postbox"
  if [[ ! -x "$SERVER_BIN" ]]; then
    cargo build --offline --manifest-path "${ROOT_DIR}/rust/Cargo.toml"
  fi
fi

PASS=0
TMP_DIR="$(mktemp -d)"
PHP_PID=""

cleanup() {
  if [[ -n "$PHP_PID" ]] && kill -0 "$PHP_PID" 2>/dev/null; then
    kill "$PHP_PID" 2>/dev/null || true
    wait "$PHP_PID" 2>/dev/null || true
  fi
  if [[ -d "$TMP_DIR" ]]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT

ok() {
  PASS=$((PASS + 1))
  echo "  [PASS] $1"
}

fail() {
  echo "  [FAIL] $1" >&2
  exit 1
}

assert_eq() {
  if [[ "$1" == "$2" ]]; then
    ok "$3 ($1)"
  else
    fail "$3: expected '$2', got '$1'"
  fi
}

assert_contains() {
  if [[ "$1" == *"$2"* ]]; then
    ok "$3"
  else
    fail "$3: missing '$2' in '$1'"
  fi
}

pick_free_port() {
  for p in $(seq 19100 19199); do
    if ! (echo >/dev/tcp/127.0.0.1/"$p") 2>/dev/null; then
      echo "$p"
      return 0
    fi
  done
  echo "No free loopback port" >&2
  exit 1
}

rand_nonce() {
  od -tx1 -An -N16 /dev/urandom | tr -d ' \n'
}

start_php_server() {
  local docroot="$1"
  local admin_pk="$2"
  local max_inodes="$3"
  local workers="$4"
  local port="$5"
  local log_file="$6"

  mkdir -p "$docroot"
  cp "${ROOT_DIR}/php/sync.php" "${ROOT_DIR}/php/lock_handler.php" "${ROOT_DIR}/php/index.html" "${ROOT_DIR}/php/robots.txt" "$docroot/"
  cat > "$docroot/config.php" <<EOF
<?php
return [
    'admin_pubkey' => '${admin_pk}',
    'data_dir' => 'postbox_data',
    'max_members' => 300,
    'max_total_storage_mb' => 64,
    'disable_rate_limit' => true,
    'channels' => [
        'card' => ['max_bytes' => 524288, 'ttl_days' => 0],
        'post' => ['max_bytes' => 131072, 'ttl_days' => 30],
    ],
    'lock' => [
        'enabled' => true,
        'max_retention_quarter' => 8159,
        'max_inodes' => ${max_inodes},
        'pow_base_bits' => 0,
        'allow_pow_tickets' => false,
        'ticket_pow_bits' => 16,
    ],
];
EOF
  PHP_CLI_SERVER_WORKERS="$workers" php -S "127.0.0.1:${port}" -t "$docroot" "$docroot/sync.php" > "$log_file" 2>&1 &
  PHP_PID=$!
  for _ in $(seq 1 40); do
    if curl -sf "http://127.0.0.1:${port}/sync.php?info" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  cat "$log_file" >&2 || true
  fail "PHP test server failed to start on port $port"
}

stop_php_server() {
  if [[ -n "$PHP_PID" ]] && kill -0 "$PHP_PID" 2>/dev/null; then
    kill "$PHP_PID" 2>/dev/null || true
    wait "$PHP_PID" 2>/dev/null || true
  fi
  PHP_PID=""
}

issue_ticket() {
  local base_url="$1"
  local admin_sk="$2"
  local admin_pk="$3"
  local anchor_id="$4"
  local quarter="$5"
  local out_file="$6"
  local brs="${7:-}"
  local req_file="${out_file}.req"

  if [[ -n "$brs" ]]; then
    printf '{"anchor_id":"%s","retain_until_quarter":%s,"bound_root_slot":"%s","pow_timestamp":null,"pow_nonce":null}' "$anchor_id" "$quarter" "$brs" > "$req_file"
  else
    printf '{"anchor_id":"%s","retain_until_quarter":%s,"pow_timestamp":null,"pow_nonce":null}' "$anchor_id" "$quarter" > "$req_file"
  fi
  local ts nonce sig code
  ts="$(date +%s)"
  nonce="$(rand_nonce)"
  sig="$("$SERVER_BIN" sign-test sign-member --sk "$admin_sk" --method POST --channel lock_ticket --ts "$ts" --nonce "$nonce" --body-file "$req_file")"
  code="$(curl -s -o "$out_file" -w '%{http_code}' -X POST \
    -H "X-Drop-Pubkey: $admin_pk" \
    -H "X-Drop-Timestamp: $ts" \
    -H "X-Drop-Nonce: $nonce" \
    -H "X-Drop-Signature: $sig" \
    -H 'Content-Type: application/json' \
    --data-binary "@$req_file" \
    "${base_url}/sync.php?lock_ticket")"
  echo "$code"
}

echo "=== PHP Lock Channel Concurrency, Abort, Rollback, Quota & GC Tests ==="
read -r ADMIN_SK ADMIN_PK <<< "$("$SERVER_BIN" sign-test keygen)"
PORT1="$(pick_free_port)"
DOC1="$TMP_DIR/doc1"
start_php_server "$DOC1" "$ADMIN_PK" 50000 8 "$PORT1" "$TMP_DIR/php1.log"
URL1="http://127.0.0.1:${PORT1}"
DATA1="${URL1}/postbox_data"
LOCK_PUB="$(curl -sf "${URL1}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"
[[ ${#LOCK_PUB} -eq 64 ]] || fail "Invalid lock_pub from PHP ?lock_selftest"
QTR=8125

echo "--- Test 1: 16-way parallel writer race on identical slot (link() + mkdir lock) ---"
ANCHOR_RACE="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --anchor-tag "race" --variant anchor_id)"
assert_eq "$(issue_ticket "$URL1" "$ADMIN_SK" "$ADMIN_PK" "$ANCHOR_RACE" "$QTR" "$TMP_DIR/race_ticket.json")" "200" "Issued GenesisTicket for race test"

mkdir -p "$TMP_DIR/race"
for i in $(seq 0 15); do
  "$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/race_ticket.json" --anchor-tag "race" --variant "race:${i}" > "$TMP_DIR/race/req_${i}.json"
done

pids=()
for i in $(seq 0 15); do
  (
    curl -s -o "$TMP_DIR/race/resp_${i}.json" -w '%{http_code}' -X POST \
      -H 'Content-Type: application/json' \
      --data-binary "@$TMP_DIR/race/req_${i}.json" \
      "${URL1}/sync.php?lock" > "$TMP_DIR/race/code_${i}.txt"
  ) &
  pids+=("$!")
done
for pid in "${pids[@]}"; do
  wait "$pid"
done

ok_cnt=0
conf_cnt=0
for i in $(seq 0 15); do
  c="$(cat "$TMP_DIR/race/code_${i}.txt")"
  [[ "$c" == "200" ]] || fail "Race request $i returned HTTP $c: $(cat "$TMP_DIR/race/resp_${i}.json")"
  r="$(cat "$TMP_DIR/race/resp_${i}.json")"
  if [[ "$r" == *'"status":"ok"'* ]]; then
    ok_cnt=$((ok_cnt + 1))
  elif [[ "$r" == *'"status":"conflict"'* ]]; then
    conf_cnt=$((conf_cnt + 1))
  else
    fail "Unexpected race response $i: $r"
  fi
done
assert_eq "$ok_cnt" "1" "Exactly 1 parallel writer wins FirstWrite"
assert_eq "$conf_cnt" "15" "Remaining 15 parallel writers receive ConflictSeen"
RACE_REL="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --anchor-tag "race" --variant read_path)"
assert_eq "$(curl -sf "${DATA1}/${RACE_REL}" | wc -c | tr -d ' ')" "701" "Winning static .lock file is intact (701B)"

echo "--- Test 2: Aborted client retry (ignore_user_abort(true) + idempotency) ---"
ANCHOR_ABT="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --anchor-tag "abort" --variant anchor_id)"
assert_eq "$(issue_ticket "$URL1" "$ADMIN_SK" "$ADMIN_PK" "$ANCHOR_ABT" "$QTR" "$TMP_DIR/abt_ticket.json")" "200" "Issued ticket for abort test"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/abt_ticket.json" --anchor-tag "abort" --variant "seq:0" > "$TMP_DIR/abt_req.json"
curl --max-time 0.002 -s -o /dev/null -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/abt_req.json" "${URL1}/sync.php?lock" || true
sleep 0.25
ABT_RETRY="$(curl -sf -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/abt_req.json" "${URL1}/sync.php?lock")"
assert_contains "$ABT_RETRY" '"status":"ok"' "Retry after aborted connection succeeds cleanly"
assert_contains "$ABT_RETRY" '"kind":"first_write"' "Retry receives FirstWrite (never treated as conflict)"

echo "--- Test 3: Simulated hoster snapshot rollback triggers Self-Freeze ---"
ANCHOR_RB="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --anchor-tag "rollback" --variant anchor_id)"
assert_eq "$(issue_ticket "$URL1" "$ADMIN_SK" "$ADMIN_PK" "$ANCHOR_RB" "$QTR" "$TMP_DIR/rb_ticket.json")" "200" "Issued ticket for rollback test"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/rb_ticket.json" --anchor-tag "rollback" --variant "seq:0" > "$TMP_DIR/rb_b0.json"
assert_contains "$(curl -sf -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/rb_b0.json" "${URL1}/sync.php?lock")" '"write_seq":1' "Committed write_seq=1 before backup snapshot"

cp -a "${DOC1}/postbox_data" "${TMP_DIR}/rollback_snapshot"

"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/rb_ticket.json" --anchor-tag "rollback" --variant "seq:1" > "$TMP_DIR/rb_b1.json"
curl -sf -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/rb_b1.json" "${URL1}/sync.php?lock" > "$TMP_DIR/rb_head2.json"
assert_contains "$(cat "$TMP_DIR/rb_head2.json")" '"write_seq":2' "Captured server-signed receipt at write_seq=2"

rm -rf "${DOC1}/postbox_data"
cp -a "${TMP_DIR}/rollback_snapshot" "${DOC1}/postbox_data"

"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/rb_ticket.json" --receipt-json "$TMP_DIR/rb_head2.json" --anchor-tag "rollback" --variant "seq:2" > "$TMP_DIR/rb_detect.json"
RB_CODE="$(curl -s -o "$TMP_DIR/rb_detect_resp.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/rb_detect.json" "${URL1}/sync.php?lock")"
assert_eq "$RB_CODE" "409" "Client presenting write_seq=2 receipt after rollback triggers 409"
assert_contains "$(cat "$TMP_DIR/rb_detect_resp.json")" '"bucket_self_frozen"' "Bucket enters Self-Frozen state"

"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/rb_ticket.json" --anchor-tag "rollback" --variant "seq:3" > "$TMP_DIR/rb_after.json"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/rb_after.json" "${URL1}/sync.php?lock")" "409" "Self-frozen bucket rejects subsequent writes (409)"

stop_php_server

echo "--- Test 4: Inode budget (80%/100%), DELETE ?account immunity & simulated-clock GC ---"
read -r ADMIN2_SK ADMIN2_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r FRIEND2_SK FRIEND2_PK <<< "$("$SERVER_BIN" sign-test keygen)"
PORT2="$(pick_free_port)"
DOC2="$TMP_DIR/doc2"
start_php_server "$DOC2" "$ADMIN2_PK" 5 2 "$PORT2" "$TMP_DIR/php2.log"
URL2="http://127.0.0.1:${PORT2}"
DATA2="${URL2}/postbox_data"
LP2="$(curl -sf "${URL2}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"

# Authorize friend2 in 'lock' and 'card'
printf '{"pubkeys":["%s"]}' "$FRIEND2_PK" > "$TMP_DIR/f2.json"
for ch in lock card; do
  ts="$(date +%s)"; nonce="$(rand_nonce)"
  sig="$("$SERVER_BIN" sign-test sign-admin --sk "$ADMIN2_SK" --action PUT_MEMBERS --channel "$ch" --ts "$ts" --nonce "$nonce" --body-file "$TMP_DIR/f2.json")"
  assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "X-Drop-Pubkey: $ADMIN2_PK" -H "X-Drop-Timestamp: $ts" -H "X-Drop-Nonce: $nonce" -H "X-Drop-Signature: $sig" --data-binary "@$TMP_DIR/f2.json" "${URL2}/sync.php?members&channel=${ch}")" "200" "Authorized friend2 in channel $ch"
done

ANCHOR_Q="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP2" --admin-pub "$ADMIN2_PK" --admin-sk "$ADMIN2_SK" --quarter "$QTR" --anchor-tag "quota" --variant anchor_id)"
printf '{"anchor_id":"%s","retain_until_quarter":%s,"pow_timestamp":null,"pow_nonce":null}' "$ANCHOR_Q" "$QTR" > "$TMP_DIR/qt_req.json"
ts="$(date +%s)"; nonce="$(rand_nonce)"
sig="$("$SERVER_BIN" sign-test sign-member --sk "$FRIEND2_SK" --method POST --channel lock_ticket --ts "$ts" --nonce "$nonce" --body-file "$TMP_DIR/qt_req.json")"
curl -sf -X POST -H "X-Drop-Pubkey: $FRIEND2_PK" -H "X-Drop-Timestamp: $ts" -H "X-Drop-Nonce: $nonce" -H "X-Drop-Signature: $sig" -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/qt_req.json" "${URL2}/sync.php?lock_ticket" > "$TMP_DIR/qt_resp.json"

for i in 0 1 2 3; do
  "$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP2" --admin-pub "$ADMIN2_PK" --admin-sk "$ADMIN2_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/qt_resp.json" --anchor-tag "quota" --variant "seq:${i}" > "$TMP_DIR/q_s${i}.json"
  assert_contains "$(curl -sf -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/q_s${i}.json" "${URL2}/sync.php?lock")" '"status":"ok"' "Committed quota slot $i (4/5 = 80%)"
done
assert_contains "$(curl -sf "${URL2}/sync.php?info")" '"inode_warning":true' "GET ?info flags inode_warning=true at 80% budget"

"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP2" --admin-pub "$ADMIN2_PK" --admin-sk "$ADMIN2_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/qt_resp.json" --anchor-tag "quota" --variant "seq:4" > "$TMP_DIR/q_s4.json"
assert_contains "$(curl -sf -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/q_s4.json" "${URL2}/sync.php?lock")" '"status":"ok"' "Committed 5th slot (100% budget)"

ANCHOR_Q2="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP2" --admin-pub "$ADMIN2_PK" --admin-sk "$ADMIN2_SK" --quarter "$QTR" --anchor-tag "quota-full" --variant anchor_id)"
assert_eq "$(issue_ticket "$URL2" "$ADMIN2_SK" "$ADMIN2_PK" "$ANCHOR_Q2" "$QTR" "$TMP_DIR/qt_full.json")" "507" "New POST ?lock_ticket rejected with 507 at 100% inode budget"

# Friend deletes own account -> active locks MUST survive!
ts="$(date +%s)"; nonce="$(rand_nonce)"
sig="$("$SERVER_BIN" sign-test sign-member --sk "$FRIEND2_SK" --method DELETE_ACCOUNT --ts "$ts" --nonce "$nonce")"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "X-Drop-Pubkey: $FRIEND2_PK" -H "X-Drop-Timestamp: $ts" -H "X-Drop-Nonce: $nonce" -H "X-Drop-Signature: $sig" "${URL2}/sync.php?account")" "200" "DELETE ?account succeeds for friend2"

Q_REL0="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP2" --admin-pub "$ADMIN2_PK" --admin-sk "$ADMIN2_SK" --quarter "$QTR" --anchor-tag "quota" --variant read_path_seq:0)"
assert_eq "$(curl -sf "${DATA2}/${Q_REL0}" | wc -c | tr -d ' ')" "701" "Active 701B lock survives DELETE ?account & full inode budget"

PURGE_AT="$(php -r "require '${DOC2}/lock_handler.php'; echo lock_purge_after_secs(${QTR});")"
GC_BEFORE="$(php "${DOC2}/lock_handler.php" --gc --config="${DOC2}/config.php" --now="$((PURGE_AT - 1))")"
assert_contains "$GC_BEFORE" "purged_buckets=0 purged_inodes=0" "GC 1s before retention deadline keeps bucket intact"
assert_eq "$(curl -sf "${DATA2}/${Q_REL0}" | wc -c | tr -d ' ')" "701" "Lock remains readable 1s before retention expiry"

GC_AFTER="$(php "${DOC2}/lock_handler.php" --gc --config="${DOC2}/config.php" --now="${PURGE_AT}")"
assert_contains "$GC_AFTER" "purged_buckets=1 purged_inodes=5" "GC at Quartalsende + 30d purges expired bucket & 5 inodes"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' "${DATA2}/${Q_REL0}")" "404" "Expired lock returns 404 after retention GC"
assert_contains "$(curl -sf "${URL2}/sync.php?info")" '"used_inodes":0' "GET ?info reports used_inodes=0 after GC"

stop_php_server

echo "--- Test 5 (SYNC-S07-01/02): Atomic partial-batch abort, exact nonce expiry & 409 freeze code ---"
read -r ADMIN3_SK ADMIN3_PK <<< "$("$SERVER_BIN" sign-test keygen)"
PORT3="$(pick_free_port)"
DOC3="$TMP_DIR/doc3"
start_php_server "$DOC3" "$ADMIN3_PK" 50000 4 "$PORT3" "$TMP_DIR/php3.log"
URL3="http://127.0.0.1:${PORT3}"
DATA3="${URL3}/postbox_data"
LP3="$(curl -sf "${URL3}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"

ANCHOR_C1="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP3" --admin-pub "$ADMIN3_PK" --admin-sk "$ADMIN3_SK" --quarter "$QTR" --anchor-tag "s07-c1" --variant anchor_id)"
assert_eq "$(issue_ticket "$URL3" "$ADMIN3_SK" "$ADMIN3_PK" "$ANCHOR_C1" "$QTR" "$TMP_DIR/c1_ticket.json")" "200" "Issued ticket for S07-C1"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP3" --admin-pub "$ADMIN3_PK" --admin-sk "$ADMIN3_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/c1_ticket.json" --anchor-tag "s07-c1" --variant init > "$TMP_DIR/c1_init.json"

# Craft [entry0, entry1, entry2] where entry2 claims the exact same (entry0.slot, branch 0) -> 409 output_branch_already_claimed
php -r '
  $req = json_decode(file_get_contents($argv[1]), true);
  $a32 = hex2bin($req["anchor_id"]);
  $e0 = hex2bin($req["entries"][0]);
  $slot0 = substr($e0, 5, 32);
  $recv1SkSeed = str_repeat(chr(93), 32);
  $recv1Kp = sodium_crypto_sign_seed_keypair($recv1SkSeed);
  $recv1Sk = sodium_crypto_sign_secretkey($recv1Kp);
  $recv1Pub = sodium_crypto_sign_publickey($recv1Kp);
  $slot2 = hash("sha256", "HUMOCO_SYNC_SLOT_V1" . $a32 . str_repeat(chr(0x33), 32), true);
  $child2 = str_repeat(chr(0x33), 32);
  $recv2Hash = str_repeat(chr(0x78), 32);
  $dig = hash("sha256", "HUMOCO_CAUSAL_OUTPUT_V1" . $a32 . $slot2 . $slot0 . "\x00" . pack("V", 1) . $child2 . $recv1Pub . $recv2Hash . "\x00" . str_repeat("\0", 32) . hash("sha256", str_repeat("\x67", 361), true), true);
  $csig = sodium_crypto_sign_detached($dig, $recv1Sk);
  $nonce = 0;
  for (;; $nonce++) {
    $h = hash("sha256", "HUMOCO_LOCK_POW_V1" . $slot2 . $child2 . pack("V", 1) . pack("P", $nonce), true);
    if (ord($h[0]) === 0) break;
  }
  $wire2 = "HMLK\x01" . $slot2 . $slot0 . "\x00" . pack("V", 1) . $child2 . $recv1Pub . $recv2Hash . "\x00" . str_repeat("\0", 32) . $csig . "\x00" . str_repeat("\0", 64) . str_repeat("\x67", 361) . pack("P", $nonce);
  $req["entries"][] = bin2hex($wire2);
  file_put_contents($argv[2], json_encode($req, JSON_UNESCAPED_SLASHES));
' "$TMP_DIR/c1_init.json" "$TMP_DIR/c1_abort_claim.json"

ABT_CODE="$(curl -s -o "$TMP_DIR/c1_abort_resp.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/c1_abort_claim.json" "${URL3}/sync.php?lock")"
assert_eq "$ABT_CODE" "409" "SYNC-S07-01: duplicate branch claim in batch returns 409"
assert_contains "$(cat "$TMP_DIR/c1_abort_resp.json")" '"output_branch_already_claimed"' "SYNC-S07-01: 409 error is output_branch_already_claimed"
C1_REL0="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP3" --admin-pub "$ADMIN3_PK" --admin-sk "$ADMIN3_SK" --quarter "$QTR" --anchor-tag "s07-c1" --variant read_path)"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' "${DATA3}/${C1_REL0}")" "404" "SYNC-S07-01: aborted prefix entry0 MUST NOT remain readable on disk (404)"
assert_contains "$(curl -sf "${URL3}/sync.php?info")" '"used_inodes":0' "SYNC-S07-01: used_inodes stays 0 after aborted batch"

# Exact-second nonce expiry check (SYNC-S07-02)
NONCE_BOUNDARY="$(php -r '
  require $argv[1];
  $p = lock_paths($argv[2]);
  $ok1 = lock_consume_nonce($p, "req:exact120", 120, 1795000000);
  $okEq = lock_consume_nonce($p, "req:exact120", 120, 1795000120);
  $okAfter = lock_consume_nonce($p, "req:exact120", 120, 1795000121);
  echo ($ok1 ? "1" : "0") . ":" . ($okEq ? "1" : "0") . ":" . ($okAfter ? "1" : "0");
' "${DOC3}/lock_handler.php" "${DOC3}/postbox_data")"
assert_eq "$NONCE_BOUNDARY" "1:0:1" "SYNC-S07-02: lock_consume_nonce rejects replay at exact exp == now"

# Self-frozen bucket ticket returns canonical bucket_self_frozen (SYNC-S07-02)
ANCHOR_SF="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP3" --admin-pub "$ADMIN3_PK" --admin-sk "$ADMIN3_SK" --quarter "$QTR" --anchor-tag "s07-sf" --variant anchor_id)"
assert_eq "$(issue_ticket "$URL3" "$ADMIN3_SK" "$ADMIN3_PK" "$ANCHOR_SF" "$QTR" "$TMP_DIR/sf_ticket.json")" "200" "Issued ticket for S07-SF"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP3" --admin-pub "$ADMIN3_PK" --admin-sk "$ADMIN3_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/sf_ticket.json" --anchor-tag "s07-sf" --variant seq:0 > "$TMP_DIR/sf_b0.json"
curl -sf -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/sf_b0.json" "${URL3}/sync.php?lock" > "$TMP_DIR/sf_rec0.json"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP3" --admin-pub "$ADMIN3_PK" --admin-sk "$ADMIN3_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/sf_ticket.json" --anchor-tag "s07-sf" --variant seq:1 > "$TMP_DIR/sf_b1.json"
curl -sf -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/sf_b1.json" "${URL3}/sync.php?lock" > "$TMP_DIR/sf_rec1.json"
# Force bucket tombstone rollback check by deleting bucket metadata & presenting rec1
rm -rf "${DOC3}/postbox_data/.locks_meta/buckets/"*.json
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP3" --admin-pub "$ADMIN3_PK" --admin-sk "$ADMIN3_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/sf_ticket.json" --receipt-json "$TMP_DIR/sf_rec1.json" --anchor-tag "s07-sf" --variant seq:2 > "$TMP_DIR/sf_rb.json"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/sf_rb.json" "${URL3}/sync.php?lock")" "409" "Triggered self_frozen on s07-sf"
assert_eq "$(issue_ticket "$URL3" "$ADMIN3_SK" "$ADMIN3_PK" "$ANCHOR_SF" "$QTR" "$TMP_DIR/sf_ticket_after.json")" "409" "POST ?lock_ticket on self_frozen returns 409"
assert_contains "$(cat "$TMP_DIR/sf_ticket_after.json")" '"error":"bucket_self_frozen"' "SYNC-S07-02: POST ?lock_ticket reports canonical bucket_self_frozen"

stop_php_server

echo "--- Test 6 (SYNC-S07-05/06/08): Static If-None-Match, CLI router hardening, bounded bodies & max_buckets cap ---"
read -r H_ADMIN_SK H_ADMIN_PK <<< "$("$SERVER_BIN" sign-test keygen)"
H_PORT="$(pick_free_port)"
H_DOC="$TMP_DIR/h_doc"
mkdir -p "$H_DOC"
cp "${ROOT_DIR}/php/sync.php" "${ROOT_DIR}/php/lock_handler.php" "${ROOT_DIR}/php/index.html" "${ROOT_DIR}/php/robots.txt" "$H_DOC/"
cat > "$H_DOC/config.php" <<EOF
<?php
return [
    'admin_pubkey' => '${H_ADMIN_PK}',
    'data_dir' => 'postbox_data',
    'max_members' => 300,
    'max_total_storage_mb' => 64,
    'disable_rate_limit' => true,
    'channels' => ['card' => ['max_bytes' => 524288, 'ttl_days' => 0]],
    'lock' => [
        'enabled' => true,
        'max_retention_quarter' => 8159,
        'max_inodes' => 50,
        'max_buckets' => 1,
        'pow_base_bits' => 0,
        'allow_pow_tickets' => false,
        'ticket_pow_bits' => 16,
    ],
];
EOF
PHP_CLI_SERVER_WORKERS=2 php -S "127.0.0.1:${H_PORT}" -t "$H_DOC" "$H_DOC/sync.php" > "$TMP_DIR/h.log" 2>&1 &
PHP_PID=$!
for _ in $(seq 1 40); do
  if curl -sf "http://127.0.0.1:${H_PORT}/sync.php?info" >/dev/null 2>&1; then break; fi
  sleep 0.1
done
H_URL="http://127.0.0.1:${H_PORT}"
H_DATA="${H_URL}/postbox_data"
H_LP="$(curl -sf "${H_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"

# Create 1 bucket and verify static .lock If-None-Match (weak ETag & *) + POST 405
H_ANC1="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$H_LP" --admin-pub "$H_ADMIN_PK" --admin-sk "$H_ADMIN_SK" --quarter "$QTR" --anchor-tag "h-b1" --variant anchor_id)"
assert_eq "$(issue_ticket "$H_URL" "$H_ADMIN_SK" "$H_ADMIN_PK" "$H_ANC1" "$QTR" "$TMP_DIR/h_t1.json")" "200" "Issued ticket for bucket 1/1"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$H_LP" --admin-pub "$H_ADMIN_PK" --admin-sk "$H_ADMIN_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/h_t1.json" --anchor-tag "h-b1" --variant seq:0 > "$TMP_DIR/h_b1.json"
assert_contains "$(curl -sf -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/h_b1.json" "${H_URL}/sync.php?lock")" '"status":"ok"' "Committed bucket 1/1"

H_REL="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$H_LP" --admin-pub "$H_ADMIN_PK" --admin-sk "$H_ADMIN_SK" --quarter "$QTR" --anchor-tag "h-b1" --variant read_path_seq:0)"
H_ETAG="$(curl -sI "${H_DATA}/${H_REL}" | tr -d '\r' | sed -n 's/^[Ee][Tt][Aa][Gg]: *//p')"
[[ -n "$H_ETAG" ]] || fail "Missing ETag on static .lock"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -H "If-None-Match: \"0000\", W/${H_ETAG}" "${H_DATA}/${H_REL}")" "304" "Static .lock honors weak W/ ETag list (304)"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -H "If-None-Match: *" "${H_DATA}/${H_REL}")" "304" "Static .lock honors If-None-Match: * (304)"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST "${H_DATA}/${H_REL}")" "405" "POST to static .lock returns 405"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' "${H_URL}/sync.php?lock_selftest&extra=1")" "405" "Extra query param on lock route returns 405"

# max_buckets=1 rejects 2nd bucket ticket with 507
H_ANC2="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$H_LP" --admin-pub "$H_ADMIN_PK" --admin-sk "$H_ADMIN_SK" --quarter "$QTR" --anchor-tag "h-b2" --variant anchor_id)"
assert_eq "$(issue_ticket "$H_URL" "$H_ADMIN_SK" "$H_ADMIN_PK" "$H_ANC2" "$QTR" "$TMP_DIR/h_t2.json")" "507" "max_buckets=1 rejects 2nd bucket ?lock_ticket with 507"

# CLI router hardening
printf 'secret-tmp' > "${H_DOC}/postbox_data/leak.tmp.1"
printf 'secret-ld' > "${H_DOC}/postbox_data/foo.lockdir"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' "${H_URL}/postbox_data/leak.tmp.1")" "403" "CLI router blocks *.tmp* artifact (403)"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' "${H_URL}/postbox_data/foo.lockdir")" "403" "CLI router blocks *.lockdir artifact (403)"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' "${H_URL}/postbox_data/%2elock_key.php")" "403" "CLI router blocks URL-encoded dotfile (403)"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' "${H_URL}/postbox_data/.locks_meta/nonces.json")" "403" "CLI router blocks .locks_meta internals (403)"

# Bounded bodies & strict JSON / schema parsing
dd if=/dev/zero bs=1024 count=20 of="$TMP_DIR/s07_big_16k.bin" 2>/dev/null
dd if=/dev/zero bs=1024 count=260 of="$TMP_DIR/s07_big_256k.bin" 2>/dev/null
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/s07_big_16k.bin" "${H_URL}/sync.php?lock_ticket")" "413" "POST ?lock_ticket >16KiB returns 413"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/s07_big_256k.bin" "${H_URL}/sync.php?lock")" "413" "POST ?lock >256KiB returns 413"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '"hello"' "${H_URL}/sync.php?lock")" "400" "Scalar JSON string on ?lock returns 400"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "X-Drop-Pubkey: $H_ADMIN_PK" -H "X-Drop-Timestamp: 1795000000.5" -H "X-Drop-Nonce: $(rand_nonce)" -H "X-Drop-Signature: $(printf '0%.0s' {1..128})" -H 'Content-Type: application/json' -d '{}' "${H_URL}/sync.php?lock_ticket")" "400" "Float X-Drop-Timestamp on ?lock_ticket returns 400"

printf '"hello"' > "$TMP_DIR/s07_del_scalar.json"
ts="$(date +%s)"; nonce="$(rand_nonce)"
sig="$("$SERVER_BIN" sign-test sign-admin --sk "$H_ADMIN_SK" --action PUT_LOCK_DELEGATE --ts "$ts" --nonce "$nonce" --body-file "$TMP_DIR/s07_del_scalar.json")"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "X-Drop-Pubkey: $H_ADMIN_PK" -H "X-Drop-Timestamp: $ts" -H "X-Drop-Nonce: $nonce" -H "X-Drop-Signature: $sig" --data-binary "@$TMP_DIR/s07_del_scalar.json" "${H_URL}/sync.php?lock_delegate")" "400" "Scalar JSON on PUT ?lock_delegate returns 400"

"$SERVER_BIN" sign-test sign-lock-delegate --sk "$H_ADMIN_SK" --lock-pub "$H_LP" --write-url "${H_URL}/sync.php" --read-url "${H_URL}/postbox_data" --issued "$(date +%s)" > "$TMP_DIR/s07_del_upper.json"
php -r '$j = json_decode(file_get_contents($argv[1]), true); $j["admin_pub"] = strtoupper($j["admin_pub"]); file_put_contents($argv[1], json_encode($j));' "$TMP_DIR/s07_del_upper.json"
ts="$(date +%s)"; nonce="$(rand_nonce)"
sig="$("$SERVER_BIN" sign-test sign-admin --sk "$H_ADMIN_SK" --action PUT_LOCK_DELEGATE --ts "$ts" --nonce "$nonce" --body-file "$TMP_DIR/s07_del_upper.json")"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "X-Drop-Pubkey: $H_ADMIN_PK" -H "X-Drop-Timestamp: $ts" -H "X-Drop-Nonce: $nonce" -H "X-Drop-Signature: $sig" --data-binary "@$TMP_DIR/s07_del_upper.json" "${H_URL}/sync.php?lock_delegate")" "400" "Uppercase admin_pub on PUT ?lock_delegate returns 400"

stop_php_server

echo "--- Test 7 (F07): Deterministic PHP lock deadline, link EEXIST 503 & concurrent new-bucket 503 guards ---"
F07_RES="$(php -r '
  require $argv[1];
  $dir = $argv[2] . "/f07_unit";
  mkdir($dir, 0755, true);
  $slotPath = $dir . "/slot.lock";
  $bFile = $dir . "/bucket.json";
  $wireA = str_repeat("A", LOCK_ENTRY_WIRE_LEN);
  $wireB = str_repeat("B", LOCK_ENTRY_WIRE_LEN);

  // 1. Positive baseline: fresh slot links & reads back exact bytes
  lock_link_slot_file($dir, $slotPath, "deadbeef", $wireA);
  $okLink = (file_get_contents($slotPath) === $wireA);

  // 2. Concurrent slot EEXIST (!linked) must fail with 503 and leave wireA intact
  $eexistStatus = 0;
  try { lock_link_slot_file($dir, $slotPath, "deadbeef", $wireB); }
  catch (LockAbort $e) { $eexistStatus = $e->status; }
  $intact = (file_get_contents($slotPath) === $wireA);

  // 3. Lock execution deadline (>30s) must fail with 503
  $deadlineOk = false;
  try { lock_assert_within_deadline(100.0, 130.0); $deadlineOk = true; }
  catch (LockAbort $e) { $deadlineOk = false; }
  $deadlineStatus = 0;
  try { lock_assert_within_deadline(100.0, 130.1); }
  catch (LockAbort $e) { $deadlineStatus = $e->status; }

  // 4. Positive baseline for fresh bucket + concurrent new-bucket creation (!bExisted && link EEXIST) must fail 503 without overwriting
  $bFresh = $dir . "/bucket_fresh.json";
  lock_write_new_bucket_json($bFresh, ["seq" => 1]);
  $freshOk = (file_get_contents($bFresh) === "{\"seq\":1}");
  file_put_contents($bFile, "{\"existing\":true}");
  $bucketStatus = 0;
  try { lock_write_new_bucket_json($bFile, ["existing" => false]); }
  catch (LockAbort $e) { $bucketStatus = $e->status; }
  $bIntact = (file_get_contents($bFile) === "{\"existing\":true}");

  echo ($okLink ? "1" : "0") . ":" . $eexistStatus . ":" . ($intact ? "1" : "0") . ":"
    . ($deadlineOk ? "1" : "0") . ":" . $deadlineStatus . ":"
    . ($freshOk ? "1" : "0") . ":" . $bucketStatus . ":" . ($bIntact ? "1" : "0");
' "${H_DOC}/lock_handler.php" "$TMP_DIR")"
assert_eq "$F07_RES" "1:503:1:1:503:1:503:1" "F07: PHP deadline, link EEXIST & new-bucket guards fail closed (503) without mutating existing files"

echo "--- Test 8 (N=1 + Stage 2b): Foreign lock_pub/legacy manifest 400 & retired 410 signpost with lock.enabled=false ---"
read -r R_ADMIN_SK R_ADMIN_PK <<< "$("$SERVER_BIN" sign-test keygen)"
R_PORT="$(pick_free_port)"
R_DOC="$TMP_DIR/r_doc"
mkdir -p "$R_DOC"
cp "${ROOT_DIR}/php/sync.php" "${ROOT_DIR}/php/lock_handler.php" "${ROOT_DIR}/php/index.html" "${ROOT_DIR}/php/robots.txt" "$R_DOC/"
cat > "$R_DOC/config.php" <<EOF
<?php
return [
    'admin_pubkey' => '${R_ADMIN_PK}',
    'data_dir' => 'postbox_data',
    'max_members' => 300,
    'max_total_storage_mb' => 64,
    'disable_rate_limit' => true,
    'channels' => ['card' => ['max_bytes' => 524288, 'ttl_days' => 0]],
    'lock' => [
        'enabled' => true,
        'max_retention_quarter' => 8159,
        'max_inodes' => 50,
        'max_buckets' => 10,
        'pow_base_bits' => 0,
        'allow_pow_tickets' => false,
        'ticket_pow_bits' => 16,
    ],
];
EOF
PHP_CLI_SERVER_WORKERS=2 php -S "127.0.0.1:${R_PORT}" -t "$R_DOC" "$R_DOC/sync.php" > "$TMP_DIR/r.log" 2>&1 &
PHP_PID=$!
for _ in $(seq 1 40); do
  if curl -sf "http://127.0.0.1:${R_PORT}/sync.php?info" >/dev/null 2>&1; then break; fi
  sleep 0.1
done
R_URL="http://127.0.0.1:${R_PORT}"
R_LP="$(curl -sf "${R_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"

# Mismatched manifest.server.lock_pub and legacy committee JSON both return 400
read -r _OTHER_SK OTHER_LP <<< "$("$SERVER_BIN" sign-test keygen)"
R_FOR_ANC="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$OTHER_LP" --admin-pub "$R_ADMIN_PK" --admin-sk "$R_ADMIN_SK" --quarter "$QTR" --anchor-tag "r-foreign" --variant anchor_id)"
assert_eq "$(issue_ticket "$R_URL" "$R_ADMIN_SK" "$R_ADMIN_PK" "$R_FOR_ANC" "$QTR" "$TMP_DIR/r_ft.json")" "200" "Issued ticket for foreign lock_pub test"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$OTHER_LP" --admin-pub "$R_ADMIN_PK" --admin-sk "$R_ADMIN_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/r_ft.json" --anchor-tag "r-foreign" --variant seq:0 > "$TMP_DIR/r_foreign.json"
php -r '
  $j = json_decode(file_get_contents($argv[1]), true);
  $a32 = hex2bin($j["anchor_id"]);
  $lp32 = hex2bin($argv[2]);
  $j["bucket"] = bin2hex(hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . $a32 . $lp32, true));
  file_put_contents($argv[1], json_encode($j));
  $legacy = $j;
  $legacy["manifest"] = [
    "threshold" => 1,
    "servers" => [$j["manifest"]["server"]],
    "creator_root_pub" => $j["manifest"]["creator_root_pub"],
    "issued_at_ms" => $j["manifest"]["issued_at_ms"],
    "retain_until_quarter" => $j["manifest"]["retain_until_quarter"],
  ];
  file_put_contents($argv[3], json_encode($legacy));
' "$TMP_DIR/r_foreign.json" "$R_LP" "$TMP_DIR/r_legacy.json"
R_FCODE="$(curl -s -o "$TMP_DIR/r_fresp.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/r_foreign.json" "${R_URL}/sync.php?lock")"
assert_eq "$R_FCODE" "400" "N=1: manifest with foreign server.lock_pub rejected with 400"
assert_contains "$(cat "$TMP_DIR/r_fresp.json")" 'does not match manifest server' "N=1: exact 400 message for foreign lock_pub"
R_LCODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/r_legacy.json" "${R_URL}/sync.php?lock")"
assert_eq "$R_LCODE" "400" "N=1: legacy threshold/servers manifest rejected with 400"

# Commit a valid 701B lock entry before disabling lock.enabled=false so we verify static reads stay 200
R_VAL_ANC="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$R_LP" --admin-pub "$R_ADMIN_PK" --admin-sk "$R_ADMIN_SK" --quarter "$QTR" --anchor-tag "r-valid-static" --variant anchor_id)"
assert_eq "$(issue_ticket "$R_URL" "$R_ADMIN_SK" "$R_ADMIN_PK" "$R_VAL_ANC" "$QTR" "$TMP_DIR/r_vt.json")" "200" "Issued ticket for valid static read test"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$R_LP" --admin-pub "$R_ADMIN_PK" --admin-sk "$R_ADMIN_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/r_vt.json" --anchor-tag "r-valid-static" --variant seq:0 > "$TMP_DIR/r_valid.json"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/r_valid.json" "${R_URL}/sync.php?lock")" "200" "Committed static .lock entry before retirement"
R_VAL_QTR_STR="$(ls -1 "${R_DOC}/postbox_data/locks" | head -n1)"
R_VAL_BKT="$(ls -1 "${R_DOC}/postbox_data/locks/${R_VAL_QTR_STR}" | head -n1)"
R_VAL_FILE_NAME="$(ls -1 "${R_DOC}/postbox_data/locks/${R_VAL_QTR_STR}/${R_VAL_BKT}" | grep '\.lock$' | head -n1)"

# Stage 2b: Set lock.enabled=false -> 404 without revocation; with revocation.json & deleted .lock_key.php -> 410 without recreating key
php -r '$c = file_get_contents($argv[1]); $c = str_replace("'\''enabled'\'' => true", "'\''enabled'\'' => false", $c); file_put_contents($argv[1], $c);' "$R_DOC/config.php"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"probe":true,"client_nonce":"1111111111111111111111111111111111111111111111111111111111111111"}' "${R_URL}/sync.php?lock")" "404" "Stage 2b baseline: lock.enabled=false without revocation returns 404"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"anchor_id":"1111111111111111111111111111111111111111111111111111111111111111","retain_until_quarter":8143}' "${R_URL}/sync.php?lock_ticket")" "404" "Stage 2b baseline: lock.enabled=false without revocation returns 404 on ?lock_ticket"

rm -f "${R_DOC}/postbox_data/.lock_key.php"
cat > "${R_DOC}/postbox_data/revocation.json" <<EOF
{"drop_pub":"${R_ADMIN_PK}","write_url":"${R_URL}/sync.php","issued_at":1795000000,"effective_at":1795000000,"reason":"moved","replacement":{"write_url":"https://new-host.example/sync.php","read_url":"https://new-host.example/postbox_data","drop_pub":"${R_ADMIN_PK}"},"signature":"$(printf 'aa%.0s' {1..64})"}
EOF
R_GONE_LOCK="$(curl -s -o "$TMP_DIR/r_gone_lock.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"probe":true,"client_nonce":"1111111111111111111111111111111111111111111111111111111111111111"}' "${R_URL}/sync.php?lock")"
R_GONE_TKT="$(curl -s -o "$TMP_DIR/r_gone_tkt.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"anchor_id":"1111111111111111111111111111111111111111111111111111111111111111","retain_until_quarter":8143}' "${R_URL}/sync.php?lock_ticket")"
assert_eq "$R_GONE_LOCK" "410" "Stage 2b: retired server with lock.enabled=false returns 410 on ?lock"
assert_eq "$R_GONE_TKT" "410" "Stage 2b: retired server with lock.enabled=false returns 410 on ?lock_ticket"
assert_contains "$(cat "$TMP_DIR/r_gone_lock.json")" 'https://new-host.example/sync.php' "Stage 2b: 410 includes signed replacement signpost"
[[ ! -f "${R_DOC}/postbox_data/.lock_key.php" ]] || fail "Stage 2b: retired 410 check MUST NOT regenerate deleted .lock_key.php"
R_STATIC_CODE="$(curl -s -o "$TMP_DIR/r_static.lock" -w '%{http_code}' "${R_URL}/postbox_data/locks/${R_VAL_QTR_STR}/${R_VAL_BKT}/${R_VAL_FILE_NAME}")"
assert_eq "$R_STATIC_CODE" "200" "Stage 2b: existing static .lock stays readable (200) when lock.enabled=false"
assert_eq "$(wc -c < "$TMP_DIR/r_static.lock" | tr -d ' ')" "701" "Stage 2b: static .lock remains 701 bytes"

stop_php_server

echo "--- Test 9 (PHP Parity): Orderly draining mode (effective_at > now) & GET ?status max_active_lock_quarter ---"
read -r D_ADMIN_SK D_ADMIN_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r D_MEM_SK D_MEM_PK <<< "$("$SERVER_BIN" sign-test keygen)"
D_PORT="$(pick_free_port)"
D_DOC="$TMP_DIR/d_doc"
mkdir -p "$D_DOC"
cp "${ROOT_DIR}/php/sync.php" "${ROOT_DIR}/php/lock_handler.php" "${ROOT_DIR}/php/index.html" "${ROOT_DIR}/php/robots.txt" "$D_DOC/"
cat > "$D_DOC/config.php" <<EOF
<?php
return [
    'admin_pubkey' => '${D_ADMIN_PK}',
    'data_dir' => 'postbox_data',
    'max_members' => 300,
    'max_total_storage_mb' => 64,
    'disable_rate_limit' => true,
    'channels' => ['card' => ['max_bytes' => 524288, 'ttl_days' => 0]],
    'lock' => [
        'enabled' => true,
        'max_retention_quarter' => 8199,
        'max_inodes' => 50,
        'max_buckets' => 10,
        'pow_base_bits' => 0,
        'allow_pow_tickets' => true,
        'ticket_pow_bits' => 4,
    ],
];
EOF
PHP_CLI_SERVER_WORKERS=2 php -S "127.0.0.1:${D_PORT}" -t "$D_DOC" "$D_DOC/sync.php" > "$TMP_DIR/d.log" 2>&1 &
PHP_PID=$!
for _ in $(seq 1 40); do
  if curl -sf "http://127.0.0.1:${D_PORT}/sync.php?info" >/dev/null 2>&1; then break; fi
  sleep 0.1
done
D_URL="http://127.0.0.1:${D_PORT}"
D_LP="$(curl -sf "${D_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"

# Check GET ?status with 0 buckets -> max_active_lock_quarter: null
D_ST_TS="$(date +%s)"; D_ST_N="$(rand_nonce)"
D_ST_SIG="$("$SERVER_BIN" sign-test sign-admin --sk "$D_ADMIN_SK" --action STATUS --ts "$D_ST_TS" --nonce "$D_ST_N")"
D_STATUS0="$(curl -sf -H "X-Drop-Pubkey: $D_ADMIN_PK" -H "X-Drop-Timestamp: $D_ST_TS" -H "X-Drop-Nonce: $D_ST_N" -H "X-Drop-Signature: $D_ST_SIG" "${D_URL}/sync.php?status")"
assert_contains "$D_STATUS0" '"max_active_lock_quarter":null' "PHP GET ?status reports max_active_lock_quarter:null when empty"

# Add member for PUT/HEAD/DELETE card checks & write initial depth=0 lock before draining
printf '{"pubkeys":["%s"]}' "$D_MEM_PK" > "$TMP_DIR/d_mem.json"
D_M_TS="$(date +%s)"; D_M_N="$(rand_nonce)"
D_M_SIG="$("$SERVER_BIN" sign-test sign-admin --sk "$D_ADMIN_SK" --action PUT_MEMBERS --channel card --ts "$D_M_TS" --nonce "$D_M_N" --body-file "$TMP_DIR/d_mem.json")"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "X-Drop-Pubkey: $D_ADMIN_PK" -H "X-Drop-Timestamp: $D_M_TS" -H "X-Drop-Nonce: $D_M_N" -H "X-Drop-Signature: $D_M_SIG" --data-binary "@$TMP_DIR/d_mem.json" "${D_URL}/sync.php?members&channel=card")" "200" "PHP draining test added card member"

D_QTR=8135
D_ANC="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$D_LP" --admin-pub "$D_ADMIN_PK" --admin-sk "$D_ADMIN_SK" --quarter "$D_QTR" --anchor-tag "d-existing" --variant anchor_id)"
assert_eq "$(issue_ticket "$D_URL" "$D_ADMIN_SK" "$D_ADMIN_PK" "$D_ANC" "$D_QTR" "$TMP_DIR/d_tkt.json")" "200" "PHP issued pre-draining ticket"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$D_LP" --admin-pub "$D_ADMIN_PK" --admin-sk "$D_ADMIN_SK" --quarter "$D_QTR" --ticket-json "$TMP_DIR/d_tkt.json" --anchor-tag "d-existing" --variant seq:0 > "$TMP_DIR/d_seq0.json"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$D_LP" --admin-pub "$D_ADMIN_PK" --admin-sk "$D_ADMIN_SK" --quarter "$D_QTR" --ticket-json "$TMP_DIR/d_tkt.json" --anchor-tag "d-existing" --variant child_of_seq:0 > "$TMP_DIR/d_child1.json"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$D_LP" --admin-pub "$D_ADMIN_PK" --admin-sk "$D_ADMIN_SK" --quarter "$D_QTR" --ticket-json "$TMP_DIR/d_tkt.json" --anchor-tag "d-existing" --variant seq:1 > "$TMP_DIR/d_seq1_new0.json"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/d_seq0.json" "${D_URL}/sync.php?lock")" "200" "PHP accepted initial depth=0 before draining"

mkdir -p "${D_DOC}/postbox_data/locks/2099-Q4/orphan_non_bucket"
D_ST2_TS="$(date +%s)"; D_ST2_N="$(rand_nonce)"
D_ST2_SIG="$("$SERVER_BIN" sign-test sign-admin --sk "$D_ADMIN_SK" --action STATUS --ts "$D_ST2_TS" --nonce "$D_ST2_N")"
D_STATUS1="$(curl -sf -H "X-Drop-Pubkey: $D_ADMIN_PK" -H "X-Drop-Timestamp: $D_ST2_TS" -H "X-Drop-Nonce: $D_ST2_N" -H "X-Drop-Signature: $D_ST2_SIG" "${D_URL}/sync.php?status")"
assert_contains "$D_STATUS1" "\"max_active_lock_quarter\":${D_QTR}" "PHP GET ?status reports exact max_active_lock_quarter (ignoring orphan dir)"

# Install future effective_at revocation (draining mode)
D_NOW="$(date +%s)"
D_FUT=$((D_NOW + 3600))
"$SERVER_BIN" sign-test sign-revoke-notice --sk "$D_ADMIN_SK" --write-url "${D_URL}/sync.php" --issued "$D_NOW" --effective "$D_FUT" --reason "Orderly sunset" > "$TMP_DIR/d_drain.json"
D_R_TS="$(date +%s)"; D_R_N="$(rand_nonce)"
D_R_SIG="$("$SERVER_BIN" sign-test sign-admin --sk "$D_ADMIN_SK" --action PUT_REVOKE --ts "$D_R_TS" --nonce "$D_R_N" --body-file "$TMP_DIR/d_drain.json")"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "X-Drop-Pubkey: $D_ADMIN_PK" -H "X-Drop-Timestamp: $D_R_TS" -H "X-Drop-Nonce: $D_R_N" -H "X-Drop-Signature: $D_R_SIG" --data-binary "@$TMP_DIR/d_drain.json" "${D_URL}/sync.php?revoke")" "200" "PHP published draining revocation"

# PUT card, HEAD, probe, and B2 [stored seq:0, child_of_seq:0 (depth=1)] still work
printf 'drain-card' > "$TMP_DIR/d_card.bin"
D_P_TS="$(date +%s)"; D_P_N="$(rand_nonce)"
D_P_SIG="$("$SERVER_BIN" sign-test sign-member --sk "$D_MEM_SK" --method PUT --channel card --ts "$D_P_TS" --nonce "$D_P_N" --body-file "$TMP_DIR/d_card.bin")"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "X-Drop-Pubkey: $D_MEM_PK" -H "X-Channel: card" -H "X-Drop-Timestamp: $D_P_TS" -H "X-Drop-Nonce: $D_P_N" -H "X-Drop-Signature: $D_P_SIG" --data-binary "@$TMP_DIR/d_card.bin" "${D_URL}/sync.php")" "200" "PHP draining allows member PUT"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -I -H "X-Drop-Pubkey: $D_MEM_PK" "${D_URL}/sync.php")" "200" "PHP draining allows HEAD"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"probe":true,"client_nonce":"1111111111111111111111111111111111111111111111111111111111111111"}' "${D_URL}/sync.php?lock")" "200" "PHP draining allows lock probe"

# Existing bucket [stored depth=0, new depth=1] succeeds with 200 ok
php -r '$a=json_decode(file_get_contents($argv[1]),true); $b=json_decode(file_get_contents($argv[2]),true); $b["entries"]=array_merge($a["entries"],$b["entries"]); $b["manifest"]=null; $b["genesis_ticket"]=null; file_put_contents($argv[3],json_encode($b));' "$TMP_DIR/d_seq0.json" "$TMP_DIR/d_child1.json" "$TMP_DIR/d_b2.json"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/d_b2.json" "${D_URL}/sync.php?lock")" "200" "PHP draining allows existing bucket depth>=1 lock"

# New ?lock_ticket, new bucket, and new depth=0 in existing bucket return 422 server_draining
assert_eq "$(issue_ticket "$D_URL" "$D_ADMIN_SK" "$D_ADMIN_PK" "$D_ANC" "$D_QTR" "$TMP_DIR/d_tkt_dr.json")" "422" "PHP draining rejects ?lock_ticket with 422"
assert_contains "$(cat "$TMP_DIR/d_tkt_dr.json")" 'server_draining' "PHP draining ?lock_ticket returns server_draining"

php -r '$j=json_decode(file_get_contents($argv[1]),true); $j["manifest"]=null; $j["genesis_ticket"]=null; file_put_contents($argv[2],json_encode($j));' "$TMP_DIR/d_seq1_new0.json" "$TMP_DIR/d_existing_new0.json"
assert_eq "$(curl -s -o "$TMP_DIR/d_existing_new0_r.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/d_existing_new0.json" "${D_URL}/sync.php?lock")" "422" "PHP draining rejects new depth=0 in existing bucket with 422"
assert_contains "$(cat "$TMP_DIR/d_existing_new0_r.json")" 'server_draining' "PHP draining existing bucket new depth=0 returns server_draining"

D_NEW_ANC="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$D_LP" --admin-pub "$D_ADMIN_PK" --admin-sk "$D_ADMIN_SK" --quarter "$D_QTR" --anchor-tag "d-new" --variant anchor_id)"
php -r '$j=json_decode(file_get_contents($argv[1]),true); $j["anchor_id"]=$argv[2]; $j["bucket"]=bin2hex(hash("sha256","HUMOCO_SYNC_BUCKET_V1".hex2bin($argv[2]).hex2bin($argv[3]),true)); file_put_contents($argv[4],json_encode($j));' "$TMP_DIR/d_seq0.json" "$D_NEW_ANC" "$D_LP" "$TMP_DIR/d_newbkt.json"
assert_eq "$(curl -s -o "$TMP_DIR/d_newbkt_r.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/d_newbkt.json" "${D_URL}/sync.php?lock")" "422" "PHP draining rejects new lock bucket with 422"
assert_contains "$(cat "$TMP_DIR/d_newbkt_r.json")" 'server_draining' "PHP draining new bucket returns server_draining"

# Update effective_at to now -> hard 410 Gone
"$SERVER_BIN" sign-test sign-revoke-notice --sk "$D_ADMIN_SK" --write-url "${D_URL}/sync.php" --issued "$((D_NOW + 1))" --effective "$D_NOW" --reason "Closed" > "$TMP_DIR/d_closed.json"
D_C_TS="$(date +%s)"; D_C_N="$(rand_nonce)"
D_C_SIG="$("$SERVER_BIN" sign-test sign-admin --sk "$D_ADMIN_SK" --action PUT_REVOKE --ts "$D_C_TS" --nonce "$D_C_N" --body-file "$TMP_DIR/d_closed.json")"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "X-Drop-Pubkey: $D_ADMIN_PK" -H "X-Drop-Timestamp: $D_C_TS" -H "X-Drop-Nonce: $D_C_N" -H "X-Drop-Signature: $D_C_SIG" --data-binary "@$TMP_DIR/d_closed.json" "${D_URL}/sync.php?revoke")" "200" "PHP updated revocation to immediate sunset"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -I -H "X-Drop-Pubkey: $D_MEM_PK" "${D_URL}/sync.php")" "410" "PHP returns 410 on HEAD once now >= effective_at"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"probe":true,"client_nonce":"1111111111111111111111111111111111111111111111111111111111111111"}' "${D_URL}/sync.php?lock")" "410" "PHP returns 410 on ?lock once now >= effective_at"

# Corrupted revocation.json fails closed with HTTP 500 instead of silently reopening locks
printf '{corrupted-json' > "${D_DOC}/postbox_data/revocation.json"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"probe":true,"client_nonce":"1111111111111111111111111111111111111111111111111111111111111111"}' "${D_URL}/sync.php?lock")" "500" "PHP corrupt revocation.json fails closed with HTTP 500"

stop_php_server

# ----------------------------------------------------------------------------
# Stage 4: Hardening checks (PUT ?lock_delegate future-skew, relative retention horizon, per-entry inode cap)
# ----------------------------------------------------------------------------
H2_DOC="$TMP_DIR/php_harden"
mkdir -p "$H2_DOC"
cp "${ROOT_DIR}/php/sync.php" "${ROOT_DIR}/php/lock_handler.php" "${ROOT_DIR}/php/index.html" "${ROOT_DIR}/php/robots.txt" "$H2_DOC/"
H2_PORT="$(pick_free_port)"
read -r H2_ADMIN_SK H2_ADMIN_PK <<< "$("$SERVER_BIN" sign-test keygen)"
cat > "$H2_DOC/config.php" <<EOF
<?php
return [
    'admin_pubkey' => '$H2_ADMIN_PK',
    'data_dir' => 'postbox_data',
    'max_members' => 300,
    'max_total_storage_mb' => 64,
    'disable_rate_limit' => true,
    'channels' => ['card' => ['max_bytes' => 524288, 'ttl_days' => 0]],
    'lock' => [
        'enabled' => true,
        'max_retention_quarter' => 8199,
        'max_retention_quarters_ahead' => 8,
        'max_inodes' => 2,
        'max_buckets' => 10,
        'pow_base_bits' => 0,
        'allow_pow_tickets' => true,
        'ticket_pow_bits' => 4,
    ],
];
EOF
PHP_CLI_SERVER_WORKERS=2 php -S "127.0.0.1:${H2_PORT}" -t "$H2_DOC" "$H2_DOC/sync.php" > "$TMP_DIR/h2.log" 2>&1 &
PHP_PID=$!
for _ in $(seq 1 40); do
  if curl -sf "http://127.0.0.1:${H2_PORT}/sync.php?info" >/dev/null 2>&1; then break; fi
  sleep 0.1
done
H2_URL="http://127.0.0.1:${H2_PORT}"
H2_LP="$(curl -sf "${H2_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"
H2_NOW="$(date +%s)"

# 1. PUT ?lock_delegate future skew > 7200s rejected with 400 (and <= 7200s accepted with 200)
"$SERVER_BIN" sign-test sign-lock-delegate --sk "$H2_ADMIN_SK" --lock-pub "$H2_LP" --write-url "${H2_URL}/sync.php" --read-url "${H2_URL}/postbox_data" --issued "$((H2_NOW + 7180))" > "$TMP_DIR/h2_del_ok.json"
H2_DT0="$(date +%s)"; H2_DN0="$(rand_nonce)"
H2_DS0="$("$SERVER_BIN" sign-test sign-admin --sk "$H2_ADMIN_SK" --action PUT_LOCK_DELEGATE --ts "$H2_DT0" --nonce "$H2_DN0" --body-file "$TMP_DIR/h2_del_ok.json")"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "X-Drop-Pubkey: $H2_ADMIN_PK" -H "X-Drop-Timestamp: $H2_DT0" -H "X-Drop-Nonce: $H2_DN0" -H "X-Drop-Signature: $H2_DS0" --data-binary "@$TMP_DIR/h2_del_ok.json" "${H2_URL}/sync.php?lock_delegate")" "200" "PHP PUT ?lock_delegate accepts issued_at within +7200s skew"

"$SERVER_BIN" sign-test sign-lock-delegate --sk "$H2_ADMIN_SK" --lock-pub "$H2_LP" --write-url "${H2_URL}/sync.php" --read-url "${H2_URL}/postbox_data" --issued "$((H2_NOW + 7220))" > "$TMP_DIR/h2_del_bad.json"
H2_DT1="$(date +%s)"; H2_DN1="$(rand_nonce)"
H2_DS1="$("$SERVER_BIN" sign-test sign-admin --sk "$H2_ADMIN_SK" --action PUT_LOCK_DELEGATE --ts "$H2_DT1" --nonce "$H2_DN1" --body-file "$TMP_DIR/h2_del_bad.json")"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "X-Drop-Pubkey: $H2_ADMIN_PK" -H "X-Drop-Timestamp: $H2_DT1" -H "X-Drop-Nonce: $H2_DN1" -H "X-Drop-Signature: $H2_DS1" --data-binary "@$TMP_DIR/h2_del_bad.json" "${H2_URL}/sync.php?lock_delegate")" "400" "PHP PUT ?lock_delegate rejects issued_at > now + 7200 with 400"

# 2. Relative retention horizon (ahead = 8): effective_max + 1 rejected with 422
H2_MAX_Q="$(curl -sf "${H2_URL}/sync.php?info" | python3 -c "import sys,json; print(json.load(sys.stdin)['lock']['max_retention_quarter'])")"
H2_OVER_Q="$((H2_MAX_Q + 1))"
H2_ANC_OVER="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$H2_LP" --admin-pub "$H2_ADMIN_PK" --admin-sk "$H2_ADMIN_SK" --quarter "$H2_OVER_Q" --anchor-tag "h-over" --variant anchor_id)"
assert_eq "$(issue_ticket "$H2_URL" "$H2_ADMIN_SK" "$H2_ADMIN_PK" "$H2_ANC_OVER" "$H2_OVER_Q" "$TMP_DIR/h2_tkt_over.json")" "422" "PHP ?lock_ticket rejects quarter above max_retention_quarters_ahead with 422"

# 3. Per-entry max_inodes enforcement inside a single batch (max_inodes=2: 3-entry batch fails 507 cleanly, then 2-entry baseline succeeds 200)
H2_ANC="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$H2_LP" --admin-pub "$H2_ADMIN_PK" --admin-sk "$H2_ADMIN_SK" --quarter "$H2_MAX_Q" --anchor-tag "h-inodes" --variant anchor_id)"
assert_eq "$(issue_ticket "$H2_URL" "$H2_ADMIN_SK" "$H2_ADMIN_PK" "$H2_ANC" "$H2_MAX_Q" "$TMP_DIR/h2_tkt_ok.json")" "200" "PHP issued ticket within max_retention_quarters_ahead"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$H2_LP" --admin-pub "$H2_ADMIN_PK" --admin-sk "$H2_ADMIN_SK" --quarter "$H2_MAX_Q" --ticket-json "$TMP_DIR/h2_tkt_ok.json" --anchor-tag "h-inodes" --variant seq:0 > "$TMP_DIR/h2_seq0.json"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$H2_LP" --admin-pub "$H2_ADMIN_PK" --admin-sk "$H2_ADMIN_SK" --quarter "$H2_MAX_Q" --ticket-json "$TMP_DIR/h2_tkt_ok.json" --anchor-tag "h-inodes" --variant child_of_seq:0 > "$TMP_DIR/h2_c1.json"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$H2_LP" --admin-pub "$H2_ADMIN_PK" --admin-sk "$H2_ADMIN_SK" --quarter "$H2_MAX_Q" --ticket-json "$TMP_DIR/h2_tkt_ok.json" --anchor-tag "h-inodes" --variant seq:1 > "$TMP_DIR/h2_seq1.json"
php -r '$a=json_decode(file_get_contents($argv[1]),true); $b=json_decode(file_get_contents($argv[2]),true); $c=json_decode(file_get_contents($argv[3]),true); $a["entries"]=array_merge($a["entries"],$b["entries"],$c["entries"]); file_put_contents($argv[4],json_encode($a));' "$TMP_DIR/h2_seq0.json" "$TMP_DIR/h2_c1.json" "$TMP_DIR/h2_seq1.json" "$TMP_DIR/h2_batch3.json"
assert_eq "$(curl -s -o "$TMP_DIR/h2_batch3_r.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/h2_batch3.json" "${H2_URL}/sync.php?lock")" "507" "PHP batch of 3 entries on fresh bucket enforces max_inodes=2 with 507"
assert_contains "$(cat "$TMP_DIR/h2_batch3_r.json")" 'Lock inode budget exhausted' "PHP batch max_inodes error reports Lock inode budget exhausted"

php -r '$a=json_decode(file_get_contents($argv[1]),true); $b=json_decode(file_get_contents($argv[2]),true); $a["entries"]=array_merge($a["entries"],$b["entries"]); file_put_contents($argv[3],json_encode($a));' "$TMP_DIR/h2_seq0.json" "$TMP_DIR/h2_c1.json" "$TMP_DIR/h2_batch2.json"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/h2_batch2.json" "${H2_URL}/sync.php?lock")" "200" "PHP batch of 2 entries succeeds at exact max_inodes=2 boundary"

# 4. Private PHP-internal files are chmod 0600 while public static lock files remain 0644
assert_eq "$(stat -c '%a' "${H2_DOC}/postbox_data/.lock_key.php")" "600" "PHP .lock_key.php is 0600"
assert_eq "$(stat -c '%a' "${H2_DOC}/.state.php")" "600" "PHP .state.php is 0600"
LOCK_FILE_MODE="$(find "${H2_DOC}/postbox_data/locks" -name '*.lock' -print -quit | xargs stat -c '%a')"
assert_eq "$LOCK_FILE_MODE" "644" "Public static .lock files stay 0644"

# 5. Crash-orphan .lock adoption on ConflictSeen updates bucket metadata & write_seq
ORPH_BKT="$(python3 -c "import json; print(json.load(open('${TMP_DIR}/h2_seq0.json'))['bucket'])")"
ORPH_META="${H2_DOC}/postbox_data/.locks_meta/buckets/${ORPH_BKT}.json"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$H2_LP" --admin-pub "$H2_ADMIN_PK" --admin-sk "$H2_ADMIN_SK" --quarter "$H2_MAX_Q" --ticket-json "$TMP_DIR/h2_tkt_ok.json" --anchor-tag "h-inodes" --variant "race:0" > "$TMP_DIR/h2_r0.json"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$H2_LP" --admin-pub "$H2_ADMIN_PK" --admin-sk "$H2_ADMIN_SK" --quarter "$H2_MAX_Q" --ticket-json "$TMP_DIR/h2_tkt_ok.json" --anchor-tag "h-inodes" --variant "race:1" > "$TMP_DIR/h2_r1.json"
# Reset used_inodes.txt BEFORE race:0 so max_inodes=2 allows setting up the crash-orphan entry cleanly
# (simulate a fresh bucket where race:0 .lock exists on disk while bucket JSON & used_inodes.txt were not updated).
printf '0' > "${H2_DOC}/postbox_data/.locks_meta/used_inodes.txt"
rm -f "${H2_DOC}/postbox_data/locks"/*/"${ORPH_BKT}"/*.lock
python3 -c "
import json, hashlib, struct
p = '${ORPH_META}'
b = json.load(open(p))
b['write_seq'] = 0
b['slots'] = {}
b['output_claims'] = {}
q = int(b['retain_until_quarter'])
b['bucket_head'] = hashlib.sha256(b'HUMOCO_BUCKET_INIT_V1' + bytes.fromhex('${ORPH_BKT}') + struct.pack('<H', q)).hexdigest()
json.dump(b, open(p, 'w'))
"
H2_R0_CODE="$(curl -sS -o "$TMP_DIR/h2_r0_resp.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/h2_r0.json" "${H2_URL}/sync.php?lock")"
assert_eq "$H2_R0_CODE" "200" "Setup race:0 committed before simulated crash"
printf '0' > "${H2_DOC}/postbox_data/.locks_meta/used_inodes.txt"
python3 -c "
import json, hashlib, struct
p = '${ORPH_META}'
b = json.load(open(p))
b['write_seq'] = 0
b['slots'] = {}
b['output_claims'] = {}
q = int(b['retain_until_quarter'])
b['bucket_head'] = hashlib.sha256(b'HUMOCO_BUCKET_INIT_V1' + bytes.fromhex('${ORPH_BKT}') + struct.pack('<H', q)).hexdigest()
json.dump(b, open(p, 'w'))
"
ORPH_RESP="$(curl -sS -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/h2_r1.json" "${H2_URL}/sync.php?lock")"
assert_contains "$ORPH_RESP" '"status":"conflict"' "Competing entry against crash-orphan .lock returns ConflictSeen"
assert_contains "$ORPH_RESP" '"write_seq":1' "ConflictSeen adopts crash-orphan .lock at write_seq=1"
ORPH_META_SEQ="$(python3 -c "import json; b=json.load(open('${ORPH_META}')); print(b['write_seq'], len(b['slots']))")"
assert_eq "$ORPH_META_SEQ" "1 1" "Bucket JSON persists adopted crash-orphan .lock after ConflictSeen"

stop_php_server

echo ""
echo "All PHP lock concurrency, rollback, quota & GC tests passed! (${PASS} assertions)"
