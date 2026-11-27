#!/usr/bin/env bash
set -euo pipefail

URL="http://127.0.0"
SECRET="super_secret_key_change_in_prod"

# Функция генерации HMAC-SHA256 подписи
sign_event() {
  local event_id="$1"
  local ts="$2"
  local action="$3"
  printf "%s:%s:%s" "$event_id" "$ts" "$action" \
    | openssl dgst -sha256 -hmac "$SECRET" \
    | awk '{print $2}'
}

send_event() {
  local payload="$1"
  curl -s -w "\nHTTP_CODE:%{http_code}\n" -X POST "$URL" \
    -H "Content-Type: application/json" \
    -d "$payload"
}

echo "=== 1. Легитимный пользователь (ожидается allow) ==="
TS=$(date +%s)
EVT_OK="evt-legit-$TS"
SIG_OK=$(sign_event "$EVT_OK" "$TS" "page_view")

PAYLOAD_OK=$(cat <<EOF
{
  "event_id": "$EVT_OK",
  "timestamp_secs": $TS,
  "signature_hex": "$SIG_OK",
  "ip": "198.51.100.10",
  "action": "page_view",
  "device": {
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "platform": "Win32",
    "screen_resolution": "1920x1080",
    "timezone": "Europe/Berlin",
    "max_touch_points": 0,
    "webdriver": false,
    "webgl_renderer": "ANGLE (NVIDIA GeForce RTX 3060)"
  }
}
EOF
)
send_event "$PAYLOAD_OK"

echo -e "\n=== 2. Replay-атака тем же событием (ожидается HTTP 401 replay_detected) ==="
send_event "$PAYLOAD_OK"

echo -e "\n=== 3. Эмулятор и headless-бот (ожидается block) ==="
TS_BOT=$(date +%s)
EVT_BOT="evt-bot-$TS_BOT"
SIG_BOT=$(sign_event "$EVT_BOT" "$TS_BOT" "checkout")

PAYLOAD_BOT=$(cat <<EOF
{
  "event_id": "$EVT_BOT",
  "timestamp_secs": $TS_BOT,
  "signature_hex": "$SIG_BOT",
  "ip": "203.0.113.55",
  "action": "checkout",
  "device": {
    "user_agent": "Mozilla/5.0 HeadlessChrome/120.0",
    "platform": "Linux x86_64",
    "screen_resolution": "1920x1080",
    "timezone": "UTC",
    "max_touch_points": 0,
    "webdriver": true,
    "webgl_renderer": "Google SwiftShader"
  }
}
EOF
)
send_event "$PAYLOAD_BOT"

echo -e "\n=== 4. Спайк активности с одного IP (6 запросов подряд при лимите 5) ==="
for i in {1..6}; do
  TS_SP=$(date +%s)
  EVT_SP="evt-spike-$TS_SP-$i"
  SIG_SP=$(sign_event "$EVT_SP" "$TS_SP" "page_view")
  RESP=$(curl -s -X POST "$URL" \
    -H "Content-Type: application/json" \
    -d "{
      \"event_id\": \"$EVT_SP\",
      \"timestamp_secs\": $TS_SP,
      \"signature_hex\": \"$SIG_SP\",
      \"ip\": \"192.0.2.99\",
      \"action\": \"page_view\",
      \"device\": {
        \"user_agent\": \"Mozilla/5.0 Chrome/120.0\",
        \"platform\": \"Win32\",
        \"screen_resolution\": \"1920x1080\",
        \"timezone\": \"Europe/Berlin\",
        \"max_touch_points\": 0,
        \"webdriver\": false,
        \"webgl_renderer\": \"NVIDIA\"
      }
    }")
  echo "Запрос #$i: $RESP"
done

echo -e "\n=== 5. Метрики Prometheus ==="
curl -s http://127.0.0 | grep antifraud_events_total
