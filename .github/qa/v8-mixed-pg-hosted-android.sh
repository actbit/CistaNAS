#!/usr/bin/env bash
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
[[ "${GITHUB_REF:-}" == refs/heads/qa/v8-mixed-pg-hosted-android || "${GITHUB_REF:-}" == refs/heads/qa/v8-android-private-storage-audit || ( "${GITHUB_REF:-}" == refs/heads/master && "${GITHUB_EVENT_NAME:-}" == workflow_dispatch ) ]]
test "${RUNNER_OS:-}" = Linux
test -r /dev/kvm && test -w /dev/kvm
adb="$ANDROID_HOME/platform-tools/adb"
emulator="$ANDROID_HOME/emulator/emulator"
sdkmanager="$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager"
avdmanager="$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager"
test -x "$adb" && test -x "$emulator" && test -x "$sdkmanager" && test -x "$avdmanager"
if "$adb" devices | tail -n+2 | grep -q '[^[:space:]]'; then echo 'Preexisting device; no device touched'; exit 1; fi
results="$GITHUB_WORKSPACE/artifacts/native-pg-android"
mkdir -p "$results"
pg="" seaweed="" emulator_pid="" recipient_pid="" recipient_dir=""
cleanup() {
  if [ -n "$recipient_pid" ]; then
    kill "$recipient_pid" >/dev/null 2>&1 || true
    wait "$recipient_pid" >/dev/null 2>&1 || true
  fi
  if [ -n "$recipient_dir" ]; then
    # Preserve only diagnostic lines, never the ready JSON or fixture secrets.
    if [ -f "$recipient_dir/test.log" ]; then
      grep -E '(^|[[:space:]])(error [A-Z]+[0-9]+:|Failed CistaNAS\.Tests\.V8OwnerVolumeEndpointTests|Test Run |Total tests:|Passed:|Failed:|Build FAILED|ANDROID_UI_FIXTURE_(READY|FINISHED))' "$recipient_dir/test.log" > "$results/recipient-host-diagnostics.log" || true
    fi
    rm -rf -- "$recipient_dir"
  fi
  if [ -n "$emulator_pid" ]; then
    timeout --kill-after=5s 20s "$adb" -s emulator-5554 logcat -d -s CistaNASAndroidUi:I AndroidRuntime:E > "$results/android-final.log" 2>/dev/null || true
    cp "$RUNNER_TEMP/cista-strict-pg-emulator.log" "$results/emulator-boot.log" 2>/dev/null || true
    kill "$emulator_pid" >/dev/null 2>&1 || true
    for attempt in {1..10}; do kill -0 "$emulator_pid" 2>/dev/null || break; sleep 1; done
    kill -KILL "$emulator_pid" 2>/dev/null || true
    wait "$emulator_pid" || true
  fi
  if [ -n "$pg" ]; then docker rm -f "$pg" >/dev/null 2>&1 || true; fi
  if [ -n "$seaweed" ]; then docker rm -f "$seaweed" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT
recipient_project=CistaNAS.AndroidRecipient.Tests/CistaNAS.AndroidRecipient.Tests.csproj
# CistaNAS.Tests targets Windows; the portable host links the same signed
# recipient fixture and Mobile.Core tests, not the desktop-only UI branches.
dotnet build "$recipient_project" -c Debug -m:1 -p:BuildInParallel=false
image='system-images;android-35;google_apis;x86_64'
echo QA_ANDROID_INSTALL_IMAGE
timeout --kill-after=10s 480s "$sdkmanager" "$image"
echo QA_ANDROID_CREATE_AVD
# SDK tools and emulator must use the same explicit private AVD home.
unset ANDROID_SDK_HOME
export ANDROID_USER_HOME="$RUNNER_TEMP/cista-android-user"
export ANDROID_AVD_HOME="$RUNNER_TEMP/cista-avd"
mkdir -p "$ANDROID_USER_HOME" "$ANDROID_AVD_HOME"
echo no | timeout --kill-after=10s 120s "$avdmanager" create avd -n cista-strict-pg-fixture -k "$image" -p "$ANDROID_AVD_HOME/cista-strict-pg-fixture.avd" --force
test -f "$ANDROID_AVD_HOME/cista-strict-pg-fixture.ini"
test -f "$ANDROID_AVD_HOME/cista-strict-pg-fixture.avd/config.ini"
"$emulator" -list-avds | grep -Fx cista-strict-pg-fixture
echo QA_ANDROID_AVD_DISCOVERABLE
echo QA_ANDROID_START_EMULATOR
"$emulator" -avd cista-strict-pg-fixture -port 5554 -no-window -no-audio -no-boot-anim -no-snapshot -no-metrics -gpu swiftshader_indirect -accel on > "$RUNNER_TEMP/cista-strict-pg-emulator.log" 2>&1 &
emulator_pid=$!
echo QA_ANDROID_WAIT_DEVICE
for attempt in {1..60}; do
  kill -0 "$emulator_pid" || { echo QA_ANDROID_EMULATOR_EXITED_BEFORE_ADB; exit 1; }
  if timeout --kill-after=2s 5s "$adb" -s emulator-5554 get-state 2>/dev/null | grep -Fxq device; then break; fi
  sleep 2
done
timeout --kill-after=2s 5s "$adb" -s emulator-5554 get-state | grep -Fxq device
echo QA_ANDROID_WAIT_BOOT
for attempt in {1..36}; do
  kill -0 "$emulator_pid" || { echo QA_ANDROID_EMULATOR_EXITED; exit 1; }
  if [ "$(timeout --kill-after=2s 8s "$adb" -s emulator-5554 shell getprop sys.boot_completed | tr -d '\r')" = 1 ]; then break; fi
  sleep 2
done
test "$(timeout --kill-after=2s 8s "$adb" -s emulator-5554 shell getprop sys.boot_completed | tr -d '\r')" = 1
echo QA_ANDROID_BOOT_COMPLETE
timeout --kill-after=5s 25s "$adb" -s emulator-5554 shell input keyevent 82
echo QA_ANDROID_INSTALL_APK
timeout --kill-after=5s 120s "$adb" -s emulator-5554 install CistaNAS.Mobile/bin/Debug/smoke/net10.0-android/android-x64/com.cistanas.mobile.smoke-Signed.apk
echo QA_ANDROID_APK_INSTALLED
password="$(openssl rand -hex 24)"
access="fixture-$(openssl rand -hex 12)"
secret="fixture-$(openssl rand -hex 24)"
echo "::add-mask::$password"
echo "::add-mask::$access"
echo "::add-mask::$secret"
pg="$(docker run -d --rm -p 127.0.0.1::5432 -e POSTGRES_USER=fixture -e POSTGRES_DB=backup_src -e POSTGRES_PASSWORD="$password" postgres:17-alpine)"
seaweed="$(docker run -d --rm -p 127.0.0.1::8333 -e AWS_ACCESS_KEY_ID="$access" -e AWS_SECRET_ACCESS_KEY="$secret" chrislusf/seaweedfs:4.58@sha256:f26673b1a6c7545d8b68f70513ebe07b71d2c5d1173357039e5b679bcb5ea168 mini -dir=/data -s3.port=8333 -bucket=paired-multi-fixture -s3.autoCreateBucket=false)"
for attempt in {1..30}; do
  if docker exec "$pg" pg_isready -h 127.0.0.1 -U fixture -d backup_src >/dev/null 2>&1; then break; fi
  sleep 1
done
docker exec "$pg" pg_isready -h 127.0.0.1 -U fixture -d backup_src
probe() {
  docker run --rm --network "container:$seaweed" -e AWS_ACCESS_KEY_ID="$access" -e AWS_SECRET_ACCESS_KEY="$secret" -e AWS_DEFAULT_REGION=us-east-1 -e AWS_MAX_ATTEMPTS=1 amazon/aws-cli:2.44.3 --endpoint-url http://127.0.0.1:8333 --cli-connect-timeout 2 --cli-read-timeout 3 s3api head-bucket --bucket paired-multi-fixture
}
for attempt in {1..30}; do
  if probe; then break; fi
  sleep 2
done
probe
pg_port="$(docker port "$pg" 5432/tcp | cut -d: -f2)"
s3_port="$(docker port "$seaweed" 8333/tcp | cut -d: -f2)"
[[ "$pg_port" =~ ^[0-9]+$ && "$s3_port" =~ ^[0-9]+$ ]]
export CISTANAS_QA_PAIRED_PG="Host=127.0.0.1;Port=$pg_port;Database=backup_src;Username=fixture;Password=$password;Pooling=false"
export CISTANAS_QA_PAIRED_PG_CONTAINER="$pg"
export CISTANAS_QA_PAIRED_SEAWEED="http://127.0.0.1:$s3_port/"
export CISTANAS_QA_PAIRED_SEAWEED_ACCESS="$access" CISTANAS_QA_PAIRED_SEAWEED_SECRET="$secret"
export CISTANAS_QA_V8_PAIR_PROGRAM_DLL="$GITHUB_WORKSPACE/CistaNAS.Web/bin/Debug/net10.0/CistaNAS.Web.dll"
export CISTANAS_QA_PG_GUI_PROJECT="$GITHUB_WORKSPACE/CistaNAS.Mobile/CistaNAS.Mobile.csproj"
export CISTANAS_QA_PG_GUI_RESULTS="$results"
export CISTANAS_QA_PG_ANDROID_SERIAL=emulator-5554 CISTANAS_QA_PG_ANDROID_ADB="$adb"
export CISTANAS_QA_PG_ANDROID_MIXED_SPARSE=1
dotnet test CistaNAS.StorageTests/CistaNAS.StorageTests.csproj --no-build -p:V8PgNativeQualification=true --filter "FullyQualifiedName=CistaNAS.StorageTests.V8SignedNamespaceRestoreTests.PostgreSqlSeaweedStoppedPairIncludesEveryIndependentlyPinnedVolume" --logger "console;verbosity=normal" --logger "trx;LogFileName=pg-stock-android.trx" --results-directory "$results"
grep -F 'V8_PG_NATIVE_ANDROID_CONNECT_LOGIN_PICKER_SAVE_RELOGIN_LOGOUT EXPECTED_SHA=A74B410741F94229F51BC701D326C9E7840679787805A4113E37F2F5829A5B73' "$results/pg-stock-android.trx"
grep -F 'V8_PG_NATIVE_GUI_INDEPENDENT_RESTORE FULL_SHA=A74B410741F94229F51BC701D326C9E7840679787805A4113E37F2F5829A5B73' "$results/pg-stock-android.trx"
grep -F 'ANDROID_OWNER_STRICT_PG_PATH_PASS G1 SAME_PID=' "$results/pg-stock-native-android.log"
grep -F 'V8_MIXED_NATIVE_ANDROID_DEFAULT_V7_VISIBLE_G1_G2_G3_RELOGIN EXPECTED_SHA=85FA598FBA3749E24E49E19CAAD6FD882B10B04A034B92F4E4280A79D7E757B9' "$results/pg-stock-android.trx"
grep -F 'V8_MIXED_NATIVE_ANDROID_RESTORED_G3_ONE_CHANGED FULL_SHA=85FA598FBA3749E24E49E19CAAD6FD882B10B04A034B92F4E4280A79D7E757B9' "$results/pg-stock-android.trx"
grep -F 'ANDROID_OWNER_MIXED_PG_PATH_PASS G1_G2_G3 SAME_PID=' "$results/pg-mixed-native-android.log"
grep -F 'ANDROID_OWNER_MIXED_PRIVATE_STORAGE_UNCHANGED NO_SECRET_FILES NO_KEYSTORE_ALIAS ONLY_PROFILE_AND_NUMERIC_PREFS' "$results/pg-mixed-native-android.log"
grep -F 'V8_MIXED_NATIVE_ANDROID_DURABLE_PREFERENCES_ONLY AFTER_PROCESS_STOP NO_FIXTURE_CONFIG' "$results/pg-stock-android.trx"
echo QA_HOSTED_ANDROID_NATIVE_MIXED_AND_STRICT_PG_PASS

# Separately qualify the real signed recipient preview on the same isolated,
# disposable hosted Android device. The existing test publishes actual HTTPS
# signed metadata and holds the synthetic server until the app finishes.
test "$("$adb" devices | tail -n+2 | grep -v '^[[:space:]]*$' | tr -d '\r')" = $'emulator-5554\tdevice'
recipient_dir="$(mktemp -d "$RUNNER_TEMP/cista-recipient.XXXXXX")"
clip="$recipient_dir/recipient.mp4"
ffmpeg -hide_banner -loglevel error -y -f lavfi -i 'testsrc2=size=160x90:rate=12' -t 22 -an -map_metadata -1 -fflags +bitexact -flags:v +bitexact -c:v libx264 -pix_fmt yuv420p -g 12 -movflags +faststart "$clip"
CISTANAS_ANDROID_UI_FIXTURE_DIR="$recipient_dir" CISTANAS_ANDROID_UI_PREVIEW_LOCK=1 CISTANAS_V8_MP4_FIXTURE="$clip" \
  timeout --kill-after=10s 480s dotnet test "$recipient_project" --no-build -c Debug \
  --filter "FullyQualifiedName=CistaNAS.Tests.V8OwnerVolumeEndpointTests.RealHttpsOwnerSharesToOfflineRecipientWhoReturnsAndOpensTheSameGroupKey" \
  --logger "trx;LogFileName=recipient-real-lock.trx" --results-directory "$results" > "$recipient_dir/test.log" 2>&1 &
recipient_pid=$!
ready="$recipient_dir/android-ui-ready.json"
for attempt in {1..180}; do
  if [ -s "$ready" ]; then break; fi
  kill -0 "$recipient_pid" || { echo 'Recipient fixture ended before ready'; exit 1; }
  sleep 1
done
test -s "$ready"
port="$(python3 - "$ready" <<'PYREADY'
import json,sys,urllib.parse,os
assert os.path.getsize(sys.argv[1]) < 32768
with open(sys.argv[1]) as f: d=json.load(f)
u=urllib.parse.urlsplit(d['Origin'])
assert u.scheme=='https' and u.hostname=='127.0.0.1' and u.port>=1024 and u.path in ('','/') and not u.query and not u.fragment and not u.username and not u.password
assert d['LockPreview'] is True
print(u.port)
PYREADY
)"
serial=emulator-5554
package=com.cistanas.mobile.smoke
"$adb" -s "$serial" shell am force-stop "$package"
test "$("$adb" -s "$serial" shell locksettings get-disabled | tr -d '\r')" = false
"$adb" -s "$serial" reverse "tcp:$port" "tcp:$port"
"$adb" -s "$serial" shell "run-as $package test ! -e files/android-ui-ready.json"
"$adb" -s "$serial" shell -T "run-as $package sh -c 'mkdir -p files && cat > files/android-ui-ready.json'" < "$ready"
component="$("$adb" -s "$serial" shell cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER "$package" | tail -1 | tr -d '\r')"
[[ "$component" == "$package/"* ]]
"$adb" -s "$serial" logcat -c
"$adb" -s "$serial" shell am start -W -S -n "$component"
wait_recipient_marker() {
  local marker="$1"
  for attempt in {1..90}; do
    timeout --kill-after=2s 8s "$adb" -s "$serial" logcat -d -s CistaNASAndroidUi:I AndroidRuntime:E > "$results/android-recipient-real-lock.log"
    if grep -Eq 'ANDROID_UI_PATH_FAIL|FATAL EXCEPTION' "$results/android-recipient-real-lock.log"; then return 1; fi
    if grep -Fq "$marker" "$results/android-recipient-real-lock.log"; then return 0; fi
    kill -0 "$recipient_pid" || return 1
    sleep 1
  done
  return 1
}
wait_recipient_marker ANDROID_RECIPIENT_REAL_LOCK_READY
"$adb" -s "$serial" shell input keyevent KEYCODE_SLEEP
wait_recipient_marker ANDROID_RECIPIENT_REAL_SLEEP_PAUSED
"$adb" -s "$serial" shell input keyevent KEYCODE_WAKEUP
wait_recipient_marker ANDROID_RECIPIENT_REAL_LOCKED_PAUSED
# App fixture first proved noncredential swipe lock, never any protected device.
"$adb" -s "$serial" shell input keyevent 82
wait_recipient_marker ANDROID_RECIPIENT_REAL_UNLOCK_MANUAL_UI_RESUME
wait_recipient_marker ANDROID_UI_PATH_PASS
grep -Eq 'ANDROID_UI_PATH_PASS OPENS=2 FULL_SHA=[0-9A-F]{64} SAME_PID=[0-9]+ CACHE_CLEAR LOGOUT' "$results/android-recipient-real-lock.log"
"$adb" -s "$serial" reverse --remove "tcp:$port"
touch "$recipient_dir/android-ui-done"
wait "$recipient_pid"
recipient_pid=""
grep -F 'ANDROID_UI_FIXTURE_FINISHED' "$results/recipient-real-lock.trx"
echo QA_HOSTED_ANDROID_REAL_SIGNED_RECIPIENT_LOCK_PASS

# Exercise the already merged StandardLocal unused and active receiver-slot
# edit through the same dedicated isolated Android smoke app. The fixture
# owns its loopback HTTPS server, app PID, one-shot config and reverse mapping.
test "$("$adb" devices | tail -n+2 | grep -v '^[[:space:]]*$' | tr -d '\r')" = $'emulator-5554\tdevice'
test "$("$adb" -s emulator-5554 shell getprop ro.kernel.qemu | tr -d '\r')" = 1
test "$("$adb" -s emulator-5554 shell getprop sys.boot_completed | tr -d '\r')" = 1
mkdir -p "$results/standardlocal-slot-edit"
CISTANAS_QA_ANDROID_SLOT_EDIT_ADB="$adb" \
  CISTANAS_QA_ANDROID_SLOT_EDIT_SERIAL=emulator-5554 \
  CISTANAS_QA_ANDROID_SLOT_EDIT_EVIDENCE_DIR="$results/standardlocal-slot-edit" \
  timeout --kill-after=10s 600s dotnet test CistaNAS.StorageTests/CistaNAS.StorageTests.csproj \
  --no-build -p:V8PgNativeQualification=true \
  --filter "FullyQualifiedName=CistaNAS.StorageTests.V8StandardLocalOrdinaryProgramTests.OrdinaryUnusedReceiverSlotEditThroughActualAndroidAndIndependentBackups" \
  --logger "console;verbosity=normal" --logger "trx;LogFileName=standardlocal-android-slot-edit.trx" --results-directory "$results"
report="$results/standardlocal-android-slot-edit.trx"
for marker in \
  V8_STANDARD_LOCAL_ACTUAL_ANDROID_UNUSED_SLOT_EDIT_SIGNED_READBACK_SAME_KEM_LOGOUT \
  V8_STANDARD_LOCAL_ACTUAL_ANDROID_ACTIVE_SLOT_EDIT_SIGNED_READBACK_SAME_KEM_LOGOUT \
  V8_STANDARD_LOCAL_ANDROID_EDIT_INDEPENDENT_EXACT_SIGNED_POLICY \
  V8_STANDARD_LOCAL_ANDROID_ACTIVE_EDIT_INDEPENDENT_EXACT_CURRENT_AND_RETAINED_SIGNED_POLICIES; do
  grep -F "$marker" "$report"
done
test "$(find "$results/standardlocal-slot-edit" -type f -name edited-slot.png | wc -l)" -eq 2
echo QA_HOSTED_ANDROID_STANDARDLOCAL_UNUSED_AND_ACTIVE_SLOT_EDIT_PASS
