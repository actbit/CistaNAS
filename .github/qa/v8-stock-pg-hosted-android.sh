#!/usr/bin/env bash
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "${GITHUB_REF:-}" = refs/heads/qa/v8-stock-pg-hosted-android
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
pg="" seaweed="" emulator_pid=""
cleanup() {
  if [ -n "$emulator_pid" ]; then
    "$adb" -s emulator-5554 logcat -d -s CistaNASAndroidUi:I AndroidRuntime:E > "$results/android-final.log" 2>/dev/null || true
    kill "$emulator_pid" >/dev/null 2>&1 || true
    wait "$emulator_pid" || true
  fi
  if [ -n "$pg" ]; then docker rm -f "$pg" >/dev/null 2>&1 || true; fi
  if [ -n "$seaweed" ]; then docker rm -f "$seaweed" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT
image='system-images;android-35;google_apis;x86_64'
"$sdkmanager" "$image"
echo no | "$avdmanager" create avd -n cista-strict-pg-fixture -k "$image" --force
"$emulator" -avd cista-strict-pg-fixture -port 5554 -no-window -no-audio -no-boot-anim -gpu swiftshader_indirect -accel on > "$RUNNER_TEMP/cista-strict-pg-emulator.log" 2>&1 &
emulator_pid=$!
timeout 180 "$adb" -s emulator-5554 wait-for-device
for attempt in {1..90}; do
  if [ "$("$adb" -s emulator-5554 shell getprop sys.boot_completed | tr -d '\r')" = 1 ]; then break; fi
  sleep 2
done
test "$("$adb" -s emulator-5554 shell getprop sys.boot_completed | tr -d '\r')" = 1
"$adb" -s emulator-5554 shell input keyevent 82
"$adb" -s emulator-5554 install CistaNAS.Mobile/bin/Debug/smoke/net10.0-android/android-x64/com.cistanas.mobile.smoke-Signed.apk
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
dotnet test CistaNAS.StorageTests/CistaNAS.StorageTests.csproj --no-build -p:V8PgNativeQualification=true --filter "FullyQualifiedName=CistaNAS.StorageTests.V8SignedNamespaceRestoreTests.PostgreSqlSeaweedStoppedPairIncludesEveryIndependentlyPinnedVolume" --logger "console;verbosity=normal" --logger "trx;LogFileName=pg-stock-android.trx" --results-directory "$results"
grep -F 'V8_PG_NATIVE_ANDROID_CONNECT_LOGIN_PICKER_SAVE_RELOGIN_LOGOUT EXPECTED_SHA=A74B410741F94229F51BC701D326C9E7840679787805A4113E37F2F5829A5B73' "$results/pg-stock-android.trx"
grep -F 'V8_PG_NATIVE_GUI_INDEPENDENT_RESTORE FULL_SHA=A74B410741F94229F51BC701D326C9E7840679787805A4113E37F2F5829A5B73' "$results/pg-stock-android.trx"
grep -F 'ANDROID_OWNER_STRICT_PG_PATH_PASS G1 SAME_PID=' "$results/pg-stock-native-android.log"
echo QA_HOSTED_ANDROID_NATIVE_PG_PASS
