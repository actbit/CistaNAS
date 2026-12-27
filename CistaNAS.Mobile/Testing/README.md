Native adapters require an Android device or emulator (API 26+ for PDF).
Ordinary APKs exclude the smoke Activity and its encrypted fixtures. Debug smoke uses the separate application ID `com.cistanas.mobile.smoke` and cannot replace the ordinary APK. Release builds reject the test switch.
Smoke APKs and intermediate packages use separate `bin/Debug/smoke` and `obj/Debug/smoke`
directories so switching the test flag cannot leave fixture assets in the ordinary incremental APK.
Run `./CistaNAS.Mobile/Testing/TestPackageIsolation.ps1` to build an ordinary APK, a smoke APK,
and then an incremental ordinary APK, checking the actual ZIP asset entries and Activity manifests.

From the repository root with PowerShell 7, .NET Android and ffmpeg installed:

```powershell
./CistaNAS.Mobile/Testing/GenerateVideoFixture.ps1
dotnet build CistaNAS.Mobile -p:RuntimeIdentifier=android-x64 -p:EmbedAssembliesIntoApk=true -p:EnableAndroidSmokeTests=true
adb install -r CistaNAS.Mobile/bin/Debug/smoke/net10.0-android/android-x64/com.cistanas.mobile.smoke-Signed.apk
adb logcat -c
adb shell am start -n com.cistanas.mobile.smoke/com.cistanas.mobile.StreamingSmokeActivity
adb logcat -s CistaNASSmoke
```

For the V8 synthetic same-process repeat fixture, run on an approved isolated target:

```powershell
adb -s SERIAL shell am start -W -n com.cistanas.mobile.smoke/com.cistanas.mobile.StreamingSmokeActivity --ez v8-video true
adb -s SERIAL logcat -d -s CistaNASSmoke:I AndroidRuntime:E
```

Require both first-frame/pause/seek/resume markers and `V8_NATIVE_REPEAT_PASS OPENS=2 ... SAME_PID=... CACHE_CLEAR`. This uses an independently generated pinned reader, not a signed HTTPS session or user data.

To exercise the actual private viewer UI, use `am start -W -S` with `--es viewer pdf`,
`--es viewer video` or `--es viewer audio` (this resets the test process between fixtures).
Check controls, closing it, and reopening the
launcher while a viewer is active. Test fixtures stay in RAM.

The smoke test synthesizes PCM audio and a two-page PDF in RAM. ffmpeg writes video through stdout;
the generator persists only AES-GCM ciphertext under ignored TestResults. These fixtures are served
as encrypted E2EE chunks to the production StreamingFileService, MediaDataSource and proxy PDF descriptor.
The ordinary image fixture sends a strong ETag and honors If-Match, matching the real range API.
The test compares decrypted lengths and whole-file SHA-256 against the generated input, including
an empty file, chunk boundaries, and end-of-file reads. A same-size edit made elsewhere is simulated:
the existing preview rejects the changed version and a fresh preview matches the new SHA-256.
The test checks actual Android preparation, seek, playback completion, reverse page rendering,
read rejection after close and unchanged application cache files.
It also starts the production viewer, fails an encrypted audio read after preparation,
checks that failed playback disables controls, exercises PDF page-button ordering,
and closes the PDF viewer while holding its render lock to verify the UI does not wait.
The render-lock simulation uses reflection only in this opt-in Debug test Activity.

After testing, build without EnableAndroidSmokeTests and install the ordinary APK from
`bin/Debug/net10.0-android/android-x64`. When upgrading from a version that did not isolate smoke
outputs, use `-t:Rebuild` once to discard the old incremental package. Verify that
the smoke Activity is absent, and start the resolved launcher Activity three times in succession.
It should stay alive as one MainActivity instance (the Avalonia single-view root cannot be attached
to multiple Activities). Also check returning from the private viewer to the main screen.

## Ordinary Android UI over generated HTTPS

The opt-in Debug smoke APK can exercise the actual Connect, Login, Volumes, and received-share screens using a disposable localhost HTTPS server. It does not preinstall a JWT, bypass signed identity confirmation, install a certificate in the OS, use real user files, or disable FLAG_SECURE. The test-only transport checks the exact loopback origin and generated certificate and uses private custom-root trust; the ordinary build contains neither the transport seam nor this runner.

1. In a fresh ignored TestResults subdirectory, generate a small strict self-contained H.264 MP4 with FFmpeg (test input only). Set CISTANAS_ANDROID_UI_FIXTURE_DIR to that absolute directory and CISTANAS_V8_MP4_FIXTURE to the generated MP4; leave CISTANAS_V8_NATIVE_RECIPIENT_FIXTURE unset. Run only V8OwnerVolumeEndpointTests.RealHttpsOwnerSharesToOfflineRecipientWhoReturnsAndOpensTheSameGroupKey. It publishes the signed fixture, verifies the existing managed handoff, and atomically writes android-ui-ready.json; the listener stays loopback-only and waits at most five minutes.
2. Use only an explicitly authorized dedicated emulator, verify the APK is com.cistanas.mobile.smoke, and install it fresh in that test environment. Read the loopback port from the generated configuration, ensure that port is not already mapped, then use adb reverse for that exact port. Stream the generated JSON into files/android-ui-ready.json under run-as com.cistanas.mobile.smoke (a Debug-only package-private file), then launch its ordinary MainActivity. Do not log the configuration or use production credentials. The app reads and deletes the one-shot fixture input.
3. Inspect only the smoke app process log tag CistaNASAndroidUi. Require CONNECT_PAGE_TO_LOGIN, LOGIN_TO_VOLUMES, INDEPENDENT_SELF_OWNER_CONFIRMED, CERTIFIED_VIDEO_SELECTED, two NATIVE_OPEN markers with first frame/playing/pause-resume/full SHA and same PID, then ANDROID_UI_PATH_PASS with CACHE_CLEAR and LOGOUT; reject any failure or different process. The test uses real UI controls and private native viewer lifetimes, not a preconstructed synthetic reader.
4. Remove only the fixture's adb reverse mapping, create the android-ui-done marker in the test directory and wait for the server test to exit. The marker allows teardown; it is not native proof. Retain the app-only pass logs and scope. Do not claim the ordinary production Program has activated the candidate V8 routes; the server is an isolated existing test composition.

## Normal owner file creation and replacement through Android DocumentsUI

Opt-in host: `CISTANAS_ANDROID_OWNER_UI_FIXTURE_DIR=<fresh absolute test directory>` with `V8DokanManagedReadOnlyTests.NormalResolvedAndroidOwnerUiUploadsAndReplacesThroughDocumentsUi`. No real account, shared host, or native driver is required. The actual loopback HTTPS fixture exposes the explicit verified normal writer, creates an owner, and writes three generated 6/7/5 MiB source files and `android-ui-ready.json` atomically. The Debug smoke runner pins the generated leaf and uses its supplied private root, never system trust changes. It requires localhost and synthetic fixture credentials and does not receive a token.

1. On the explicitly authorized dedicated emulator, install only `com.cistanas.mobile.smoke`; use an exact new `adb reverse` mapping for the fixture port, push only the three generated `qa-v8-android-owner-g*-<nonce>.bin` files to Android Downloads, and pass the one-shot ready JSON to the smoke package private files via run-as. Do not log the JSON or use ordinary production account data. Launch the normal MainActivity.
2. Wait for `ANDROID_OWNER_CONNECT_PAGE_TO_LOGIN`, `ANDROID_OWNER_LOGIN_TO_VOLUMES`, `ANDROID_OWNER_PIN_AND_VOLUME_CONFIRMED`, then `ANDROID_OWNER_PICK_G1 NAME=...`. Select that exact generated file in the real Android DocumentsUI. The app's ordinary picker and Save button are used, not a test-injected stream. Require `ANDROID_OWNER_PREPARED_G1 PASSWORD_FIELDS_CLEARED` and `ANDROID_OWNER_SAVED_G1 FILE=...`.
3. After the saved marker write an empty `android-owner-g1-done` marker in the host fixture directory; wait for `android-owner-g1-verified` (host reopens and checks the exact full SHA independently). Do the same for G2 and G3, selecting the specified input names; the signed destination filename and file ID must remain unchanged. The next picker can open before the prior host verification completes, but do not select the next source until verification succeeds.
4. Require `ANDROID_OWNER_PATH_PASS G1_G2_G3 SAME_PID=... LOGOUT` with no failure marker; signal `android-ui-done` only after G3 verified. The host stops, makes an independent verified paired copy, logs `ANDROID_OWNER_INDEPENDENT_RESTORE_G3` and verifies the exact G3 complete SHA. Remove only this fixture's reverse mapping and generated Downloads files. These are actual Android UI + isolated normal-writer host measurements; they do not mean default V8 deployment is enabled.

## Normal owner namespace operations through Android UI

Run the opt-in host `V8DokanManagedReadOnlyTests.NormalResolvedAndroidOwnerUiNamespaceMovesAndRemoves` with `CISTANAS_ANDROID_OWNER_UI_FIXTURE_DIR` pointing to a fresh absolute test directory. The host creates two synthetic files and the one-shot `normal-owner-namespace` config; there are no Downloads source files. On the dedicated test emulator, transfer only the ready config into the approved smoke package, reverse only the fixture loopback port and launch the ordinary MainActivity as in the owner stream fixture. Require `ANDROID_OWNER_NAMESPACE_CREATED_MOVED_CASE_RENAMED_REMOVED_NONEMPTY_REFUSED` and `ANDROID_OWNER_NAMESPACE_PATH_PASS SAME_PID=... LOGOUT` with no failure marker. The runner uses actual controls to prepare, cancel, confirm, move, rename (including case-only), refuse a nonempty folder removal and remove a file/empty folder. Signal `android-ui-done` only after the actual path pass. The host checks the full original file SHA at the final signed path and rejects the logically removed file's old scope, then independently verifies both in the stopped paired restore. Require `ANDROID_OWNER_NAMESPACE_HOST_SHA` and `ANDROID_OWNER_NAMESPACE_INDEPENDENT_RESTORE_SHA` and terminal test pass. Remove only the exact reverse mapping. No default activation claim.

## Direct nested normal owner upload through Android DocumentsUI

Run the opt-in host `V8DokanManagedReadOnlyTests.NormalResolvedAndroidOwnerUiNestedUploadsAndReplacesThroughDocumentsUi` with a fresh `CISTANAS_ANDROID_OWNER_UI_FIXTURE_DIR`. The distinct synthetic `normal-owner-nested-stream` mode uses the actual UI to make `docs/work`, explicitly select the signed folder, and select all three generated DocumentsUI files. Follow the earlier G1/G2/G3 marker and independent verification handoff. Also require `ANDROID_OWNER_NESTED_DESTINATION_VERIFIED` and each `ANDROID_OWNER_NESTED_SAVED_G* VERIFIED_FOLDER_SCOPE`. The independent host verifies the exact nested path, rejects a root alias, checks every byte, and verifies the independent G3 restored file scope. No ordinary app install, user data, or default activation.
