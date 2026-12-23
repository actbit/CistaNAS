# Android V8: save a verified received file locally

In Received Shares, verify the owner, unlock the signed filenames, select one file, and enter its receive-only slot password. Choose **端末内のフォルダーに新規保存** and confirm a writable local folder in the Android system picker. This is an explicit plaintext copy to a user-selected location; normal previews do not save a file.

The action supports only the stock system ExternalStorage DocumentsProvider. Unsupported providers are refused; it does not fall back to a cloud provider or arbitrary storage path. It reopens the exact verified named generation after the picker and creates a unique new child rather than opening an existing filename for write. The password is not saved. Reads use bounded chunks. The app reports success only after closing, reading back, and matching the full length and SHA-256. If transfer or verification fails, it attempts to delete only the child created by that operation and warns when cleanup cannot be confirmed. An OS/process crash or concurrent changes by another app are not an atomic save guarantee.

## Actual hosted check

[Android API 35 hosted fixture](https://github.com/actbit/CistaNAS/actions/runs/51200234355) used generated data, isolated loopback HTTPS and the real DocumentsUI folder picker. An independent binary pull confirmed the existing same-name 37-byte file was unchanged and the unique new document contained all 1,048,613 bytes (SHA-256 `af08a1056d34e1ef9d057cbbacaf0a91b552232a28badb11821ca242bc764844`). This is not physical-device, unknown-provider, forced failure/cleanup, or production route evidence.
