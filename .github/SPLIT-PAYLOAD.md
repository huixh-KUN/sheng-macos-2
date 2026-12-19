# sheng split payload build

The manual `sheng encrypted kernel` workflow can build the locked macOS 27.3
(26C5035r), 16 KiB kernel and the NativeMetal graphics addon. The addon uses
the existing owner APFS boot helper required by this read-only root profile.
The full runtime builder and its other userland components are outside this
entry point. WSL generates the ADT and payload from the original local seed.

To rebuild the addon alone on macOS, run the same script with
`build-addon --kernel /path/to/kernel.macho`. Use the kernel's neighboring
`.json` report and fresh `--out` and `--assets` directories. This entry point
checks the graphics ABI and emits `gpuaddon.bin` and `owner-trust.bundle`.

## Actions inputs and delivery

Use `split_payload=true` and `diagnostics_only=false`. Leave the legacy
`age_recipient` dispatch field empty. The split job reads two Actions Secrets.

| Secret | Contents |
| --- | --- |
| `SHENG_INSTALLATION_INPUTS` | Base64 of a UTF-8 JSON object containing `data_volume_uuid`, `owner_public_key_b64`, and `policies`. The owner public key is the common 395-byte VerifiedRoot key. |
| `SHENG_SPLIT_AGE_RECIPIENT` | The complete public age recipient. The age identity stays in local storage. |

The `policies` object has exactly the keys `OS`, `SystemOS`, and `App`.
Each contains `header_b64` for its 544-byte `manifest.header.bin` and
`verification` for its `verification.json` object. Supply the records from
the same verified set. The original `data.dbr`, full manifests, block tables,
private keys, and platform chip identifier stay on the local host. The
workflow checks the signed headers with the owner public key before compiling.

The job encrypts the kernel, its metadata, the addon, the owner trust bundle,
and their receipt as one tar stream. The artifact contains the ciphertext,
its SHA-256, and a short report without installation metadata. The retention
period is one day. Failed builds print a generic status to protect their input
data, and the upload step requires success.

## WSL assembly

Use the same locked workspace and its local SM8550 checkout. Install Python
3.11 or later, a C compiler, OpenSSL development headers, `pkg-config`, `dtc`,
`mtools`, `llvm-nm`, and `age`. Use a private Linux directory for plaintext
assets and output. Set `UNIXNU_UNIQUE_CHIP_ID` in the local shell using the
existing board value.

```sh
sha256sum -c SHA256SUMS.txt
mkdir -m 700 assets
set -o pipefail
age --decrypt --identity "$AGE_IDENTITY" sheng-assets.tar.age | tar -xf - -C assets

python3 -B /path/to/ci/.github/scripts/split-payload.py \
  --workspace /path/to/locked-workspace \
  --out "$HOME/sheng/new-payload" --assets assets assemble \
  --seed /path/to/original/data.dbr \
  --seed-zip /path/to/sheng-macos-27.zip \
  --policies /path/to/locally-verified-root-policies
```

The script checks the seed against the ZIP, verifies the local policy
signatures and full tables, and checks that the kernel matches the owner root
anchor, seed UUID and graphics ABI. It reads back the ADT and all payload
sidecars from FAT and checks their hashes. The generated menu offers ordinary
boot without Data reset. The output ends at `payload.img` and `payload.json`.
