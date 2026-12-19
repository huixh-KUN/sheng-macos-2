#!/usr/bin/env python3
"""Build the sheng graphics addon on macOS and assemble its payload locally."""

import argparse
import base64
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import uuid
import zipfile


WINDOWS = ("OS", "SystemOS", "App")
FILES = ("kernel.macho", "kernel.json", "gpuaddon.bin", "owner-trust.bundle")
SECRET = "SHENG_INSTALLATION_INPUTS"
VERIFICATION_FLAGS = {"boot_root_authenticated", "hardware_tested", "host_only", "original_image_modified",
                      "qemu_tested", "real_c_signature_and_block_verification"}
VERIFICATION_COUNTS = {"blocks_verified", "generation", "image_bytes"}
VERIFICATION_DIGESTS = {"image_sha256", "trusted_key_sha256"}


def run(*args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def context(workspace, out, step):
    from unixnu import cli
    from unixnu.config import Context

    device = workspace / "UniXNU-sheng"
    options = ["-D", str(device), "--os", "macos-27", "--out", str(out)]
    if step != "kernel":
        sources = tomllib.loads((device / "feeds.toml").read_text())["source"]
        pinned = next(item["commit"] for item in sources if (item["kind"], item["name"]) == ("soc", "sm8550"))
        soc = workspace / "UniXNU-sm8550-common"
        head = subprocess.check_output(["git", "-C", str(soc), "rev-parse", "HEAD"], text=True).strip()
        diff = ["git", "-C", str(soc), "diff", "--ignore-cr-at-eol", "--exit-code", "HEAD", "--", "dts", "soc.toml"]
        if head != pinned or subprocess.run(diff, stdout=subprocess.DEVNULL, check=False).returncode:
            raise ValueError("The local SM8550 device tree does not match the locked device feed")
        options.extend(["--local-module", f"soc:sm8550={soc}"])
    ctx = Context(cli.parser().parse_args(["build", step, *options]))
    if ctx.name != "sheng" or ctx.board["ipsw"]["build"] != "26C5035r" or ctx.board["arch"]["page_size"] != 16384:
        raise ValueError("Split packaging requires the sheng macOS 27.3 16 KiB profile")
    return ctx, options


def installation_secret():
    encoded = os.environ.pop(SECRET, "")
    if not encoded or len(encoded) > 8192:
        raise ValueError(f"Provide {SECRET} as a base64-encoded Actions Secret")
    value = json.loads(base64.b64decode(encoded, validate=True))
    if set(value) != {"data_volume_uuid", "owner_public_key_b64", "policies"} or set(value["policies"]) != set(WINDOWS):
        raise ValueError("Unexpected installation input fields")
    uuid.UUID(value["data_volume_uuid"])
    for item in value["policies"].values():
        if set(item) != {"header_b64", "verification"}:
            raise ValueError("Unexpected root policy record fields")
        record = item["verification"]
        expected = VERIFICATION_FLAGS | VERIFICATION_COUNTS | VERIFICATION_DIGESTS | {"volume_uuid"}
        if (set(record) != expected or any(type(record[name]) is not bool for name in VERIFICATION_FLAGS)
                or any(type(record[name]) is not int or not 0 <= record[name] < 2**64 for name in VERIFICATION_COUNTS)
                or any(not re.fullmatch(r"[0-9a-f]{64}", record[name]) for name in VERIFICATION_DIGESTS)):
            raise ValueError("Unexpected root policy verification record")
        uuid.UUID(record["volume_uuid"])
    return value


def header_verifier(kit, directory):
    from unixnu.root_policies import View

    library = directory / "verify-root-host.so"
    command = ["cc", "-shared", "-fPIC"] if sys.platform != "darwin" else ["xcrun", "clang", "-dynamiclib"]
    flags = subprocess.check_output(["pkg-config", "--cflags", "--libs", "openssl"], text=True).split()
    run(*command, "-O2", "-I", kit / "include", kit / "src/verified_root.c",
        kit / "tests/openssl_provider.c", *flags, "-o", library)
    verifier = ctypes.CDLL(str(library))
    verifier.vr_host_open_header.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                                            ctypes.c_uint64, ctypes.POINTER(View)]
    verifier.vr_host_open_header.restype = ctypes.c_int
    return verifier


def stage_policies(ctx, directory, key, entries, verifier):
    from unixnu.root_policies import View, validate

    if len(key) != 395 or set(entries) != set(WINDOWS):
        raise ValueError("Expected one owner public key and three signed policies")
    directory.mkdir(parents=True, exist_ok=False)
    for name in WINDOWS:
        header, record = entries[name]
        if len(header) != 544:
            raise ValueError(f"{name}: expected one signed header without its block table")
        path = directory / name
        path.mkdir()
        (path / "manifest.header.bin").write_bytes(header)
        (path / "trusted-key.bin").write_bytes(key)
        write_json(path / "verification.json", record)
        label = name.lower()
        root = ctx.board["root"]
        digest = root[f"{label}_image_sha256"]
        volume = uuid.UUID(root[f"{label}_volume_uuid"])
        validate(path, digest, str(volume))
        view = View()
        encoded, anchor = ctypes.create_string_buffer(header), ctypes.create_string_buffer(key)
        if (verifier.vr_host_open_header(encoded, len(header), anchor, record["generation"], ctypes.byref(view))
                or bytes(view.volume_uuid) != volume.bytes or bytes(view.image_sha256).hex() != digest
                or view.image_bytes != record["image_bytes"] or view.block_count != record["blocks_verified"]
                or view.generation != record["generation"]):
            raise ValueError(f"{name}: signed policy does not match the verified root image")


def policy_bundle(entries):
    headers = [entries[name][0] for name in WINDOWS]
    start = 32 + 16 * len(headers)
    table = b"".join(struct.pack("<QQ", start + 544 * i, len(header)) for i, header in enumerate(headers))
    return struct.pack("<8sQQQ", b"VROOTB01", 1, len(headers), start + 544 * len(headers)) + table + b"".join(headers)


def bind_identity(ctx, identity):
    identity = str(uuid.UUID(identity)).upper()
    before = ctx.need_config()
    if not before.get("XNU_NATIVE_16K") or before.get("XNU_SOURCE_STORAGE_TABLES") != "userdata":
        raise ValueError("Expected 16 KiB XNU with root block tables in userdata")
    config, count = re.subn(r"^CONFIG_XNU_OWNER_DATA_VOLUME_UUID=.*$",
                             f'CONFIG_XNU_OWNER_DATA_VOLUME_UUID="{identity}"', ctx.config_path.read_text(), flags=re.M)
    if count != 1:
        raise ValueError("Cannot bind the Data volume in this kernel configuration")
    ctx.config_path.write_text(config)
    ctx.need_config()
    return identity


def read_local_policies(directory):
    entries = {}
    keys = set()
    for name in WINDOWS:
        folder = directory / name
        keys.add((folder / "trusted-key.bin").read_bytes())
        entries[name] = (folder.joinpath("manifest.header.bin").read_bytes(),
                         json.loads(folder.joinpath("verification.json").read_text()))
    if len(keys) != 1:
        raise ValueError("The local root windows use different owner keys")
    return keys.pop(), entries


def check_kernel_installation(image_path, prelink, key, identity):
    sys.path.insert(0, str(prelink))
    from kc_image import Image

    binary = image_path.read_bytes()
    fileset = Image(binary)
    image = Image(binary, fileset.entries["com.apple.kernel"][1])
    anchors = [va for va, names in image.symbols().items() if "_verified_root_key" in names]
    if len(anchors) != 1 or image.read(anchors[0], len(key)) != key or identity.encode() + b"\0" not in binary:
        raise ValueError("The kernel does not match the verified root anchor and original Data seed")


def build_addon(ctx, workspace, dest):
    from unixnu.ipsw import Ipsw

    # Reuse the established native GPU, owner boot shim and signature tooling.
    scripts = ctx.root / "scripts"
    spec = importlib.util.spec_from_file_location("boot_runtime", scripts / "build-boot-runtime.py")
    tools = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tools)
    runtime = ctx.board["payload"]["runtime"]
    if runtime["target"] != "macos27" or runtime.get("gpu_backend") != "native":
        raise ValueError("Split addon supports the native Metal macOS profile only")
    addon = dest / "gpuaddon.bin"
    trust = dest / "owner-trust.bundle"
    os.environ["UNIXNU_CODESIGN_PAGESIZE"] = "16384"
    with tempfile.TemporaryDirectory(prefix="split-addon-", dir=dest.parent) as work:
        work = Path(work)
        plugins = work / "plugins"
        plugins.mkdir()
        run(sys.executable, scripts / "build-native-metal-plugin.py", "--source", workspace / "NativeMetal",
            "--no-seed-cache", "--out", plugins / "NativeAdrenoMetal.bundle")
        run(sys.executable, scripts / "make-gpu-addon.py", "--publish", "--no-daemon", "--prefix", "GPUBundles",
            "--allow-no-shader-cache", addon, env=dict(os.environ, ADRENO_PLUGIN_DIR=str(plugins)))
        if runtime.get("boot_shims"):
            tools.build_boot_shims(work, addon).replace(addon)
        cdhashes = tools.addon_hashes(addon, work / "signed-addon")
        ipsw = Ipsw(ctx)
        original = work / "ipsw-trust.bundle"
        run(sys.executable, scripts / "bundle-ipsw-trust.py", original,
            *(ipsw.extract(name) for name in runtime["trust_components"]))
        run(sys.executable, scripts / "trust-append-module.py", original, trust, *cdhashes)


def build_addon_only(args):
    if sys.platform != "darwin":
        raise ValueError("Building and signing NativeMetal requires a macOS runner")
    if args.out.exists() or args.assets.exists():
        raise ValueError("Select new directories for the build and its addon assets")
    ctx, _ = context(args.workspace, args.out, "payload")
    verify_adreno(ctx.root, args.kernel)
    with tempfile.TemporaryDirectory(prefix="addon-only-", dir=args.out) as work:
        output = Path(work)
        build_addon(ctx, args.workspace, output)
        args.assets.mkdir(parents=True, exist_ok=False)
        for name in ("gpuaddon.bin", "owner-trust.bundle"):
            shutil.copyfile(output / name, args.assets / name)


def build_assets(args):
    from unixnu import cli, kernel, toolchain
    from unixnu.config import Context

    if sys.platform != "darwin":
        raise ValueError("Building and signing NativeMetal requires a macOS runner")
    if args.out.exists() or args.assets.exists():
        raise ValueError("Select new directories for the build and its encrypted delivery inputs")
    inputs = installation_secret()
    key = base64.b64decode(inputs["owner_public_key_b64"], validate=True)
    entries = {name: (base64.b64decode(record["header_b64"], validate=True), record["verification"])
               for name, record in inputs["policies"].items()}
    ctx, options = context(args.workspace, args.out, "kernel")
    cli.cmd_defconfig(Context(cli.parser().parse_args(["defconfig", "sheng_macos_defconfig", *options])))
    identity = bind_identity(ctx, inputs["data_volume_uuid"])
    modules = cli.prepare(ctx, ("kernel",))
    prelink = ctx.tree / "kits/XnuPrelink"
    policy_dir = ctx.tree / "scripts/policies/macos-27.3-26C5035r"
    # Replace only the copies staged in this fresh build tree; never edit the locked device checkout.
    if policy_dir.exists():
        if policy_dir.is_symlink():
            raise ValueError("Refusing to write policy material through a symlink")
        policy_dir.rename(policy_dir.with_name("macos-27.3-26C5035r-distributed"))
    with tempfile.TemporaryDirectory(prefix="split-policy-") as work:
        verifier = header_verifier(ctx.tree / "kits/VerifiedRoot", Path(work))
        stage_policies(ctx, policy_dir, key, entries, verifier)
    kernel.preflight(ctx)
    with toolchain.environment(ctx):
        adreno_abi = kernel.build(ctx, modules)
        image = kernel.prelink(ctx, adreno_abi)
    verify_adreno(ctx.tree, image)
    check_kernel_installation(image, prelink, key, identity)
    if (ctx.tree / "build/sheng-source-storage/root-policies.bin").read_bytes() != policy_bundle(entries):
        raise ValueError("The build did not select the supplied signed policies")
    args.assets.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(image, args.assets / "kernel.macho")
    shutil.copyfile(image.with_suffix(".json"), args.assets / "kernel.json")
    build_addon(ctx, args.workspace, args.assets)
    write_json(args.assets / "receipt.json", {"profile": "macos-27.3-26C5035r", "gpu": "native", "page_size": 16384,
                "root_policy_bundle_sha256": hashlib.sha256(policy_bundle(entries)).hexdigest(),
                "files": {name: sha(args.assets / name) for name in FILES}})


def verify_receipt(assets):
    record = json.loads((assets / "receipt.json").read_text())
    if (record["profile"], record["gpu"], record["page_size"]) != ("macos-27.3-26C5035r", "native", 16384):
        raise ValueError("Unexpected prebuilt asset profile")
    if set(record["files"]) != set(FILES) or any(sha(assets / name) != record["files"][name] for name in FILES):
        raise ValueError("Missing or mismatched prebuilt asset")
    return record


def verify_adreno(tree, image):
    from unixnu import kernel

    header = tree / "drivers/Adreno740/NativeAdrenoABI.h"
    if not header.is_file():
        raise ValueError("The locked Adreno ABI header is missing")
    kernel.require_adreno_abi(image, sha(header))


def verify_seed(seed, seed_zip):
    with zipfile.ZipFile(seed_zip) as archive, archive.open("data.dbr") as original:
        original_hash = hashlib.file_digest(original, "sha256").hexdigest()
    if sha(seed) != original_hash:
        raise ValueError("The local Data seed is not byte-identical to data.dbr in the old ZIP")
    return original_hash


def assemble(args):
    from unixnu import payload, root_policies, runtime

    if args.out.exists():
        raise ValueError("Select a new directory for the local payload build")
    before = verify_seed(args.seed, args.seed_zip)
    record = verify_receipt(args.assets)
    ctx, _ = context(args.workspace, args.out, "payload")
    key, entries = read_local_policies(args.policies)
    bundle = policy_bundle(entries)
    if hashlib.sha256(bundle).hexdigest() != record["root_policy_bundle_sha256"]:
        raise ValueError("The local policies do not match the kernel build")
    identity = runtime.seed_uuid(args.workspace / "UniXNU", args.seed)
    image = args.assets / "kernel.macho"
    check_kernel_installation(image, args.workspace / "UniXNU/kits/XnuPrelink", key, identity)
    with tempfile.TemporaryDirectory(prefix="split-policy-") as work:
        scratch = Path(work)
        verifier = header_verifier(args.workspace / "UniXNU/kits/VerifiedRoot", scratch)
        for name in WINDOWS:
            label = name.lower()
            root = ctx.board["root"]
            root_policies.validate(args.policies / name, root[f"{label}_image_sha256"],
                                   root[f"{label}_volume_uuid"], verifier, full=True)
        stage_policies(ctx, scratch / "headers", key, entries, verifier)
    verify_adreno(ctx.root, image)
    spec = ctx.board["payload"]
    if any(arg.split("=", 1)[0] == "data-reset" for arg in spec.get("kernel_args", [])):
        raise ValueError("Refusing a Data reset boot argument")
    # Preserve the verified executable and provide only the normal boot entry.
    for option in ("install", "panic_screen", "entry_probe_reset_delay", "text_fixups"):
        spec.pop(option, None)
    policy = ctx.work / "verified-root-policies.bin"
    policy.parent.mkdir(parents=True, exist_ok=True)
    policy.write_bytes(bundle)
    spec["root_policies"] = str(policy)
    if not os.environ.get("UNIXNU_UNIQUE_CHIP_ID"):
        raise ValueError("Set UNIXNU_UNIQUE_CHIP_ID on this local host only")
    ctx.args.kernel = str(image)
    ctx.args.data_ramdisk = str(args.seed)
    ctx.args.gpu_addon = str(args.assets / "gpuaddon.bin")
    ctx.args.owner_trust_cache = str(args.assets / "owner-trust.bundle")
    payload.begin_build(ctx)
    result = payload.build(ctx)
    report = json.loads(payload.paths(ctx)[2].read_text())
    expected_hashes = {
        "kernel.macho": record["files"]["kernel.macho"],
        "scratch-data.img": before,
        "kernel.macho.gpuaddon": record["files"]["gpuaddon.bin"],
        "kernel.macho.trustcache": record["files"]["owner-trust.bundle"],
        "kernel.macho.vroot": record["root_policy_bundle_sha256"],
        "kernel.macho.adt": report["adt_sha256"],
    }
    for filename, expected in expected_hashes.items():
        data = subprocess.check_output(["mtype", "-i", str(result), f"::/EFI/UniXNU/Payloads/{filename}"])
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f"Payload readback mismatch: {filename}")
    menu = tomllib.loads(subprocess.check_output(["mtype", "-i", str(result), "::/EFI/UniXNU/unixnu.toml"], text=True))
    if any(entry.get("id") == "install" or "data-reset" in entry.get("args", "") for entry in menu["entry"]):
        raise ValueError("The assembled boot menu exposes a Data reset")
    if sha(args.seed) != before:
        raise ValueError("The original Data seed changed during assembly")
    payload.finish_build(ctx)
    print("Payload readback matches the kernel, original seed, addon, trust bundle and policies")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--out", type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--assets", type=lambda path: Path(path).resolve(), required=True)
    sub = parser.add_subparsers(dest="step", required=True)
    sub.add_parser("build-assets")
    addon = sub.add_parser("build-addon", help="Build only the addon and trust bundle for an existing kernel")
    addon.add_argument("--kernel", type=lambda path: Path(path).resolve(), required=True)
    local = sub.add_parser("assemble")
    local.add_argument("--seed", type=lambda path: Path(path).resolve(), required=True)
    local.add_argument("--seed-zip", type=lambda path: Path(path).resolve(), required=True)
    local.add_argument("--policies", type=lambda path: Path(path).resolve(), required=True)
    args = parser.parse_args()
    os.umask(0o077)
    sys.path.insert(0, str(args.workspace / "UniXNU/scripts"))
    {"build-assets": build_assets, "build-addon": build_addon_only, "assemble": assemble}[args.step](args)


if __name__ == "__main__":
    main()
