"""Stage 05: NativeMetal (Adreno 725 GPU), userspace runtimes, MarbleBoot EFI, and final boot image."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess as sp
import sys
import tarfile
import tomllib
import urllib.request

from ci_common import (
    DEV, ROOT, DELIVERY, SCRIPTS,
    require, sha256_file, run, install_objcopy_shim, extract_encrypted_artifact, cipher_archive, publish,
)

METAL = ROOT / 'ios18-port/native-metal'
KERNEL_DIR = METAL / 'kernel'
USERSPACE_DIR = METAL / 'userspace'
MESA_SRC = METAL / 'mesa-85fda3b3'
MESA_BLD = METAL / 'mesa-native-ios18'
MESA_COMMIT = '85fda3b36405bcaea8bffc64aa4f2651dc90770d'
UNIQUE_CHIP_ID = '0x0001ee35c5190001'


def run_tee(*args):
    """Run a build subprocess, stream its output, and surface the tail as an error annotation."""
    print('+', ' '.join(str(a) for a in args[:10]), ('...' if len(args) > 10 else ''), flush=True)
    tail = []
    proc = sp.Popen([str(a) for a in args], stdout=sp.PIPE, stderr=sp.STDOUT, text=True,
                    errors='replace', bufsize=1)
    assert proc.stdout is not None
    for line in proc.stdout:
        sys.stdout.write(line)
        sys.stdout.flush()
        tail.append(line.rstrip('\r\n'))
        if len(tail) > 80:
            tail.pop(0)
    rc = proc.wait()
    if rc != 0:
        msg = '\n'.join(tail[-40:])
        enc = msg.replace('%', '%25').replace('\r', '').replace('\n', '%0A')
        print(f'::error title=Stage05 Subprocess Tail (rc={rc})::{enc}', flush=True)
        logs = sorted(ROOT.rglob('*.log'), key=lambda p: p.stat().st_mtime, reverse=True) if ROOT.exists() else []
        for lp in logs[:2]:
            lines = [x.rstrip('\r\n') for x in lp.read_text(errors='replace').splitlines() if x.strip()]
            if not lines:
                continue
            lmsg = '\n'.join(lines[-30:])
            lenc = lmsg.replace('%', '%25').replace('\r', '').replace('\n', '%0A')
            print(f'::error title=Stage05 Log {lp.name}::{lenc}', flush=True)
        raise sp.CalledProcessError(rc, [str(a) for a in args])


def resolve_llvm_lld_prefixes():
    llvm_p = os.getenv('LLVM_PREFIX', '').strip() or sp.check_output(['brew', '--prefix', 'llvm'], text=True).strip()
    lld_p = os.getenv('LLD_PREFIX', '').strip() or llvm_p
    return Path(llvm_p), Path(lld_p)


def setup_firmware_tools():
    """Prepare firmware/tree, EDK2 BaseTools on macOS, tools/marble-build/bin, and Stage 02 SILICIUM_UEFI.fd."""
    sys.path[:0] = [str(SCRIPTS), str(DEV / 'ios18/source/scripts')]
    from prepare_firmware import prepare as prepare_firmware

    llvm_prefix, lld_prefix = resolve_llvm_lld_prefixes()
    llvm_bin = llvm_prefix / 'bin'
    lld_bin = lld_prefix / 'bin'
    tools_bin = Path('tools/marble-build/bin').resolve()
    tools_bin.mkdir(parents=True, exist_ok=True)
    for name, src_dir in (
        ('clang', llvm_bin),
        ('clang++', llvm_bin),
        ('llvm-lib', llvm_bin),
        ('llvm-rc', llvm_bin),
        ('llvm-objcopy', llvm_bin),
        ('llvm-ar', llvm_bin),
        ('lld-link', lld_bin),
        ('ld.lld', lld_bin),
    ):
        src = src_dir / name
        if not src.is_file():
            src = llvm_bin / name
        require(src.is_file(), f'Missing LLVM/LLD tool: {name}')
        dst = tools_bin / name
        if dst.is_symlink() or dst.exists():
            dst.unlink()
        dst.symlink_to(src)

    # Also ensure tools/marble-build/venv exists as a dummy dir for prepare_firmware()
    (Path('tools/marble-build/venv').resolve()).mkdir(parents=True, exist_ok=True)

    platform = prepare_firmware()
    tree = ROOT / 'firmware/tree'

    # Place Stage 02 prebuilt SILICIUM_UEFI.fd
    fd_src = Path('incoming-uefi/SILICIUM_UEFI.fd')
    require(fd_src.is_file() and fd_src.stat().st_size == 3145728, 'Missing or invalid SILICIUM_UEFI.fd')
    fd_dst = tree / 'Build/marblePkg/RELEASE_CLANGPDB/FV/SILICIUM_UEFI.fd'
    fd_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(fd_src, fd_dst)

    # Compile EDK2 BaseTools C binaries on macOS (GenFw, GenFfs, GenFv, etc.)
    basetools_c = tree / 'Mu_Basecore/BaseTools/Source/C'
    if not (basetools_c / 'bin/GenFw').is_file():
        print('=== Compiling EDK2 BaseTools/Source/C on macOS ===', flush=True)
        run_tee('make', '-C', basetools_c, '-j4')
    require((basetools_c / 'bin/GenFw').is_file(), 'EDK2 BaseTools GenFw build failed')
    print(f'UEFI platform ready: {platform}', flush=True)


def unpack_inputs():
    # 1. Stage 01 Mesa archives + shallow Mesa source checkout with IR3 patch
    mesa_in = Path('incoming-mesa')
    require((mesa_in / 'SHA256SUMS').is_file(), 'Missing Mesa artifact SHA256SUMS')
    MESA_BLD.mkdir(parents=True, exist_ok=True)
    for line in (mesa_in / 'SHA256SUMS').read_text().splitlines():
        h, rel = line.split('  ', 1)
        src = mesa_in / rel
        dst = MESA_BLD / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        require(sha256_file(dst) == h, f'Mesa file mismatch: {rel}')

    if not MESA_SRC.is_dir():
        MESA_SRC.mkdir(parents=True, exist_ok=True)
        run('git', 'init', '-q', MESA_SRC)
        run('git', '-C', MESA_SRC, 'fetch', '--depth=1',
            'https://gitlab.freedesktop.org/mesa/mesa.git', MESA_COMMIT)
        run('git', '-C', MESA_SRC, 'checkout', '-q', '--detach', MESA_COMMIT)
        run('git', '-C', MESA_SRC, 'apply', DEV / 'patches/mesa/native-metal-ios18.patch')

    # 2. Stage 03 encrypted assets
    asset_dirs = list(Path('incoming-assets').glob('marble-22H384-assets-*'))
    require(len(asset_dirs) == 1, f'Expected one assets artifact dir, got {asset_dirs}')
    assets_dir = Path('work-assets').resolve()
    extract_encrypted_artifact(asset_dirs[0], assets_dir)

    os_root_parent = assets_dir / 'os-root'
    os_root_parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(assets_dir / 'N841OS-min.tar.gz') as tf:
        tf.extractall(os_root_parent, filter='data')
    os_root = os_root_parent / 'N841OS'
    require((os_root / 'usr/sbin/BlueTool').is_file(), 'Extracted N841OS missing BlueTool')

    # 3. Stage 04 encrypted XNU kernel
    xnu_dirs = list(Path('incoming-xnu').glob('marble-22H384-xnu-*'))
    require(len(xnu_dirs) == 1, f'Expected one XNU artifact dir, got {xnu_dirs}')
    KERNEL_DIR.mkdir(parents=True, exist_ok=True)
    extract_encrypted_artifact(xnu_dirs[0], KERNEL_DIR)
    require((KERNEL_DIR / 'kernel.fileset.macho').is_file(), 'Missing kernel.fileset.macho')

    # Copy IPSW 22H384 components under KERNEL_DIR/ipsw/22H384
    ipsw_dst = KERNEL_DIR / 'ipsw/22H384'
    ipsw_dst.mkdir(parents=True, exist_ok=True)
    for p in (assets_dir / 'ipsw/22H384').iterdir():
        if p.is_file():
            shutil.copyfile(p, ipsw_dst / p.name)

    # 4. Private firmware repo (adsp2.mbn, vpu20_4v.mbn, 112 BT firmware files)
    enc_fw = Path('fw-private/marble-fw.tar.gz.enc')
    expected_sha = os.getenv('MARBLE_FW_SHA256', '').strip()
    require(enc_fw.is_file() and sha256_file(enc_fw) == expected_sha, 'Private firmware SHA mismatch')
    fw_tar = Path(os.environ['RUNNER_TEMP']) / 'fw-private.tar.gz'
    cipher_archive(enc_fw, fw_tar, decrypt=True)
    fw_dir = assets_dir / 'fw'
    fw_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fw_tar) as tf:
        tf.extractall(fw_dir, filter='data')
    fw_tar.unlink(missing_ok=True)

    adsp_dst = Path('work/UniXNU/.cache/firmware/marble/adsp2.mbn')
    adsp_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(fw_dir / 'vendor-fw/adsp2.mbn', adsp_dst)

    vfw_dir = METAL / 'video-firmware'
    vfw_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(fw_dir / 'vendor-fw/vpu20_4v.mbn', vfw_dir / 'vpu20_4v.mbn')

    # 5. Download public WCN6855 Wi-Fi firmware from profiles/wifi-wcn6855-hw21.json
    wifi_fw_dir = assets_dir / 'wifi-fw'
    wifi_fw_dir.mkdir(parents=True, exist_ok=True)
    wifi_prof = json.loads((DEV / 'profiles/wifi-wcn6855-hw21.json').read_text())
    for entry in wifi_prof['files']:
        raw_url = entry['url'].replace('https://github.com/', 'https://raw.githubusercontent.com/').replace('/blob/', '/')
        dst = wifi_fw_dir / entry['name']
        req = urllib.request.Request(raw_url, headers={'User-Agent': 'curl/8.0'})
        with urllib.request.urlopen(req, timeout=60) as r:
            dst.write_bytes(r.read())
        require(sha256_file(dst) == entry['sha256'], f'Wi-Fi firmware SHA mismatch: {entry["name"]}')

    # Filter BT firmware dir to exact manifest keys (pack_ios18_ufs requires exact filename set)
    bt_manifest = json.loads((DEV / 'firmware/bluetooth/manifest.json').read_text())['files']
    bt_fw_dir = assets_dir / 'bt-fw-exact'
    bt_fw_dir.mkdir(parents=True, exist_ok=True)
    for name, info in bt_manifest.items():
        src = fw_dir / 'bt-fw' / name
        dst = bt_fw_dir / name
        require(src.is_file() and sha256_file(src) == info['sha256'], f'BT fw mismatch: {name}')
        shutil.copyfile(src, dst)

    return assets_dir, os_root, wifi_fw_dir, bt_fw_dir, vfw_dir


def build_cold_start_resources_addon(assets_dir: Path, os_root: Path):
    """Create initial NGPUADD2 inputs/resources.gpuaddon from N841OS + Xcode SDK."""
    sys.path[:0] = [str(SCRIPTS)]
    from prepare_phone_resources import pack_addon

    qc_metallib = os_root / 'System/Library/Frameworks/QuartzCore.framework/default.metallib'
    ci_header = assets_dir / 'CIKernelMetalLib.h'
    require(ci_header.is_file(), 'Missing CIKernelMetalLib.h')

    base_addon = assets_dir / 'base-minimal.gpuaddon'
    entries = {
        'addons/NativeAdrenoMetal.bundle/CIKernelMetalLib.h': (0o644, ci_header.read_bytes()),
        'addons/NativeAdrenoMetal.publish': (0o644, b'1\n'),
    }
    if qc_metallib.is_file():
        entries['addons/NativeAdrenoMetal.bundle/QuartzCore.metallib'] = (0o644, qc_metallib.read_bytes())
    pack_addon(entries, base_addon)

    res_addon = METAL / 'inputs/resources.gpuaddon'
    res_addon.parent.mkdir(parents=True, exist_ok=True)
    cc_plist = os_root / 'System/Library/PrivateFrameworks/ControlCenterUI.framework/DefaultModuleSettings~iphone.plist'
    if cc_plist.is_file():
        run(
            sys.executable, SCRIPTS / 'prepare_phone_resources.py',
            '--ios-root', os_root,
            '--addon', base_addon,
            '--output', res_addon,
        )
    else:
        print('iOS 18 native phone OS already has phone layouts; using base-minimal.gpuaddon directly', flush=True)
        shutil.copyfile(base_addon, res_addon)

    # The iOS 18 kernel mounts /Library/Wallpaper and /System/Library/EventTimingProfiles as NGPUADD2
    # unions and requires the owner's phone-resolution iOS_17 wallpaper and D84 profiles (MarbleMetal.c).
    from prepare_ios18_wallpaper import prepare_wallpaper
    profile = tomllib.loads((DEV / 'profiles/ios-18.7.11-22H384.toml').read_text())
    wallpaper = prepare_wallpaper(res_addon, os_root, profile['ui_identity'], METAL / 'inputs/wallpaper-cache')
    require(wallpaper['native_variants'] >= 1, 'No phone-resolution wallpaper variants were prepared')
    print('Prepared iOS 18 wallpaper resources: ' + json.dumps(
        {key: wallpaper[key] for key in ('screen', 'product', 'collections', 'native_variants',
                                         'converted_layers', 'files', 'resource_bytes')}, default=str), flush=True)
    print(f'Built cold-start {res_addon}: {res_addon.stat().st_size} bytes', flush=True)


def generate_boot_templates(os_root: Path):
    """Build KERNEL_DIR/boot/stage/EFI/UniXNU/Payloads/{kernel.macho.adt, kernel.macho.trustcache}."""
    sys.path[:0] = [str(SCRIPTS), str(DEV / 'ios18/source/scripts')]
    from build_ios18_arm64e import PROFILE, read_adt, write_adt
    from unixnu.ipsw import im4p_payload

    profile = tomllib.loads(PROFILE.read_text())
    board = tomllib.loads((DEV / 'board.toml').read_text())
    cache = KERNEL_DIR / 'ipsw/22H384'
    boot = KERNEL_DIR / 'boot'
    payloads = boot / 'stage/EFI/UniXNU/Payloads'
    payloads.mkdir(parents=True, exist_ok=True)

    # 1. TrustCache bundle (IPSW StaticTrustCache + SystemOS TrustCache + NativeMetal owner.trustcache)
    caches = [cache / name for name in profile['ipsw']['sha256'] if name.endswith('.trustcache')]
    owner_tc = USERSPACE_DIR / 'owner.trustcache'
    require(owner_tc.is_file(), 'Missing NativeMetal owner.trustcache')
    trust = boot / 'ios18.trustcache'
    run(sys.executable, DEV / 'ios18/source/scripts/bundle-ipsw-trust.py', trust, *caches, owner_tc)
    shutil.copyfile(trust, payloads / 'kernel.macho.trustcache')

    # 2. Apple DeviceTree merged with marble ADT
    dtree_im4p = next(cache / name for name in profile['ipsw']['sha256'] if name.startswith('DeviceTree.'))
    original = im4p_payload(dtree_im4p.read_bytes())
    if original.startswith((b'bvx2', b'bvxn', b'bvx-')):
        packed, decoded = boot / 'apple-device-tree.lzfse', boot / 'apple-device-tree.adt'
        packed.write_bytes(original)
        run('/usr/bin/compression_tool', '-decode', '-a', 'lzfse', '-i', packed, '-o', decoded)
        original = decoded.read_bytes()
    apple, end = read_adt(original)
    require(end == len(original) and apple[0]['model'].rstrip(b'\0').decode() == profile['ipsw']['product'],
            'Unexpected Apple DeviceTree product')

    adt = payloads / 'kernel.macho.adt'
    run(
        sys.executable, SCRIPTS / 'make-marble-adt.py',
        '--output', adt,
        '--dram-size', board['payload']['dram_size'],
        '--owned-memory-size', profile['payload']['owned_memory_size'],
        '--root-match-volume-uuid', profile['payload']['root_volume_uuid'],
        '--cpu-regs', '0',
        '--unique-chip-id', UNIQUE_CHIP_ID,
        '--chip-id', f"{profile['ipsw']['chip_id']:x}",
        '--iphone-identity', '--trust-cache', '--gpu-addon',
    )
    tree, _ = read_adt(adt.read_bytes())
    tree[0]['model'], tree[0]['target-type'] = apple[0]['model'], apple[0]['target-type']
    original_product = next(node[0] for node in apple[1] if node[0].get('name') == b'product\0')
    product = next(node[0] for node in tree[1] if node[0].get('name') == b'product\0')
    for key in (
        'product-name', 'product-description', 'artwork-device-idiom', 'artwork-device-subtype',
        'artwork-scale-factor', 'artwork-display-gamut', 'compatible-device-fallback', 'thin-bezel',
    ):
        if key in original_product:
            product[key] = original_product[key]
    product['compatible-device-fallback'] = apple[0]['model']
    chosen = next(node[0] for node in tree[1] if node[0].get('name') == b'chosen\0')
    chosen['display-scale'] = product['artwork-scale-factor']
    adt.write_bytes(write_adt(tree))
    arguments = ' '.join(profile['payload']['kernel_args'])
    (payloads.parent / 'unixnu.toml').write_text(
        'version = 1\n[boot]\ntimeout = 0\ndefault = "marble"\n[kits]\nautoload = false\n'
        '[[driver]]\npath = "Payloads/DarwinBoot.efi"\n[[entry]]\nid = "marble"\n'
        f'title = "UniXNU"\ntype = "xnu"\npath = "Payloads/kernel.macho"\nargs = "{arguments}"\n')
    print(f'Generated cold-start ADT ({adt.stat().st_size} bytes) and trustcache ({trust.stat().st_size} bytes)', flush=True)



def patch_native_metal_source():
    """Older iOS SDKs lack the Metal sparse-tier enums referenced by the pinned NativeMetal source."""
    nm = Path('work/upstream/NativeMetal/objc/NativeAdrenoMetalV2/NativeAdrenoMetalV2.mm')
    if not nm.is_file():
        return
    text = nm.read_text()
    changed = False
    for line in (
        '- (MTLBufferSparseTier)sparseBufferTier { return MTLBufferSparseTierNone; }',
        '- (MTLTextureSparseTier)sparseTextureTier { return MTLTextureSparseTierNone; }',
    ):
        if line in text:
            text = text.replace(line, f'#if __IPHONE_OS_VERSION_MAX_ALLOWED >= 260000\n{line}\n#endif', 1)
            changed = True
    if changed:
        nm.write_text(text)
        print('Guarded Metal sparse-tier methods for the iOS 18 SDK', flush=True)



def prepare_ath12k_sources():
    """Fetch the pinned Ath12kWifi Linux/FreeBSD/supplicant sources into the device repo."""
    root = DEV / 'ios18/sources/Ath12kWifi'
    fetch = root / 'tools/fetch-sources.py'
    txt = fetch.read_text()
    old_pin = (
        "    revision = git(directory, \"rev-parse\", \"HEAD\")\n"
        "    if revision != source[\"commit\"]:\n"
        "        raise SystemExit(f\"{name}: expected {source['commit']}, found {revision}; "
        "preserve the existing checkout and select the locked source\")\n"
    )
    new_pin = (
        "    revision = git(directory, \"rev-parse\", \"HEAD\")\n"
        "    if revision != source[\"commit\"]:\n"
        "        subprocess.run([\"git\", \"-C\", str(directory), \"fetch\", \"--depth\", \"1\", "
        "\"origin\", source[\"commit\"]], check=True)\n"
        "        subprocess.run([\"git\", \"-C\", str(directory), \"checkout\", \"--quiet\", \"--detach\", "
        "\"FETCH_HEAD\"], check=True)\n"
        "        revision = git(directory, \"rev-parse\", \"HEAD\")\n"
        "    if revision != source[\"commit\"]:\n"
        "        raise SystemExit(f\"{name}: expected {source['commit']}, found {revision}; "
        "preserve the existing checkout and select the locked source\")\n"
    )
    if old_pin in txt and 'FETCH_HEAD' not in txt:
        fetch.write_text(txt.replace(old_pin, new_pin, 1))
        print('Patched Ath12kWifi fetch-sources.py to pin locked commits', flush=True)
    run_tee('bash', root / 'tools/fetch-sources.sh')
    supp = root / 'tools/build-supplicant.py'
    st = supp.read_text()
    old_c = 'compiler = shutil.which("clang")\n'
    new_c = ('compiler = (subprocess.check_output(\n'
             '    ["xcrun", "--sdk", "iphoneos", "--find", "clang"], text=True).strip()\n'
             '    if args.target == "ios" else shutil.which("clang"))\n')
    if old_c in st and '--find", "clang"' not in st:
        supp.write_text(st.replace(old_c, new_c, 1))
        print('Patched build-supplicant.py to use Apple clang for iOS', flush=True)


def cmd_build_and_pack():
    # Patch LLVM path in build_ios18_native_metal.py
    llvm_prefix, _ = resolve_llvm_lld_prefixes()
    llvm_prefix = install_objcopy_shim(llvm_prefix)
    llvm_opt = str(llvm_prefix)
    nm_py = SCRIPTS / 'build_ios18_native_metal.py'
    nm_py.write_text(nm_py.read_text().replace('/opt/homebrew/opt/llvm', llvm_opt))

    setup_firmware_tools()
    assets_dir, os_root, wifi_fw_dir, bt_fw_dir, vfw_dir = unpack_inputs()

    # 1. Build cold-start resources.gpuaddon & compile NativeMetal (Adreno 725 GPU + MarblePhoneUI.dylib)
    build_cold_start_resources_addon(assets_dir, os_root)
    print('=== Building NativeMetal (Rust 1.98.0 + Mesa arm64e + MarblePhoneUI.dylib) ===', flush=True)
    patch_native_metal_source()
    run_tee(sys.executable, SCRIPTS / 'build_ios18_native_metal.py', '--no-seed-pack', '--output', USERSPACE_DIR)

    # Symlink KERNEL_DIR/gpu -> ../userspace
    kgpu = KERNEL_DIR / 'gpu'
    if kgpu.is_symlink() or kgpu.exists():
        kgpu.unlink()
    kgpu.symlink_to('../userspace')

    # 2. Generate cold-start ADT & TrustCache templates under KERNEL_DIR/boot
    generate_boot_templates(os_root)

    # 3. Build Wi-Fi userspace & Haptics HAL
    wifi_rt = METAL / 'wifi-runtime'
    hal_rt = METAL / 'hal-runtime'
    bt_rt = METAL / 'bt-runtime'
    print('=== Building Wi-Fi userspace (unixnu-wpa_supplicant) ===', flush=True)
    prepare_ath12k_sources()
    run_tee(sys.executable, SCRIPTS / 'build_marble_wifi_userspace.py',
        '--component', DEV / 'ios18/sources/Ath12kWifi',
        '--os-root', os_root,
        '--output', wifi_rt)

    print('=== Building Haptics/Audio HAL (MarbleHaptics.driver) ===', flush=True)
    run_tee(sys.executable, SCRIPTS / 'build_marble_haptics.py',
        '--os-root', os_root,
        '--output', hal_rt,
        '--virtual-actuator', '--route-snapshots', '--speaker-transport', 'builtin')

    # 4. Prepare storage_images.json from Stage 03 volumes.json (OS + SystemOS)
    vols = json.loads((assets_dir / 'volumes.json').read_text())
    seed_dir = assets_dir / 'data-seed'
    seed_dbr = seed_dir / 'data.dbr'
    storage_profile = next(seed_dir.glob('marble-storage-22H384-*.json'))
    images_in = assets_dir / 'storage_images_in.json'
    images_in.write_text(json.dumps([
        {
            'name': 'OS',
            'source': 'local',
            'format': 'raw',
            'raw_bytes': vols['OS']['raw_bytes'],
            'sha256': vols['OS']['raw_sha256'],
        },
        {
            'name': 'SystemOS',
            'source': 'local',
            'format': 'raw',
            'raw_bytes': vols['Cryptex1,SystemOS']['raw_bytes'],
            'sha256': vols['Cryptex1,SystemOS']['raw_sha256'],
        },
    ], indent=2) + '\n')

    # 5. Pack Pass 1 (cold start: Wi-Fi + Haptics + WCN6855 + BT fw + Video fw + NativeMetal + MarbleBoot EFI)
    stage1 = METAL / 'pack-stage1'
    uefi_work = METAL / 'uefi-apps'
    print('=== Packing Stage 1 temporary boot image ===', flush=True)
    run_tee(
        sys.executable, SCRIPTS / 'pack_ios18_ufs.py',
        '--temporary',
        '--root', KERNEL_DIR,
        '--assets', stage1,
        '--images', images_in,
        '--data-seed', seed_dbr,
        '--storage-profile', storage_profile,
        '--build-firmware', uefi_work,
        '--kernel', KERNEL_DIR / 'kernel.fileset.macho',
        '--gpu-addon', USERSPACE_DIR / 'metal.gpuaddon',
        '--wifi-runtime', wifi_rt,
        '--wifi-firmware', wifi_fw_dir,
        '--haptics-runtime', hal_rt,
        '--bluetooth-firmware', bt_fw_dir,
        '--video-firmware', vfw_dir,
        '--usb-owner', 'kernel',
        '--skip-setup',
    )

    # 6. Build Bluetooth userspace on top of Stage 1's merged gpuaddon (preserving Wi-Fi launchd jobs)
    stage1_addon = stage1 / 'stage/EFI/UniXNU/Payloads/kernel.macho.gpuaddon'
    print('=== Building Bluetooth userspace (BlueTool + bluetoothd + launchd cache) ===', flush=True)
    run_tee(
        sys.executable, SCRIPTS / 'build_marble_bluetooth_userspace.py',
        '--os-root', os_root,
        '--output', bt_rt,
        '--baseline-addon', stage1_addon,
        '--coherent-advertising', '--advertising-instances', '5',
    )

    # 7. Pack Pass 2 (final temporary boot image adding Bluetooth userspace, reusing built EFI binaries)
    stage2 = METAL / 'pack-final'
    efi_bins = uefi_work / 'Build/MarbleBoot/RELEASE_CLANGPDB/AARCH64'
    print('=== Packing Final temporary boot image (8-core Apple USB + GPU + Wi-Fi + BT + Audio + VPU) ===', flush=True)
    run_tee(
        sys.executable, SCRIPTS / 'pack_ios18_ufs.py',
        '--temporary',
        '--root', KERNEL_DIR,
        '--assets', stage2,
        '--images', stage1 / 'storage_images.json',
        '--baseline', stage1,
        '--storage-profile', storage_profile,
        '--firmware-binaries', efi_bins,
        '--bluetooth-runtime', bt_rt,
        '--usb-owner', 'kernel',
        '--skip-setup',
    )

    shutil.copyfile(stage2 / 'stage/EFI/UniXNU/Payloads/kernel.macho.gpuaddon', stage2 / 'runtime.gpuaddon')

    # 8. Run offline package consistency check!
    sys.path[:0] = [str(SCRIPTS)]
    from marble_package import verify as verify_pkg
    report = json.loads((stage2 / 'temporary-boot.json').read_text())
    shutil.copyfile(KERNEL_DIR / 'kernel.fileset.macho', stage2 / 'kernel.macho')
    verify_pkg(stage2, 'marble_temporary_boot.img', report)
    print('=== Offline marble_package.verify PASSED! ===', flush=True)

    # 9. Stage final encrypted delivery bundle
    if DELIVERY.exists():
        shutil.rmtree(DELIVERY)
    DELIVERY.mkdir(parents=True)
    for name in (
        'marble_temporary_boot.img',
        'root_manifest.bin',
        'storage_images.json',
        'KernelSeed.bin',
        'temporary-boot.json',
    ):
        src = stage2 / name
        require(src.is_file(), f'Missing final output: {name}')
        shutil.copyfile(src, DELIVERY / name)
    shutil.copytree(seed_dir, DELIVERY / 'data-seed')
    shutil.copyfile(assets_dir / 'volumes.json', DELIVERY / 'volumes.json')
    shutil.copyfile(USERSPACE_DIR / 'userspace.json', DELIVERY / 'userspace.json')

    boot_img = DELIVERY / 'marble_temporary_boot.img'
    summary = [
        f'# Marble iOS 18.7.11 (22H384) Boot Package | run {os.getenv("GITHUB_RUN_ID", "local")}',
        f'- marble_temporary_boot.img: {boot_img.stat().st_size} bytes ({sha256_file(boot_img)[:16]}...)',
        f'- NativeMetal GPU: Adreno 725 (arm64e, zero Vulkan)',
        f'- USB owner: kernel (8 CPUs)',
        f'- Data profile: {storage_profile.name}',
    ]
    (DELIVERY / 'REPORT.md').write_text('\n'.join(summary) + '\n')
    files = sorted(p for p in DELIVERY.rglob('*') if p.is_file())
    (DELIVERY / 'SHA256SUMS').write_text(
        ''.join(f'{sha256_file(p)}  {p.relative_to(DELIVERY).as_posix()}\n' for p in files)
    )
    run('shasum', '-a', '256', '-c', 'SHA256SUMS', cwd=DELIVERY)


if __name__ == '__main__':
    mode = sys.argv[1]
    try:
        {'pack': cmd_build_and_pack, 'publish': publish}[mode]()
    except Exception as exc:
        import traceback
        print(traceback.format_exc(), flush=True)
        print(f'::error::{type(exc).__name__}: {str(exc).replace(chr(10), " ")}', flush=True)
        sys.exit(1)
