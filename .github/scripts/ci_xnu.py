"""Stage 04: Cold-start arm64e XNU 11417.140.69 build + 2-pass USB prelink for marble."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess as sp
import sys
import tarfile
import tomllib

from ci_common import (
    DEV, ROOT, DELIVERY, SCRIPTS,
    require, sha256_file, run, install_objcopy_shim, extract_encrypted_artifact, cipher_archive, publish, compute_mac,
)

METAL = ROOT / 'ios18-port/native-metal'
BASE = METAL.parent / 'power-v62-ios18/build'
USER_A730_ZAP_SHA = '53db85e9f011370a16f2054dc8570a7bd45e806a5b7fe962217a93247b7d04b2'


def unpack_private_firmware():
    enc = Path('fw-private/marble-fw.tar.gz.enc')
    require(enc.is_file(), f'Missing private firmware archive: {enc}')
    expected_sha = os.getenv('MARBLE_FW_SHA256', '').strip()
    require(len(expected_sha) == 64, 'Missing MARBLE_FW_SHA256 secret')
    actual_sha = sha256_file(enc)
    require(actual_sha == expected_sha, f'Firmware archive SHA mismatch: {actual_sha}')

    tar_path = Path(os.environ['RUNNER_TEMP']) / 'fw-private.tar.gz'
    cipher_archive(enc, tar_path, decrypt=True)
    fw_out = Path(os.environ['RUNNER_TEMP']) / 'fw-extracted'
    fw_out.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tar_path) as tf:
        tf.extractall(fw_out, filter='data')
    tar_path.unlink(missing_ok=True)

    dest = Path('work/UniXNU/.cache/firmware/marble')
    dest.mkdir(parents=True, exist_ok=True)
    for name in ('adsp2.mbn', 'gmu_gen70000.bin', 'a730_sqe.fw', 'a730_zap.mbn'):
        src = fw_out / 'vendor-fw' / name
        require(src.is_file(), f'Missing vendor firmware file: {name}')
        shutil.copyfile(src, dest / name)
        print(f'Staged firmware {name}: {sha256_file(dest / name)} ({(dest / name).stat().st_size} bytes)', flush=True)


def import_assets():
    folders = list(Path('incoming').glob('marble-22H384-assets-*'))
    require(len(folders) == 1, f'Expected exactly one assets artifact folder, got {folders}')
    extracted = Path(os.environ['RUNNER_TEMP']) / 'assets-extracted'
    extract_encrypted_artifact(folders[0], extracted)

    profile = tomllib.loads((DEV / 'profiles/ios-18.7.11-22H384.toml').read_text())
    usb = json.loads((DEV / 'profiles/usb-xdci-22G100.json').read_text())

    ipsw_dest = BASE / 'ipsw/22H384'
    ipsw_dest.mkdir(parents=True, exist_ok=True)
    for name, digest in {
        **profile['ipsw']['sha256'],
        'kernelcache.decompressed': usb['target_kernelcache_sha256'],
    }.items():
        src = extracted / 'ipsw/22H384' / name
        require(src.is_file() and sha256_file(src) == digest, f'Asset verify failed: {name}')
        shutil.copyfile(src, ipsw_dest / name)

    usb_src = extracted / 'usb-22G100/kernelcache.decompressed'
    usb_dst = Path(usb['source'])
    usb_dst.parent.mkdir(parents=True, exist_ok=True)
    require(usb_src.is_file() and sha256_file(usb_src) == usb['kernelcache_sha256'], '22G100 USB ref mismatch')
    shutil.copyfile(usb_src, usb_dst)

    # Link outputs/UniXNU_marble/ios18_arm64e/ipsw -> BASE/ipsw
    arm_ipsw = ROOT / 'ios18_arm64e/ipsw'
    arm_ipsw.parent.mkdir(parents=True, exist_ok=True)
    if arm_ipsw.is_symlink() or arm_ipsw.exists():
        arm_ipsw.unlink()
    arm_ipsw.symlink_to((BASE / 'ipsw').resolve(), target_is_directory=True)
    print('Imported 22H384 IPSW assets and 22G100 USB reference kernelcache', flush=True)


def resolve_llvm_prefix() -> str:
    env_p = os.getenv('LLVM_PREFIX', '').strip()
    if env_p and (Path(env_p) / 'bin/llvm-objcopy').is_file():
        return env_p
    for formula in ('llvm@18', 'llvm'):
        r = sp.run(['brew', '--prefix', formula], capture_output=True, text=True)
        cand = r.stdout.strip()
        if r.returncode == 0 and cand and (Path(cand) / 'bin/llvm-objcopy').is_file():
            return cand
    raise RuntimeError('Unable to locate llvm-objcopy / llvm-nm prefix')


def patch_scripts_for_runner():
    brew_opt = sp.check_output(['brew', '--prefix'], text=True).strip() + '/opt/'
    llvm_prefix = resolve_llvm_prefix()
    for name in ('arm64e', 'native_metal_kernel', 'gpu', 'storage'):
        p = SCRIPTS / f'build_ios18_{name}.py'
        txt = p.read_text()
        txt = txt.replace('/opt/homebrew/opt/llvm', llvm_prefix)
        txt = txt.replace('/opt/homebrew/opt/', brew_opt)
        p.write_text(txt)

    # Patch build_marble_wifi.py which otherwise calls `brew --prefix llvm`
    wifi_py = SCRIPTS / 'build_marble_wifi.py'
    wtxt = wifi_py.read_text()
    old_wifi_llvm = "llvm = Path(subprocess.run(['brew', '--prefix', 'llvm'], check=True, capture_output=True, text=True).stdout.strip()) / 'bin'"
    new_wifi_llvm = f"llvm = Path({llvm_prefix!r}) / 'bin'"
    require(old_wifi_llvm in wtxt, 'Unexpected build_marble_wifi.py llvm lookup')
    wifi_py.write_text(wtxt.replace(old_wifi_llvm, new_wifi_llvm, 1))

    # Allow this marble device's verified a730_zap.mbn hash in build_ios18_gpu.py
    gpu_py = SCRIPTS / 'build_ios18_gpu.py'
    gtxt = gpu_py.read_text()
    old_check = "if sha(path) != expected:\n            raise RuntimeError(f'A725 firmware differs: {file}')"
    new_check = (
        f"allowed = {{expected}} | ({{'{USER_A730_ZAP_SHA}'}} if file == 'a730_zap.mbn' else set())\n"
        f"        if sha(path) not in allowed:\n"
        f"            raise RuntimeError(f'A725 firmware differs: {{file}} ({{sha(path)}})' )"
    )
    require(old_check in gtxt, 'Unexpected build_ios18_gpu.py hash check layout')
    gpu_py.write_text(gtxt.replace(old_check, new_check, 1))

    # Bump MAKEJOBS slightly for 4-core macos-15-intel runner
    arm_py = SCRIPTS / 'build_ios18_arm64e.py'
    atxt = arm_py.read_text()
    atxt = atxt.replace("JOBS='2'", "JOBS='4'").replace("'MAKEJOBS=-j2'", "'MAKEJOBS=-j3'")
    # Cold-start CI: the XNU bootstrap pass links before the Marble archives exist and therefore
    # fails at the link step; only its compile records are needed. Tolerate that failure exactly
    # like ios18/source/scripts/unixnu/kernel.py does, as long as the record was produced.
    old_boot = (
        "        with (out / 'kernel-bootstrap.log').open('w') as log:\n"
        "            subprocess.run(['bash', str(tree / 'scripts/build-xnu-4k-baseline.sh')],\n"
        "                           cwd=tree, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)\n"
    )
    new_boot = (
        "        with (out / 'kernel-bootstrap.log').open('w') as log:\n"
        "            bootstrap = subprocess.run(['bash', str(tree / 'scripts/build-xnu-4k-baseline.sh')],\n"
        "                                       cwd=tree, env=env, stdout=log, stderr=subprocess.STDOUT)\n"
        "        if bootstrap.returncode and not record.is_file():\n"
        "            raise subprocess.CalledProcessError(bootstrap.returncode, bootstrap.args)\n"
    )
    require(old_boot in atxt, 'Unexpected build_ios18_arm64e.py bootstrap block')
    atxt = atxt.replace(old_boot, new_boot, 1)
    # When cached compile records skip the bootstrap script, its header restore step never runs;
    # EXTERNAL_HEADERS/TrustCache and DriverKit headers are still needed by the release build.
    boot_tail = (
        "            raise subprocess.CalledProcessError(bootstrap.returncode, bootstrap.args)\n"
        "    for name, arguments in [('corecrypto', ['build-corecrypto-14.py']),\n"
    )
    boot_tail_new = (
        "            raise subprocess.CalledProcessError(bootstrap.returncode, bootstrap.args)\n"
        "    else:\n"
        "        subprocess.run([sys.executable, tree / 'scripts/prepare-xnu-source.py'],\n"
        "                       cwd=tree, env=env, check=True)\n"
        "    for name, arguments in [('corecrypto', ['build-corecrypto-14.py']),\n"
    )
    require(boot_tail in atxt, 'Unexpected build_ios18_arm64e.py bootstrap tail')
    atxt = atxt.replace(boot_tail, boot_tail_new, 1)
    arm_py.write_text(atxt)

    # Support cold-start Pass-0 when kernel.fileset.map.json does not exist yet
    usb_py = SCRIPTS / 'build_ios18_usb.py'
    utxt = usb_py.read_text()
    old_map = "core_map = json.loads((root / 'kernel.fileset.map.json').read_text())"
    new_map = (
        "map_file = root / 'kernel.fileset.map.json'\n"
        "    core_map = json.loads(map_file.read_text()) if map_file.is_file() else None"
    )
    old_alias = "aliases[name] = core_map['functions'][hex(target)]['name']"
    new_alias = (
        "if core_map is not None:\n"
        "                        aliases[name] = core_map['functions'][hex(target)]['name']\n"
        "                    else:\n"
        "                        result[name] = target"
    )
    require(old_map in utxt and old_alias in utxt, 'Unexpected build_ios18_usb.py structure')
    usb_py.write_text(utxt.replace(old_map, new_map, 1).replace(old_alias, new_alias, 1))

    # Allow Pass-0 to stop right before prelink via MARBLE_SKIP_PRELINK=1
    kpy = SCRIPTS / 'build_ios18_native_metal_kernel.py'
    ktxt = kpy.read_text()
    marker = "    subprocess.run([sys.executable, DEVICE / 'scripts/build_ios18_arm64e.py', 'prelink', '--output', out],"
    guard = (
        "    if os.getenv('MARBLE_SKIP_PRELINK') == '1':\n"
        "        print('Pass-0 complete: stopping before prelink to generate kernel.fileset.map.json', flush=True)\n"
        "        return\n"
    ) + marker
    require(marker in ktxt, 'Unexpected build_ios18_native_metal_kernel.py prelink line')
    if 'import os\n' not in ktxt:
        ktxt = 'import os\n' + ktxt
    kpy.write_text(ktxt.replace(marker, guard, 1))

    # Ath12kWifi: a moving branch ref (FreeBSD releng/15.1) can be ahead of the locked
    # commit. Fetch and check out the exact locked commit instead of failing the identity check.
    wifi_fetch = DEV / 'ios18/sources/Ath12kWifi/tools/fetch-sources.py'
    wtxt = wifi_fetch.read_text()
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
    require(old_pin in wtxt, 'Unexpected Ath12kWifi fetch-sources.py checkout logic')
    wifi_fetch.write_text(wtxt.replace(old_pin, new_pin, 1))

    # Xcode 16.4's Apple clang predates -Wno-unnecessary-virtual-specifier. Scripts pass it
    # together with -Werror, which turns the unknown option into a hard error; let the
    # compiler ignore unknown warning options instead.
    fixed = 0
    for base in (SCRIPTS, DEV / 'ios18/source/scripts'):
        for p in sorted(base.rglob('*.py')) + sorted(base.rglob('*.sh')):
            txt = p.read_text()
            orig = txt
            if p.suffix == '.py':
                # Standalone list entries need their own argv element; longer flag strings keep one string.
                txt = txt.replace("'-Wno-unnecessary-virtual-specifier'", "'__MARBLE_W_FLAG__'")
            txt = txt.replace('-Wno-unnecessary-virtual-specifier',
                              '-Wno-unknown-warning-option -Wno-unnecessary-virtual-specifier')
            if p.suffix == '.py':
                txt = txt.replace("'__MARBLE_W_FLAG__'",
                                  "'-Wno-unknown-warning-option', '-Wno-unnecessary-virtual-specifier'")
            if txt != orig:
                p.write_text(txt)
                fixed += 1
    print(f'Tolerated unknown warning options in {fixed} build scripts', flush=True)

    # Two original 22H384 functions referenced by retained kexts cannot be paired by shape:
    # Xcode 16.4 clang emits slightly different addressing than Apple's kernel compiler.
    # Bind them by reviewed identity (original bytes verified against the pinned cache).
    fixture = DEV / 'ios18/sources/XnuPrelink/fixtures/fileset-22H384-symbols.json'
    data = json.loads(fixture.read_text())
    existing = {entry.get('original') for entry in data['functions']}
    reviewed = (
        {
            'original': '0xfffffff008424510', 'original_size': 196,
            'original_sha256': '55beee127958c815085f7c0f6db8553de24102ea58bac1716738c82eaa89ffae',
            'native_symbol': '_bdevsw_isfree',
            'evidence': 'Matches native bdevsw_isfree: 0x17 slots, 0x38-byte entries, zero-template memcmp loop and csinv return; original clang used umull+add whereas Xcode 16.4 native uses umaddl, so shape matching fails. Called from retained IOStorageFamily.',
        },
        {
            'original': '0xfffffff00832e320', 'original_size': 36,
            'original_sha256': '3219effbf9a2ab2a470e6207b32217dc3115b798bda82bdd5601845e44aade1d',
            'native_symbol': '_sbuf_finish',
            'evidence': 'Nine-instruction leaf that NUL-terminates an sbuf and sets the finish flags (0xfff9ffff|0x20000), identical in behavior to native _sbuf_finish; original stores via add+strb while native uses strb [x8,x9], so shape matching fails. Called from retained sandbox kext.',
        },
    )
    added = 0
    for entry in reviewed:
        if entry['original'] in existing:
            continue
        data['functions'].append(entry)
        added += 1
    if added:
        fixture.write_text(json.dumps(data, indent=1) + '\n')
        print(f'Added {added} reviewed fileset identities to {fixture.name}', flush=True)



def cmd_prepare():
    unpack_private_firmware()
    import_assets()
    install_objcopy_shim(Path(resolve_llvm_prefix()))
    patch_scripts_for_runner()
    llvm_prefix = resolve_llvm_prefix()
    with open('toolchain.txt', 'a') as log:
        for cmd in (
            ['xcodebuild', '-version'],
            ['xcrun', '--sdk', 'iphoneos', '--show-sdk-version'],
            [f'{llvm_prefix}/bin/llvm-objcopy', '--version'],
            ['bison', '--version'],
            ['git', '-C', str(DEV), 'rev-parse', 'HEAD'],
        ):
            sp.run(cmd, stdout=log, check=True)


def prefetch_qcom_iris():
    """Pre-fetch pinned Linux v7.3.3 QcomIris files from GitHub mirror (avoids git.kernel.org CI blocks)."""
    import urllib.request
    iris_root = DEV / 'ios18/sources/QcomIris'
    lock = json.loads((iris_root / 'tools/source-lock.json').read_text())['linux']
    deps = iris_root / 'deps/linux'
    ref = lock['ref']
    for rel, expected in lock['files'].items():
        target = deps / rel
        if target.is_file() and sha256_file(target) == expected:
            continue
        url = f'https://raw.githubusercontent.com/gregkh/linux/{ref}/{rel}'
        req = urllib.request.Request(url, headers={'User-Agent': 'unixnu-fetch/1'})
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read()
        actual = hashlib.sha256(data).hexdigest()
        require(actual == expected, f'QcomIris {rel} sha mismatch: {actual}')
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        print(f'Pre-fetched QcomIris {rel} from GitHub mirror', flush=True)


def run_tee(*args, env=None):
    print('+', ' '.join(str(a) for a in args[:10]), ('...' if len(args) > 10 else ''), flush=True)
    tail = []
    proc = sp.Popen([str(a) for a in args], stdout=sp.PIPE, stderr=sp.STDOUT, text=True, errors='replace', env=env, bufsize=1)
    assert proc.stdout is not None
    for line in proc.stdout:
        sys.stdout.write(line)
        sys.stdout.flush()
        tail.append(line.rstrip('\r\n'))
        if len(tail) > 60:
            tail.pop(0)
    rc = proc.wait()
    if rc != 0:
        msg = '\n'.join(tail[-40:])
        enc = msg.replace('%', '%25').replace('\r', '').replace('\n', '%0A')
        print(f'::error title=Subprocess Output Tail (rc={rc})::{enc}', flush=True)
        logs = []
        for pattern in (
            'ios18-port/native-metal/kernel/*.log',
            'ios18-port/native-metal/kernel/*/*.log',
            'ios18-port/power-v62-ios18/build/*.log',
            'ios18-port/power-v62-ios18/build/tree/build/*/*.log',
        ):
            for lp in ROOT.glob(pattern):
                if lp.is_file() and lp.stat().st_size > 0:
                    logs.append((lp.stat().st_mtime, lp))
        logs.sort(reverse=True)
        for _, lp in logs[:2]:
            lines = [x.rstrip('\r\n') for x in lp.read_text(errors='replace').splitlines() if x.strip()]
            lmsg = '\n'.join(lines[-25:])
            lenc = lmsg.replace('%', '%25').replace('\r', '').replace('\n', '%0A')
            print(f'::error title=Log {lp.name}::{lenc}', flush=True)
        raise sp.CalledProcessError(rc, [str(a) for a in args])


def ensure_owner_header():
    """Reproduce the XNU script's generated header when cached compile records skip its bootstrap pass."""
    import uuid
    header = BASE / 'tree/build/xnu/owner-data-volume.h'
    if header.is_file():
        return
    data_mount = os.getenv('XNU_OWNER_DATA_MOUNT', '0')
    ram_block = os.getenv('XNU_NATIVE_RAM_BLOCK', '0')
    boot_manifest = os.getenv('XNU_OWNER_BOOT_MANIFEST', '0')
    text = '/* Scratch Data IOKit selection disabled. */\n'
    if (data_mount, ram_block) == ('1', '1'):
        value = str(uuid.UUID(os.environ['XNU_OWNER_DATA_VOLUME_UUID'])).upper()
        text = f'#define XNU_OWNER_DATA_VOLUME_UUID "{value}"\n'
    cache = os.getenv('XNU_OWNER_CACHE_VOLUME_UUID', '')
    cache = str(uuid.UUID(cache)).upper() if cache else '8846FE78-2910-4297-AF97-D59BB6F8FC16'
    text += f'#define XNU_OWNER_CACHE_VOLUME_UUID "{cache}"\n'
    root = os.getenv('XNU_OWNER_ROOT_VOLUME_UUID', '')
    if root:
        text += f'#define XNU_OWNER_ROOT_VOLUME_UUID "{str(uuid.UUID(root)).upper()}"\n'
    elif boot_manifest == '1':
        raise RuntimeError('The owner boot manifest needs XNU_OWNER_ROOT_VOLUME_UUID')
    app = os.getenv('XNU_OWNER_APP_VOLUME_UUID', '')
    if app:
        text += f'#define XNU_OWNER_APP_VOLUME_UUID "{str(uuid.UUID(app)).upper()}"\n'
    header.parent.mkdir(parents=True, exist_ok=True)
    header.write_text(text)
    print(f'Generated {header} for cached compile records', flush=True)


def cmd_kernel():
    sys.path[:0] = [str(SCRIPTS), str(DEV / 'ios18/source/scripts')]
    from build_ios18_arm64e import checkout, validate_prelink

    profile = tomllib.loads((DEV / 'profiles/ios-18.7.11-22H384.toml').read_text())
    usb = json.loads((DEV / 'profiles/usb-xdci-22G100.json').read_text())
    out = METAL / 'kernel'
    out.mkdir(parents=True, exist_ok=True)

    prefetch_qcom_iris()
    run(sys.executable, SCRIPTS / 'prepare_sources.py', '--output', BASE)
    for name, folder, tag, commit in (
        ('IOHIDFamily', 'IOHIDFamily', 'IOHIDFamily-2238.120.5', 'e31e90a24c27ad6cbe981650d12a1a4124065b03'),
        ('IOStorageFamily', 'IOStorageFamily-323', 'IOStorageFamily-323', '1b96f8f04b9dff4dc0277ac43625bf694e62c5aa'),
    ):
        checkout(BASE / folder, f'https://github.com/apple-oss-distributions/{name}.git', commit, tag)
    checkout(
        BASE / 'xnu',
        'https://github.com/apple-oss-distributions/xnu.git',
        profile['os']['xnu_revision'],
        'xnu-' + profile['os']['xnu_version'],
    )
    ensure_owner_header()

    core_map_path = ROOT / 'ios18_arm64e/kernel.fileset.map.json'
    kc_22h384 = BASE / 'ipsw/22H384/kernelcache.decompressed'

    # Pass 0: cold-start compile kernel.native.macho and match against 22H384 to generate kernel.fileset.map.json
    if not core_map_path.is_file():
        print('=== Pass 0: Cold-start XNU compile to generate kernel.fileset.map.json ===', flush=True)
        env0 = dict(os.environ, MARBLE_SKIP_PRELINK='1')
        run_tee(sys.executable, SCRIPTS / 'build_ios18_native_metal_kernel.py', '--output', out, env=env0)
        native = out / 'kernel.native.macho'
        require(native.is_file(), 'Pass 0 did not produce kernel.native.macho')
        sys.path.insert(0, str(DEV / 'ios18/sources/XnuPrelink'))
        from fileset_match import match_images
        print('=== Running fileset_match.match_images(22H384, kernel.native.macho) ===', flush=True)
        pairing = match_images(kc_22h384.read_bytes(), native.read_bytes())
        require(pairing.get('functions'), 'Pass 0 fileset_match produced empty function map')
        core_map_path.parent.mkdir(parents=True, exist_ok=True)
        core_map_path.write_text(json.dumps(pairing, indent=1) + '\n')
        print(f'Generated {core_map_path}: {len(pairing["functions"])} matched functions', flush=True)

    # Pass 1: rebuild MarbleUsb bindings with real IOService aliases, incremental relink, and full USB prelink
    print('=== Pass 1: Final 8-core Apple USB relink & MH_FILESET prelink ===', flush=True)
    env1 = {k: v for k, v in os.environ.items() if k != 'MARBLE_SKIP_PRELINK'}
    try:
        run_tee(sys.executable, SCRIPTS / 'build_ios18_native_metal_kernel.py', '--output', out, env=env1)
    except sp.CalledProcessError:
        report = out / 'kernel.fileset.json'
        if report.is_file():
            try:
                data = json.loads(report.read_text())
                detail_obj = {
                    'mapping_complete': data.get('mapping_complete'),
                    'missing': data.get('missing'),
                    'stubbed': data.get('stubbed'),
                }
                try:
                    sys.path.insert(0, str(DEV / 'ios18/sources/XnuPrelink'))
                    from kc_image import Image
                    cache_symbols = Image(kc_22h384.read_bytes()).symbols()
                    by_address = {address: sorted(list(names)) for address, names in cache_symbols.items()}
                    detail_obj['missing_symbols'] = {
                        owner: {target: by_address.get(int(target, 16), []) for target in targets}
                        for owner, targets in (data.get('missing') or {}).items()
                    }
                except Exception as exc:
                    detail_obj['missing_symbols_error'] = repr(exc)
                detail = json.dumps(detail_obj, indent=1)[:12000]
            except Exception as exc:
                detail = f'unreadable fileset report: {exc!r}'
            enc = detail.replace('%', '%25').replace('\r', '').replace('\n', '%0A')
            print(f'::error title=Fileset Missing::{enc}', flush=True)
        raise
    validate_prelink(out)

    fileset = out / 'kernel.fileset.macho'
    with fileset.open('rb') as f:
        magic, cpu, sub, kind = struct.unpack('<4I', f.read(16))
    require((magic, cpu, sub & 0xffffff, kind) == (0xfeedfacf, 0x100000c, 2, 12),
            f'Expected arm64e MH_FILESET, got {(hex(magic), hex(cpu), hex(sub), kind)}')

    if DELIVERY.exists():
        shutil.rmtree(DELIVERY)
    DELIVERY.mkdir(parents=True)
    for name in (
        'kernel.fileset.macho',
        'kernel.native.macho',
        'kernel.fileset.json',
        'kernel.layout.json',
        'kernel-manifest.json',
        'kernel.fileset.map.json',
        'kernel.usb-base.map.json',
    ):
        src = out / name
        if src.is_file():
            shutil.copyfile(src, DELIVERY / name)
    shutil.copyfile(core_map_path, DELIVERY / 'core-22H384.fileset.map.json')
    shutil.copyfile(BASE / 'xnu-patches.list', DELIVERY / 'xnu-patches.list')
    shutil.copyfile('toolchain.txt', DELIVERY / 'toolchain.txt')

    summary = [
        f'# Marble 22H384 XNU Kernel | run {os.getenv("GITHUB_RUN_ID", "local")}',
        f'- kernel.fileset.macho: {fileset.stat().st_size} bytes ({sha256_file(fileset)[:16]}...)',
        f'- kernel.native.macho: {(out / "kernel.native.macho").stat().st_size} bytes',
    ]
    (DELIVERY / 'REPORT.md').write_text('\n'.join(summary) + '\n')
    files = sorted(p for p in DELIVERY.rglob('*') if p.is_file())
    (DELIVERY / 'SHA256SUMS').write_text(
        ''.join(f'{sha256_file(p)}  {p.relative_to(DELIVERY).as_posix()}\n' for p in files)
    )
    run('shasum', '-a', '256', '-c', 'SHA256SUMS', cwd=DELIVERY)



def cmd_diag():
    """Encrypt the built kernel and pairing reports for offline analysis."""
    out = METAL / 'kernel'
    stage = Path('diag-deliver')
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir()
    for name in ('kernel.native.macho', 'kernel.fileset.macho', 'kernel.fileset.json',
                 'kernel.fileset.map.json', 'kernel.usb-base.map.json', 'kernel.layout.json',
                 'kernel-manifest.json'):
        src = out / name
        if src.is_file():
            shutil.copyfile(src, stage / name)
    (stage / 'FILES.txt').write_text('\n'.join(sorted(p.name for p in stage.iterdir())) + '\n')
    outdir = Path('upload-diag')
    if outdir.exists():
        shutil.rmtree(outdir)
    outdir.mkdir()
    enc = outdir / 'diag.tar.gz.enc'
    cipher_archive(stage, enc, decrypt=False)
    password = os.getenv('ARTIFACT_PASSPHRASE', '')
    require(password, 'Missing ARTIFACT_PASSPHRASE')
    (outdir / 'HMAC-SHA256').write_text(compute_mac(enc, password) + '\n')
    (outdir / 'ENCRYPTED.sha256').write_text(f'{sha256_file(enc)}  {enc.name}\n')
    print(f'Published encrypted diagnostics: {enc.stat().st_size} bytes', flush=True)


if __name__ == '__main__':
    mode = sys.argv[1]
    try:
        {'prepare': cmd_prepare, 'kernel': cmd_kernel, 'publish': publish, 'diag': cmd_diag}[mode]()
    except Exception as exc:
        import traceback
        print(traceback.format_exc(), flush=True)
        print(f'::error::{type(exc).__name__}: {str(exc).replace(chr(10), " ")}', flush=True)
        sys.exit(1)
