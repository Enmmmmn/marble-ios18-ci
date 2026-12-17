"""Encrypted CI helper for marble iOS 18.7.11 (22H384) cold-start builds."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import struct
import subprocess as sp
import sys
import tarfile
import tempfile
import tomllib
import zipfile

DEV = Path('work/UniXNU-marble').resolve()
SCRIPTS = DEV / 'scripts'
ROOT = Path('outputs/UniXNU_marble').resolve()
DELIVERY = Path('deliver')

USB_22G100_URL = (
    'https://updates.cdn-apple.com/2025SummerFCS/fullrestores/093-21358/'
    'FEA95F7D-FC7C-4E21-AAE8-942625B9980F/iPad_Pro_A12X_A12Z_18.6.2_22G100_Restore.ipsw'
)


def require(cond, msg):
    if not cond:
        raise ValueError(msg)


def sha256_file(path: Path) -> str:
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def run(*args, **kwargs):
    print('+', ' '.join(str(a) for a in args[:10]), ('...' if len(args) > 10 else ''), flush=True)
    return sp.run([str(a) for a in args], check=True, **kwargs)


def install_objcopy_shim(llvm_prefix: Path) -> Path:
    """Install an LLVM prefix shim whose llvm-objcopy also supports Mach-O --globalize-symbol.

    LLVM 18/19 rejects --globalize-symbol for Mach-O; the shim forwards to the real tool
    without that option and then sets Mach-O::N_EXT on the requested symbols itself.
    """
    if (llvm_prefix / '.marble-shim').is_file():
        return llvm_prefix
    shim_root = Path(os.environ.get('RUNNER_TEMP') or tempfile.gettempdir()) / 'marble-llvm-shim'
    real_objcopy = (llvm_prefix / 'bin' / 'llvm-objcopy').resolve()
    require(real_objcopy.is_file(), f'Missing llvm-objcopy at {real_objcopy}')
    shim_bin = shim_root / 'bin'
    if shim_bin.exists():
        shutil.rmtree(shim_bin)
    shim_bin.mkdir(parents=True)
    for entry in sorted((llvm_prefix / 'bin').iterdir()):
        if entry.name == 'llvm-objcopy':
            continue
        (shim_bin / entry.name).symlink_to(entry.resolve())
    template = (Path(__file__).resolve().parent / 'llvm_objcopy_shim.py').read_text()
    wrapper = shim_bin / 'llvm-objcopy'
    wrapper.write_text(template.replace('@REAL_OBJCOPY@', str(real_objcopy)))
    wrapper.chmod(0o755)
    (shim_root / '.marble-shim').write_text(str(llvm_prefix) + '\n')
    os.environ['LLVM_PREFIX'] = str(shim_root)
    os.environ['MARBLE_REAL_LLVM_OBJCOPY'] = str(real_objcopy)
    target = os.environ.get('GITHUB_ENV')
    if target:
        with open(target, 'a') as f:
            f.write(f'LLVM_PREFIX={shim_root}\n')
            f.write(f'MARBLE_REAL_LLVM_OBJCOPY={real_objcopy}\n')
    target = os.environ.get('GITHUB_PATH')
    if target:
        with open(target, 'a') as f:
            f.write(f'{shim_bin}\n')
    print(f'Installed llvm-objcopy shim: {shim_root} (real={llvm_prefix})', flush=True)
    return shim_root


def compute_mac(path: Path, password: str) -> str:
    with path.open('rb') as f:
        salt_hdr = f.read(16)
        key = hashlib.pbkdf2_hmac('sha256', password.encode(), b'Marble-v1' + salt_hdr, 200000)
        f.seek(0)
        return hashlib.file_digest(f, lambda: hmac.new(key, digestmod='sha256')).hexdigest()


def cipher_archive(src: Path, dst: Path, decrypt: bool = False):
    args = [
        'openssl', 'enc', '-aes-256-cbc', '-salt', '-pbkdf2', '-iter', '200000',
        '-md', 'sha256', '-pass', 'env:ARTIFACT_PASSPHRASE',
    ]
    if decrypt:
        run(*args, '-d', '-in', src, '-out', dst)
    else:
        clean_env = {k: v for k, v in os.environ.items() if k != 'ARTIFACT_PASSPHRASE'}
        with sp.Popen(['tar', '-czf', '-', '-C', str(src), '.'], stdout=sp.PIPE, env=clean_env) as tar:
            sp.run([*args, '-out', str(dst)], stdin=tar.stdout, check=True)
            require(tar.wait() == 0, 'tar archive creation failed')


def publish():
    password = os.getenv('ARTIFACT_PASSPHRASE', '')
    require(password and not any(c in password for c in '\r\n'),
            'ARTIFACT_PASSPHRASE must be a non-empty single-line secret')
    out = Path('upload')
    if out.exists():
        shutil.rmtree(out)
    out.mkdir()
    for name in ('SHA256SUMS', 'REPORT.md'):
        if (DELIVERY / name).is_file():
            shutil.copyfile(DELIVERY / name, out / name)
    enc = out / 'deliver.tar.gz.enc'
    cipher_archive(DELIVERY, enc, decrypt=False)
    (out / 'HMAC-SHA256').write_text(compute_mac(enc, password) + '\n')
    (out / 'ENCRYPTED.sha256').write_text(f'{sha256_file(enc)}  {enc.name}\n')
    print(f'Published encrypted artifact: {enc.stat().st_size} bytes', flush=True)


def extract_encrypted_artifact(artifact_dir: Path, dest: Path):
    password = os.getenv('ARTIFACT_PASSPHRASE', '')
    require(password, 'Missing ARTIFACT_PASSPHRASE')
    enc = artifact_dir / 'deliver.tar.gz.enc'
    expected_mac = (artifact_dir / 'HMAC-SHA256').read_text().strip()
    require(hmac.compare_digest(compute_mac(enc, password), expected_mac),
            f'Invalid artifact HMAC in {artifact_dir}')
    tar_path = Path(os.environ['RUNNER_TEMP']) / f'{artifact_dir.name}.tar.gz'
    cipher_archive(enc, tar_path, decrypt=True)
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tar_path) as tf:
        tf.extractall(dest, filter='data')
    tar_path.unlink(missing_ok=True)


def hash_raw_dmg(dmg_path: Path) -> dict:
    """Attach a decrypted Apple DMG read-only without mounting and hash its raw disk stream."""
    info_raw = sp.check_output(['hdiutil', 'imageinfo', '-plist', str(dmg_path)])
    total_bytes = plistlib.loads(info_raw)['Size Information']['Total Bytes']
    attach_out = sp.check_output(
        ['hdiutil', 'attach', '-nomount', '-readonly', '-noverify', '-noautofsck', str(dmg_path)],
        text=True,
    )
    dev = None
    for line in attach_out.splitlines():
        m = re.match(r'(/dev/disk\d+)\s', line)
        if m:
            dev = m.group(1)
            break
    require(dev is not None, f'Could not attach {dmg_path} for raw hashing')
    raw_dev = dev.replace('/dev/disk', '/dev/rdisk')
    hash_py = (
        'import hashlib, sys; p, n = sys.argv[1], int(sys.argv[2]); '
        'h = hashlib.sha256(); d = 0; c = 8*1024*1024\n'
        'with open(p, "rb", buffering=0) as f:\n'
        '  while d < n:\n'
        '    b = f.read(min(c, n - d))\n'
        '    assert len(b) == min(c, n - d), f"short read {d}"\n'
        '    h.update(b); d += len(b)\n'
        'print(h.hexdigest())'
    )
    try:
        digest = sp.check_output(['sudo', sys.executable, '-c', hash_py, raw_dev, str(total_bytes)], text=True).strip()
    finally:
        sp.run(['hdiutil', 'detach', '-force', dev], check=False)
    require(len(digest) == 64, f'Unexpected raw digest for {dmg_path}: {digest}')
    return {'raw_bytes': total_bytes, 'raw_sha256': digest}


def inspect_dbr_volume_uuid(dbr_path: Path) -> dict:
    """Read DBRDISK1 metadata and extract the APFS Data volume UUID via hdiutil on macOS."""
    sys.path.insert(0, str(DEV / 'ios18/sources/DarwinBoot/Test'))
    import packed_ramdisk

    meta, _ = packed_ramdisk.inspect(dbr_path)
    logical_bytes, extents = packed_ramdisk.regions(dbr_path.read_bytes())

    with tempfile.TemporaryDirectory(prefix='dbr-meta-') as td:
        raw_img = Path(td) / 'data.raw'
        with raw_img.open('wb') as handle:
            handle.truncate(logical_bytes)
            for offset, data in extents:
                handle.seek(offset)
                handle.write(data)
        attached = sp.check_output([
            'hdiutil', 'attach', '-imagekey', 'diskimage-class=CRawDiskImage',
            '-nomount', '-readonly', '-nobrowse', '-noverify', '-noautofsck', str(raw_img),
        ], text=True)
        store = re.match(r'(/dev/disk\d+)', attached).group(1).split('/')[-1]
        vol_uuid = None
        try:
            apfs_plist = plistlib.loads(sp.check_output(['diskutil', 'apfs', 'list', '-plist']))
            for cont in apfs_plist.get('Containers', []):
                if any(s.get('DeviceIdentifier') == store for s in cont.get('PhysicalStores', [])):
                    for vol in cont.get('Volumes', []):
                        if vol.get('Name') == 'Data' or vol.get('APFSVolumeUUID'):
                            vol_uuid = vol['APFSVolumeUUID'].upper()
                            break
                if vol_uuid:
                    break
        finally:
            sp.run(['hdiutil', 'detach', '-force', store], check=False)
        require(vol_uuid, 'Could not determine APFS Data volume UUID')
        return {
            'format': 'DBRDISK1',
            'logical_bytes': meta['bytes'],
            'logical_sha256': meta['sha256'],
            'encoded_bytes': meta['encoded_bytes'],
            'first_install': True,
            'source_build': '22H384',
            'volume_uuid': vol_uuid,
            'sha256': meta['encoded_sha256'],
        }


def fetch_usb_22g100(usb_profile: dict):
    from unixnu.ipsw import RangeFile, kernelcache
    from types import SimpleNamespace

    url = os.getenv('REF_22G100_URL') or USB_22G100_URL
    require(url.startswith('https://updates.cdn-apple.com/') and url.endswith('.ipsw'),
            'Unexpected 22G100 URL')
    dest = DELIVERY / 'usb-22G100'
    dest.mkdir(parents=True, exist_ok=True)
    ctx = SimpleNamespace(board={'kernel': {'prelink': {}}})
    with RangeFile(url) as stream, zipfile.ZipFile(stream) as z:
        manifest = plistlib.loads(z.read('BuildManifest.plist'))
        require(manifest['ProductBuildVersion'] == '22G100', 'Wrong USB donor build')
        members = sorted({
            i['Manifest']['KernelCache']['Info']['Path']
            for i in manifest['BuildIdentities'] if 'KernelCache' in i['Manifest']
        })
        for idx, member in enumerate(members):
            cache = Path(os.environ['RUNNER_TEMP']) / f'donor-{idx}'
            src = SimpleNamespace(cache=cache, read=lambda key, m=member: z.read(m))
            cand = kernelcache(ctx, src)
            if sha256_file(cand) == usb_profile['kernelcache_sha256']:
                shutil.copyfile(cand, dest / 'kernelcache.decompressed')
                print(f'Verified 22G100 USB donor kernelcache ({member})', flush=True)
                return
    raise ValueError('No matching 22G100 USB kernelcache found')


def cleanup_mounts():
    marker = Path(os.environ['RUNNER_TEMP']) / 'marble-attach.plist'
    if not marker.exists():
        return
    try:
        info = plistlib.loads(sp.check_output(['hdiutil', 'info', '-plist']))
        for item in info.get('images', []):
            img_path = item.get('image-path', '')
            if '094-31934-044.dmg' in img_path or '094-32062-044.dmg' in img_path:
                for ent in item.get('system-entities', []):
                    if 'dev-entry' in ent:
                        sp.run(['hdiutil', 'detach', '-force', ent['dev-entry']], check=False)
                        break
    except Exception as e:
        print('cleanup warning:', e, flush=True)


def cmd_assets():
    sys.path[:0] = [str(SCRIPTS), str(DEV / 'ios18/source/scripts')]
    from unixnu.ipsw import Ipsw, kernelcache
    from types import SimpleNamespace

    profile = tomllib.loads((DEV / 'profiles/ios-18.7.11-22H384.toml').read_text())
    usb_profile = json.loads((DEV / 'profiles/usb-xdci-22G100.json').read_text())
    data_gib = int(os.getenv('DATA_GIB', '180'))

    if DELIVERY.exists():
        shutil.rmtree(DELIVERY)
    DELIVERY.mkdir(parents=True)

    # 1. Fetch 22H384 IPSW boot files & decompressed kernelcache
    url = profile['ipsw']['url']
    ctx = SimpleNamespace(board=profile, out_root=ROOT / 'ios18_arm64e')
    src = Ipsw(ctx, spec=url)
    target = DELIVERY / 'ipsw/22H384'
    target.mkdir(parents=True)
    for key in profile['ipsw']['fetch']:
        p = src.extract(key)
        require(sha256_file(p) == profile['ipsw']['sha256'][p.name], f'SHA mismatch: {key}')
        shutil.copyfile(p, target / p.name)
    kc = kernelcache(ctx, src)
    require(sha256_file(kc) == usb_profile['target_kernelcache_sha256'], '22H384 kernelcache mismatch')
    shutil.copyfile(kc, target / 'kernelcache.decompressed')

    # 2. Fetch 22G100 USB donor kernelcache
    fetch_usb_22g100(usb_profile)

    # 3. Decrypt OS & Cryptex1,SystemOS DMGs, delete .aea immediately to save disk, hash raw APFS disks
    records = {}
    system_dmg = None
    qc_fallback = Path(os.environ['RUNNER_TEMP']) / 'QuartzCore.default.metallib'
    for component, expected_aea, trust_key in (
        ('Cryptex1,SystemOS', '094-32062-044.dmg.aea', 'Cryptex1,SystemTrustCache'),
        ('OS', '094-31934-044.dmg.aea', 'StaticTrustCache'),
    ):
        name = Path(src.member(component)).name
        require(name == expected_aea, f'Unexpected DMG member for {component}: {name}')
        trust = src.extract(trust_key)
        require(sha256_file(trust) == profile['ipsw']['sha256'][name + '.trustcache'], f'TrustCache mismatch: {component}')
        dmg = src.disk_image(component)
        # Immediately remove .aea archive to conserve runner disk space!
        aea_file = dmg.with_name(dmg.name + '.aea')
        if aea_file.is_file():
            aea_file.unlink()
        raw_info = hash_raw_dmg(dmg)
        records[component] = {
            'member': name,
            'dmg_name': dmg.name,
            'dmg_sha256': sha256_file(dmg),
            'dmg_size': dmg.stat().st_size,
            **raw_info,
        }
        if component == 'OS':
            system_dmg = dmg
        else:
            # Check if QuartzCore default.metallib lives in Cryptex1,SystemOS before deleting it
            cmnt = Path(os.environ['RUNNER_TEMP']) / 'cryptex-mnt'
            cmnt.mkdir(parents=True, exist_ok=True)
            cpl = plistlib.loads(sp.check_output([
                'hdiutil', 'attach', '-readonly', '-nobrowse', '-plist', '-mountroot', str(cmnt), str(dmg),
            ]))
            cdev = next(e['dev-entry'] for e in cpl['system-entities'] if 'dev-entry' in e)
            try:
                for ent in cpl['system-entities']:
                    mp = ent.get('mount-point')
                    if mp:
                        cand = Path(mp) / 'System/Library/Frameworks/QuartzCore.framework/default.metallib'
                        if cand.is_file():
                            shutil.copyfile(cand, qc_fallback)
                            break
            finally:
                sp.run(['hdiutil', 'detach', '-force', cdev], check=False)
            dmg.unlink(missing_ok=True)

    (DELIVERY / 'volumes.json').write_text(json.dumps(records, indent=2) + '\n')

    # 4. Attach N841OS read-only, extract minimal system tree + build fresh APFS Data seed
    mounts = Path(os.environ['RUNNER_TEMP']) / 'n841'
    mounts.mkdir(parents=True, exist_ok=True)
    marker = Path(os.environ['RUNNER_TEMP']) / 'marble-attach.plist'
    marker.touch()
    plist_bytes = sp.check_output([
        'hdiutil', 'attach', '-readonly', '-nobrowse', '-plist', '-mountroot', str(mounts), str(system_dmg),
    ])
    marker.write_bytes(plist_bytes)
    entities = plistlib.loads(plist_bytes)['system-entities']
    device = next(e['dev-entry'] for e in entities if 'dev-entry' in e)
    try:
        roots = [
            Path(e['mount-point']) for e in entities
            if 'mount-point' in e and (Path(e['mount-point']) / 'usr/sbin/BlueTool').is_file()
        ]
        require(len(roots) == 1, 'N841OS mount point not unique')
        volume = roots[0].resolve()
        info = plistlib.loads((volume / 'System/Library/CoreServices/SystemVersion.plist').read_bytes())
        require((info['ProductVersion'], info['ProductBuildVersion']) == ('18.7.11', '22H384'),
                'Unexpected SystemVersion.plist')

        # 4a. Extract required N841OS files (+ optional phone resources / QuartzCore metallib)
        required_os_items = (
            'sbin/launchd',
            'System/Library/CoreServices/SystemVersion.plist',
            'System/Library/xpc/launchd.plist',
            'usr/sbin/BlueTool',
            'usr/sbin/bluetoothd',
            'System/Library/Audio/Plug-Ins/HAL',
            'Library/Audio/Tunings/N841',
            # iOS 18 MarbleMetal mounts /Library/Wallpaper and /System/Library/EventTimingProfiles as
            # NGPUADD2 unions; the 05 payload needs the owner's iOS_17 wallpaper (default 7565) and
            # the D84 event-timing profiles, generated from these restore-volume sources.
            'Library/Wallpaper/Collections/iOS_17~iphone.wallpaperCollection',
            'Library/Wallpaper/Collections/Collections~iphone.plist',
            'Library/Wallpaper/DefaultWallpapers~iphone.plist',
            'System/Library/EventTimingProfiles/N841.Default.plist',
            'System/Library/EventTimingProfiles/N841.Touch.plist',
        )
        optional_os_items = (
            'System/Library/PrivateFrameworks/ControlCenterUI.framework/DefaultModuleSettings~iphone.plist',
            'System/Library/PrivateFrameworks/TextInputUI.framework/KBLayouts_iPhone.dat',
        )
        with tarfile.open(DELIVERY / 'N841OS-min.tar.gz', 'w:gz', dereference=False) as tf:
            for rel in required_os_items:
                p = volume / rel
                require(p.exists() and p.resolve().is_relative_to(volume), f'Missing required N841OS item: {rel}')
                tf.add(p, arcname='N841OS/' + rel)
            for rel in optional_os_items:
                p = volume / rel
                if p.exists() and p.resolve().is_relative_to(volume):
                    tf.add(p, arcname='N841OS/' + rel)
                else:
                    print(f'Optional N841OS item absent (OK on iOS 18 native phone OS): {rel}', flush=True)
            qc_rel = 'System/Library/Frameworks/QuartzCore.framework/default.metallib'
            qc_candidates = [
                volume / qc_rel,
                *list((volume / 'System/Library/Frameworks/QuartzCore.framework').glob('*.metallib')),
                qc_fallback,
            ]
            qc_found = next((c for c in qc_candidates if c.is_file()), None)
            if qc_found:
                tf.add(qc_found, arcname='N841OS/' + qc_rel)
                print(f'Included QuartzCore metallib from {qc_found}', flush=True)
            else:
                print('Optional QuartzCore.metallib absent (NativeMetal compiles shaders directly from OS)', flush=True)

        # 4b. Stage DarwinBoot (for packed_ramdisk.py) & build fresh DBRDISK1 APFS Data seed
        from marble_sources import stage_ios18
        stage_ios18('DarwinBoot', DEV / 'ios18/source/drivers/DarwinBoot')
        (DEV / 'ios18/source/build').mkdir(parents=True, exist_ok=True)
        seed_dir = DELIVERY / 'data-seed'
        seed_dir.mkdir(parents=True)
        seed_dbr = seed_dir / 'data.dbr'
        run(
            sys.executable,
            DEV / 'ios18/source/scripts/make-data-seed.py',
            volume,
            seed_dbr,
            '--gib', str(data_gib),
            '--build', '22H384',
            '--skip-setup',
        )
        seed_meta = inspect_dbr_volume_uuid(seed_dbr)
        (seed_dir / 'seed.json').write_text(json.dumps(seed_meta, indent=2) + '\n')

        # Also emit ready-to-use storage profile matching this fresh Data seed
        storage_profile = {
            'build': '22H384',
            'data_logical_bytes': seed_meta['logical_bytes'],
            'data_volume_uuid': seed_meta['volume_uuid'],
            'userdata_tail_reserve_bytes': 1048576,
        }
        (seed_dir / f'marble-storage-22H384-{data_gib}g.json').write_text(
            json.dumps(storage_profile, indent=2) + '\n'
        )
    finally:
        if sp.run(['hdiutil', 'detach', device]).returncode:
            cleanup_mounts()

    # Copy CIKernelMetalLib.h from Xcode iPhoneOS SDK so downstream doesn't even depend on SDK path changes
    sdk = Path(sp.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip())
    shutil.copyfile(
        sdk / 'System/Library/Frameworks/CoreImage.framework/Headers/CIKernelMetalLib.h',
        DELIVERY / 'CIKernelMetalLib.h',
    )

    # Write REPORT.md and SHA256SUMS
    files = sorted(p for p in DELIVERY.rglob('*') if p.is_file())
    summary = [
        f'# Marble 22H384 Assets | run {os.getenv("GITHUB_RUN_ID", "local")}',
        f'- Data seed logical GiB: {data_gib}',
        f'- Data volume UUID: {seed_meta["volume_uuid"]}',
        f'- OS raw bytes: {records["OS"]["raw_bytes"]} ({records["OS"]["raw_sha256"][:16]}...)',
        f'- Cryptex raw bytes: {records["Cryptex1,SystemOS"]["raw_bytes"]} ({records["Cryptex1,SystemOS"]["raw_sha256"][:16]}...)',
        f'- Files packaged: {len(files)}',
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
        {
            'assets': cmd_assets,
            'publish': publish,
            'cleanup': cleanup_mounts,
        }[mode]()
    except Exception as exc:
        import traceback
        tb = traceback.format_exc()
        print(tb, flush=True)
        msg = f'{type(exc).__name__}: {exc}'.replace('\n', ' ')
        print(f'::error::{msg}', flush=True)
        sys.exit(1)
