"""Fetch the pinned Meow source and build the desktop proxy core."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
import zipfile

from build_support import ROOT, download, host_arch, host_system, sha256, validate_binary_arch, write_json
import build_inputs
from windows_gnu import MINGW_TARGETS, WINDOWS_GNU_TARGETS, llvm_mingw_identity, windows_gnu_environment

TARGETS = {
    ('windows', 'x64'): WINDOWS_GNU_TARGETS['x64'],
    ('windows', 'arm64'): WINDOWS_GNU_TARGETS['arm64'],
    ('macos', 'x64'): 'x86_64-apple-darwin',
    ('macos', 'arm64'): 'aarch64-apple-darwin',
    ('linux', 'x64'): 'x86_64-unknown-linux-musl',
    ('linux', 'arm64'): 'aarch64-unknown-linux-musl',
}
DESKTOP_PATCH = ROOT/'resources/meow-desktop.patch'


def meow_identity(snapshot=None):
    pin = build_inputs.approved()['upstream']['meow']
    if (not re.fullmatch(r'https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\.git', pin['repository'])
            or any(not re.fullmatch(r'[0-9a-f]{40}', pin[key]) for key in ('revision', 'tree'))
            or not re.fullmatch(r'\d+\.\d+\.\d+', pin['version'])):
        raise ValueError('Invalid approved Meow source identity')
    value = build_inputs.manifest() if snapshot is None else snapshot
    if value:
        frozen = value.get('upstream', {}).get('meow', {})
        if {key: entry for key, entry in frozen.items() if key != 'resolution'} != pin:
            raise ValueError('Meow source differs from the verified dependency snapshot')
    return pin


@contextmanager
def meow_source():
    pin = meow_identity()
    local = os.environ.get('MEOW_SOURCE_DIR')
    if local and os.environ.get('GITHUB_ACTIONS') == 'true':
        raise ValueError('CI requires the pinned Meow source repository')
    repository = Path(local).resolve(strict=True).as_uri() if local else pin['repository']
    with tempfile.TemporaryDirectory(prefix='cor-meow-') as directory:
        source = Path(directory)
        git = ['git', '-C', directory, '-c', 'core.autocrlf=false']
        subprocess.run([*git, 'init', '--quiet'], check=True)
        subprocess.run([*git, '-c', 'protocol.file.allow=always', 'fetch', '--quiet',
                        '--depth=1', '--no-tags', repository, pin['revision']],
                       check=True, timeout=180)
        actual = subprocess.check_output(
            [*git, 'rev-parse', 'FETCH_HEAD', 'FETCH_HEAD^{tree}'], text=True).splitlines()
        if actual != [pin['revision'], pin['tree']]:
            raise ValueError('Meow checkout differs from the approved commit and tree')
        subprocess.run([*git, 'checkout', '--quiet', '--detach', 'FETCH_HEAD'], check=True)
        package = tomllib.loads((source/'Cargo.toml').read_text(encoding='utf-8'))['workspace']['package']
        if package['version'] != pin['version'] or package['license'] != 'MIT':
            raise ValueError('Meow package version or license differs from the approved source')
        yield source


def meow_cargo_environment(env):
    """Keep Cargo lockfile identity when loading the pinned Git objects locally."""
    local = env.get('MEOW_SOURCE_DIR')
    if not local:
        return env
    if env.get('GITHUB_ACTIONS') == 'true':
        raise ValueError('CI requires the pinned Meow source repository')
    pin = meow_identity()
    repository = Path(local).resolve(strict=True)
    tree = subprocess.check_output(
        ['git', '-C', repository, 'rev-parse', pin['revision']+'^{tree}'], text=True).strip()
    if tree != pin['tree']:
        raise ValueError('Local Meow source differs from the approved tree')
    env = dict(env, CARGO_NET_GIT_FETCH_WITH_CLI='true')
    position = int(env.get('GIT_CONFIG_COUNT', '0'))
    for key, value in (
        (f'url.{repository.as_uri()}.insteadOf', pin['repository']),
        ('protocol.file.allow', 'always'),
    ):
        env[f'GIT_CONFIG_KEY_{position}'] = key
        env[f'GIT_CONFIG_VALUE_{position}'] = value
        position += 1
    env['GIT_CONFIG_COUNT'] = str(position)
    return env


def write_meow_licenses(source, destination, *, extra_sections=()):
    names = ('LICENSE', 'crates/meow-anytls/LICENSE',
             'crates/meow-lwip/COPYING', 'crates/meow-wireguard/LICENSE')
    sections = [(name, source/name) for name in names]
    sections.extend(extra_sections)
    destination.write_text('\n\n'.join(
        name + '\n\n' + path.read_text(encoding='utf-8').strip() for name, path in sections
    ) + '\n', encoding='utf-8')


def linux_build_tools(pin, proxy, env, cargo):
    tools = ROOT/'target/meow-tools'
    zig = pin['linux']['zig'][host_arch()]
    archive = tools/zig['url'].rsplit('/', 1)[-1]
    directory = tools/archive.name.removesuffix('.tar.xz')
    zig_binary = directory/'zig'
    if not zig_binary.is_file():
        download(zig['url'], archive, proxy, zig['sha256'])
        with tempfile.TemporaryDirectory(prefix='zig-', dir=tools) as temporary:
            with tarfile.open(archive) as package:
                package.extractall(temporary, filter='data')
            (Path(temporary)/directory.name).replace(directory)
    env['PATH'] = os.pathsep.join((str(directory), str(tools/'bin'), env['PATH']))
    if subprocess.check_output([zig_binary, 'version'], text=True, env=env).strip() != pin['linux']['zig_version']:
        raise ValueError('Zig tool version is not the approved version')
    version = pin['linux']['cargo_zigbuild']
    zigbuild = tools/'bin/cargo-zigbuild'
    if (not zigbuild.is_file() or subprocess.check_output(
            [zigbuild, '--version'], text=True, env=env).strip() != f'cargo-zigbuild {version}'):
        subprocess.run([*cargo, 'install', '--locked', '--root', tools, '--version', '='+version,
                        'cargo-zigbuild'], check=True, env=env)


def stage_wintun(resources, target, pin, proxy):
    driver = pin['wintun']
    archive = ROOT/'bin'/(f"wintun-{driver['version']}.zip")
    download(driver['url'], archive, proxy, driver['sha256'])
    architecture = 'arm64' if target.startswith('aarch64-') else 'amd64'
    with zipfile.ZipFile(archive) as package:
        for member, name in ((f'wintun/bin/{architecture}/wintun.dll', 'wintun.dll'),
                             ('wintun/LICENSE.txt', 'Wintun-LICENSE.txt')):
            with package.open(member) as source, (resources/name).open('wb') as output:
                shutil.copyfileobj(source, output)
    validate_binary_arch(resources/'wintun.dll', 'windows',
                         'arm64' if architecture == 'arm64' else 'x64')


def meow_windows_environment(env, target_dir, arch, proxy):
    env = windows_gnu_environment(arch, env, proxy)
    suffix = WINDOWS_GNU_TARGETS[arch].replace('-', '_')
    processor = {'x64': 'AMD64', 'arm64': 'ARM64'}[arch]
    toolchain = target_dir/'boringssl-gnu.cmake'
    # An explicit toolchain bypasses boring-sys's Visual Studio cross-build defaults.
    settings = (
        'set(CMAKE_SYSTEM_NAME Windows)\n'
        f'set(CMAKE_SYSTEM_PROCESSOR {processor})\n'
        'set(CMAKE_C_COMPILER "$ENV{CC}")\n'
        'set(CMAKE_CXX_COMPILER "$ENV{CXX}")\n'
        'set(CMAKE_ASM_COMPILER "$ENV{CC}")\n'
        'set(CMAKE_AR "$ENV{AR}")\n'
        'set(CMAKE_RANLIB "$ENV{RANLIB}")\n')
    if arch == 'x64':
        # The COFF build lacks the FIAT P-256 ADX objects selected by GNU x64.
        settings += 'set(OPENSSL_NO_ASM ON)\n'
    toolchain.write_text(settings, encoding='utf-8')
    env['CMAKE_TOOLCHAIN_FILE_'+suffix] = str(toolchain)
    env['BORING_BSSL_RUST_CPPLIB_'+suffix] = 'static:-bundle=c++'
    # BoringSSL's MinGW objects reference pthreads. Link the toolchain archive in Rust targets.
    env['CARGO_ENCODED_RUSTFLAGS'] = '\x1f'.join((
        '-C', 'target-feature=+crt-static', '-C', 'link-arg=-l:libwinpthread.a'))
    return env


def stage_desktop_core(resources, system, arch, proxy=''):
    from build_support import core_filename, core_resource_names, validate_core_resources

    pin = meow_identity()
    target = TARGETS[system, arch]
    identity = {key: pin[key] for key in ('repository', 'revision', 'tree', 'version')}
    identity.update(engine='meow', system=system, arch=arch, target=target,
                    patch_sha256=sha256(DESKTOP_PATCH), rust=build_inputs.tool_versions()['rust'])
    if system == 'windows':
        identity['wintun_archive_sha256'] = pin['wintun']['sha256']
        toolchain = llvm_mingw_identity()
        host = host_arch()
        identity['llvm_mingw'] = {
            'version': toolchain['version'],
            'host': host,
            'sha256': toolchain['architectures'][host]['sha256'],
        }
        if arch == 'x64':
            identity['boringssl_asm'] = False
    elif system == 'linux':
        identity['linux_tools'] = pin['linux']
    receipt = resources/'core.json'
    try:
        saved = json.loads(receipt.read_text(encoding='utf-8'))
        if all(saved.get(key) == value for key, value in identity.items()):
            validate_core_resources(resources, system)
            validate_binary_arch(resources/core_filename(system), system, arch)
            return
    except (OSError, ValueError):
        pass

    if system != host_system():
        raise ValueError(f'Build the {system} Meow core on a {system} toolchain host')
    rust = identity['rust']
    env = dict(os.environ, RUSTUP_TOOLCHAIN=rust, CARGO_INCREMENTAL='0',
               MEOW_VERSION_SUFFIX='+g'+pin['revision'][:12])
    fingerprint = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
    target_dir = ROOT/'target/meow-desktop'/fingerprint[:16]
    target_dir.mkdir(parents=True, exist_ok=True)
    if system == 'windows':
        env = meow_windows_environment(env, target_dir, arch, proxy)
    cargo = ['rustup', 'run', env['RUSTUP_TOOLCHAIN'], 'cargo']
    with tempfile.TemporaryDirectory(prefix='.stage-meow-', dir=resources) as temporary, meow_source() as source:
        staging = Path(temporary)
        subprocess.run(['git', 'apply', '--check', DESKTOP_PATCH], cwd=source, check=True)
        subprocess.run(['git', 'apply', DESKTOP_PATCH], cwd=source, check=True)
        command = 'build'
        if system == 'linux':
            subprocess.run(['rustup', 'target', 'add', '--toolchain', rust, target], cwd=source, env=env, check=True)
            linux_build_tools(pin, proxy, env, cargo)
            command = 'zigbuild'
        if system == 'windows':
            stage_wintun(staging, target, pin, proxy)
            # Use these exact verified bytes for the embedded and installed copies.
            env['MEOW_WINTUN_DLL'] = str(staging/'wintun.dll')
            identity['wintun_sha256'] = sha256(staging/'wintun.dll')
        if system == 'macos':
            env['MACOSX_DEPLOYMENT_TARGET'] = '14.0'
        subprocess.run([*cargo, command, '--release', '--locked', '-p', 'meow-app', '--bin', 'meow',
                        '--target', target, '--target-dir', target_dir], cwd=source, env=env, check=True)
        executable = core_filename(system)
        binary = target_dir/target/'release'/executable
        validate_binary_arch(binary, system, arch)
        if host_arch() == arch:
            version = subprocess.check_output([binary, '--version'], text=True, timeout=15)
            if pin['version']+'+g'+pin['revision'][:12] not in version:
                raise ValueError('Built Meow version differs from the approved source')
        identity['exe_sha256'] = sha256(binary)
        shutil.copy2(binary, staging/executable)
        notices = ()
        if system == 'windows':
            toolchain = Path(env['CC']).parent.parent
            notices = (
                ('LLVM-MinGW/LICENSE.TXT', toolchain/'LICENSE.TXT'),
                ('LLVM-MinGW/COPYING.winpthreads.txt',
                 toolchain/MINGW_TARGETS[arch]/'share/mingw32/COPYING.winpthreads.txt'),
            )
        write_meow_licenses(source, staging/'Meow-LICENSE.txt', extra_sections=notices)
        write_json(staging/'core.json', identity)
        validate_core_resources(staging, system)
        for name in (*core_resource_names(system), 'core.json'):
            (staging/name).replace(resources/name)
