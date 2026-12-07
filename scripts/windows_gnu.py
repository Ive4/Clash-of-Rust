"""Use the same pinned Windows GNU toolchain in CI and local desktop builds."""
import argparse
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

import build_inputs
from build_support import ROOT, download, host_arch, host_system, sha256, validate_binary_arch

ARCHITECTURES = {'x64': 'x86_64', 'arm64': 'aarch64'}
WINDOWS_GNU_TARGETS = {arch: f'{cpu}-pc-windows-gnullvm' for arch, cpu in ARCHITECTURES.items()}
MINGW_TARGETS = {arch: f'{cpu}-w64-mingw32' for arch, cpu in ARCHITECTURES.items()}
WRAPPERS = {'CC': 'clang', 'CXX': 'clang++', 'AR': 'ar', 'RANLIB': 'ranlib', 'WINDRES': 'windres'}
RUNTIME_DLL = re.compile(
    r'(?:lib(?:c\+\+|unwind|gcc|stdc\+\+|winpthread)[\w-]*|'
    r'(?:msvcp|msvcr|vcruntime|concrt|vcomp)\d[\w-]*|ucrtbased)\.dll', re.IGNORECASE)


def llvm_mingw_identity():
    pin = build_inputs.approved()['upstream']['llvm_mingw']
    version = pin['version']
    if not re.fullmatch(r'[0-9]{8}', version) or set(pin['architectures']) != set(ARCHITECTURES):
        raise ValueError('Invalid approved LLVM-MinGW release')
    for arch, cpu in ARCHITECTURES.items():
        asset = pin['architectures'][arch]
        url = f'https://github.com/mstorsjo/llvm-mingw/releases/download/{version}/llvm-mingw-{version}-ucrt-{cpu}.zip'
        if asset.get('url') != url or not re.fullmatch(r'[0-9a-f]{64}', asset.get('sha256', '')):
            raise ValueError(f'Invalid approved LLVM-MinGW archive for {arch}')
    if snapshot := build_inputs.manifest():
        frozen = snapshot.get('upstream', {}).get('llvm_mingw', {})
        if {name: value for name, value in frozen.items() if name != 'resolution'} != pin:
            raise ValueError('LLVM-MinGW differs from the verified dependency snapshot')
    return pin


def extract_toolchain(archive, stage, name):
    with zipfile.ZipFile(archive) as source:
        members = source.infolist()
        if len(members) > 50_000 or sum(entry.file_size for entry in members) > 4 * 1024**3:
            raise ValueError('LLVM-MinGW archive exceeds extraction limits')
        seen = set()
        for entry in members:
            path = entry.filename.rstrip('/')
            parts = path.split('/')
            if (parts[0] != name or any(part in ('', '..', '.') for part in parts)
                    or '\\' in path or ':' in path or path.casefold() in seen
                    or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG, stat.S_IFDIR)):
                raise ValueError('Invalid LLVM-MinGW archive member: ' + entry.filename)
            seen.add(path.casefold())
        source.extractall(stage)


def verify_tools(directory, arch):
    bin_dir = directory/'bin'
    required = [bin_dir/'clang.exe', bin_dir/'ld.lld.exe', bin_dir/'llvm-readobj.exe', directory/'include/windows.h']
    required.extend(bin_dir/f'{target}-{name}.exe' for target in MINGW_TARGETS.values() for name in WRAPPERS.values())
    if any(path.is_symlink() or not path.is_file() for path in required):
        raise ValueError('Incomplete LLVM-MinGW installation: ' + str(directory))
    validate_binary_arch(bin_dir/'llvm-readobj.exe', 'windows', arch)


def prepare_toolchain(arch, proxy):
    pin = llvm_mingw_identity()
    asset = pin['architectures'][arch]
    name = f"llvm-mingw-{pin['version']}-ucrt-{ARCHITECTURES[arch]}"
    digest = asset['sha256']
    # The hosted compiler cache walks Cargo's target directory and removes non-Cargo files.
    cache_root = Path(os.environ['RUNNER_TEMP']) if os.environ.get('GITHUB_ACTIONS') == 'true' else ROOT
    cache = cache_root/'target/windows-toolchain'
    directory = cache/f'{name}-{digest[:12]}'
    receipt = directory/'archive.sha256'
    if directory.exists():
        if directory.is_symlink() or not receipt.is_file() or receipt.read_text(encoding='ascii').strip() != digest:
            raise ValueError('Invalid LLVM-MinGW installation receipt: ' + str(directory))
    else:
        cache.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='.llvm-', dir=cache) as temporary:
            stage = Path(temporary)
            archive = cache/f'{name}.zip'
            if not archive.is_file() or archive.is_symlink() or sha256(archive) != digest:
                archive = stage/archive.name
                download(asset['url'], archive, proxy, digest)
            extract_toolchain(archive, stage, name)
            payload = stage/name
            verify_tools(payload, arch)
            (payload/'archive.sha256').write_text(digest+'\n', encoding='ascii')
            try:
                payload.rename(directory)
            except OSError:
                # Another process may have published the verified install while we extracted it.
                if not receipt.is_file() or receipt.read_text(encoding='ascii').strip() != digest:
                    raise
        print(f'Prepared LLVM-MinGW {pin["version"]} UCRT for {arch} ({digest})', flush=True)
    verify_tools(directory, arch)
    return directory


def native_libclang(environment, arch):
    # LLVM-MinGW omits the libclang C API. Bindgen uses a separate host parser.
    if location := environment.get('LIBCLANG_PATH'):
        library = Path(location).resolve(strict=True)
        if library.is_dir():
            library /= 'libclang.dll'
    else:
        programs = environment.get('ProgramFiles')
        if not programs or not (library := Path(programs)/'LLVM/bin/libclang.dll').is_file():
            return None
    validate_binary_arch(library, 'windows', arch)
    environment['LIBCLANG_PATH'] = str(library)
    # Builtins such as the intrinsic headers must match the parser's LLVM version.
    resources = list((library.parent.parent/'lib/clang').glob('*/include/stddef.h'))
    if len(resources) == 1:
        return resources[0].parent.parent
    return None


def windows_gnu_environment(arch, env=None, proxy='') -> dict[str, str]:
    """Choose GNU tools for a Windows target, keeping the Rust and LLVM host tools native."""
    if host_system() != 'windows' or arch not in WINDOWS_GNU_TARGETS:
        raise ValueError('LLVM-MinGW setup requires Windows and a supported GNU target')
    native = host_arch()
    toolchain = prepare_toolchain(native, proxy)
    bin_dir = toolchain/'bin'
    environment = dict(os.environ if env is None else env)
    rust = build_inputs.tool_versions()['rust']
    rust_toolchain = f'{rust}-{WINDOWS_GNU_TARGETS[native]}'
    environment['RUSTUP_TOOLCHAIN'] = rust_toolchain
    rustup = shutil.which('rustup', path=environment.get('PATH'))
    if not rustup:
        raise FileNotFoundError('Rustup is required to locate '+rust_toolchain)
    rustc = Path(subprocess.check_output([rustup, 'which', '--toolchain', rust_toolchain, 'rustc'],
                                        env=environment, text=True, timeout=30).strip())
    pinned_path = [str(bin_dir), str(rustc.parent)]
    original_path = environment.get('PATH', '').split(os.pathsep)
    pinned_path_keys = {os.path.normcase(path) for path in pinned_path}
    environment['PATH'] = os.pathsep.join([*pinned_path, *(
        path for path in original_path if path and os.path.normcase(path) not in pinned_path_keys)])
    environment.update(RUSTC=str(rustc), CMAKE_GENERATOR='Ninja', CXXSTDLIB='c++', CXXSTDLIB_STATIC='1')
    resource_dir = native_libclang(environment, native)
    if resource_dir is None:
        resource_dir = Path(subprocess.check_output([bin_dir/'clang.exe', '-print-resource-dir'],
                                                    env=environment, text=True, timeout=30).strip())
        if not resource_dir.resolve().is_relative_to(toolchain.resolve()):
            raise ValueError('Clang resource directory is outside the verified toolchain')
    for platform in dict.fromkeys((native, arch)):
        target, mingw = WINDOWS_GNU_TARGETS[platform], MINGW_TARGETS[platform]
        commands = {key: str(bin_dir/f'{mingw}-{name}.exe') for key, name in WRAPPERS.items()}
        target_env = target.replace('-', '_')
        for key, command in commands.items():
            environment[f'{key}_{target_env}'] = command
            if f'{key}_{target}' in environment:
                environment[f'{key}_{target}'] = command
        environment[f'CARGO_TARGET_{target_env.upper()}_LINKER'] = commands['CC']
        clang_args = (f'--target={mingw} --sysroot="{toolchain.as_posix()}" '
                      f'-resource-dir="{resource_dir.as_posix()}" '
                      f'-isystem "{(toolchain/"include").as_posix()}"')
        environment[f'BINDGEN_EXTRA_CLANG_ARGS_{target_env}'] = clang_args
        if f'BINDGEN_EXTRA_CLANG_ARGS_{target}' in environment:
            environment[f'BINDGEN_EXTRA_CLANG_ARGS_{target}'] = clang_args
        if platform == arch:
            environment.update(commands, RC=commands['WINDRES'])
    return environment


def verify_runtime_imports(paths):
    """Reject Windows redistributable DLL dependencies in exported product binaries."""
    if host_system() != 'windows':
        raise ValueError('Windows runtime imports must be checked on the native build host')
    readobj = prepare_toolchain(host_arch(), '')/'bin/llvm-readobj.exe'
    for path in paths:
        imports = subprocess.check_output([readobj, '--coff-imports', path], text=True, timeout=60)
        dlls = re.findall(r'(?m)^  Name: (.+\.dll)$', imports, re.IGNORECASE)
        blocked = sorted({dll for dll in dlls if RUNTIME_DLL.fullmatch(dll)})
        if blocked:
            raise ValueError(f'{path.name} requires Windows runtime DLLs: {", ".join(blocked)}')
        print('Verified Windows runtime imports:', path.name, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('actions', 'run'))
    parser.add_argument('--arch', choices=WINDOWS_GNU_TARGETS)
    parser.add_argument('--proxy', default='')
    arguments = sys.argv[1:]
    separator = arguments.index('--') if '--' in arguments else len(arguments)
    args = parser.parse_args(arguments[:separator])
    command = arguments[separator+1:]
    if args.operation == 'run' and not command:
        parser.error('run requires a command after --')
    if args.operation == 'actions' and separator < len(arguments):
        parser.error('actions does not accept a command')
    native = host_arch()
    arch = args.arch or native
    if args.operation == 'actions' and arch != native:
        parser.error('CI requires a native Windows GNU toolchain')
    environment = windows_gnu_environment(arch, proxy=args.proxy)
    if args.operation == 'run':
        if arch != native:
            environment['CARGO_BUILD_TARGET'] = WINDOWS_GNU_TARGETS[arch]
        executable = shutil.which(command[0], path=environment['PATH'])
        if not executable:
            raise FileNotFoundError(command[0])
        return subprocess.call([executable, *command[1:]], env=environment)
    with open(os.environ['GITHUB_PATH'], 'a', encoding='utf-8') as path_file:
        for tool in ('RUSTC', 'CC'):
            path_file.write(str(Path(environment[tool]).parent)+'\n')
    with open(os.environ['GITHUB_ENV'], 'a', encoding='utf-8') as environment_file:
        for key, value in environment.items():
            if key != 'PATH' and os.environ.get(key) != value:
                environment_file.write(f'{key}={value}\n')
    subprocess.run([environment['CC'], '--version'], check=True, env=environment, timeout=30)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
