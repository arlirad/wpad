#!/bin/sh
# Build wpad against the Astia sysroot provided by the libc package.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
sysroot=${ASTIA_SYSROOT:-/tmp/astia-zsh-build/sysroot}
crt0=${ASTIA_CRT0:-$sysroot/lib/crt0.o}
clang=${CLANG:-clang}
arch=${ASTIA_ARCH:-x86_64}
# With dbus enabled the image links dynamically against the shared libc and
# libdbus; otherwise it is a static freestanding binary.
dbus=${ASTIA_DBUS:-0}

case "$arch" in
    x86_64)
        target=${ASTIA_TARGET:-x86_64-unknown-elf}
        arch_flags=-mno-red-zone
        builtins_glob=libclang_rt.builtins-x86_64.a
        link_flags=
        base_flag="-Wl,-Ttext-segment=0x40000000"
        ;;
    aarch64)
        target=${ASTIA_TARGET:-aarch64-unknown-elf}
        arch_flags="-mno-outline-atomics -mstrict-align"
        builtins_glob=libclang_rt.builtins-aarch64.a
        link_flags=-fuse-ld=lld
        base_flag="-Wl,--image-base=0x50000000"
        ;;
    *)
        echo "wpad: unknown ASTIA_ARCH '$arch'" >&2
        exit 1
        ;;
esac

out=${ASTIA_TOOL_BUILD:-$root/build}

resource_dir=$($clang --target="$target" -print-resource-dir)
builtins=$(find "$resource_dir" -name "$builtins_glob" -print -quit 2>/dev/null || true)

if [ -z "$builtins" ] && [ "$arch" = aarch64 ]; then
    builtins=$(aarch64-linux-gnu-gcc -print-libgcc-file-name)
fi

mkdir -p "$out/obj" "$out/bin"

common_flags="--target=$target -std=c++20 -ffreestanding -fno-builtin \
    -fno-exceptions -fno-rtti -fno-pic -fno-pie -fno-stack-protector \
    -fno-asynchronous-unwind-tables $arch_flags \
    -nostdinc -isystem $resource_dir/include -isystem $sysroot/lib/include \
    -isystem $sysroot/include -I$root/src -I$root/include"

if [ "$dbus" = 1 ]; then
    common_flags="$common_flags -isystem $sysroot/lib/include/dbus-1.0 -DWPAD_DBUS=1"
fi

objects=

for source in "$root"/src/*.cpp; do
    name=$(basename "$source" .cpp)
    object="$out/obj/$name.o"

    if [ "$name" = dbus ] && [ "$dbus" = 0 ]; then
        continue
    fi

    extra=

    if [ "$name" = main ]; then
        # freestanding clang mangles main; hosted keeps the C symbol crt0
        # calls into.
        extra=-fhosted
    fi

    if [ "$dbus" = 1 ]; then
        extra="$extra -fPIE"
    fi

    $clang $common_flags $extra -c "$source" -o "$object"
    objects="$objects $object"
done

if [ "$dbus" = 1 ]; then
    $clang $link_flags --target="$target" -nostdlib -Wl,-Bdynamic -Wl,-pie \
        -Wl,-e,_start -Wl,--dynamic-linker=/lib/ld.astia.so \
        -Wl,-rpath-link,"$sysroot/lib" -o "$out/bin/wpad" \
        "$crt0" $objects "$sysroot/lib/libc.so" \
        "$sysroot/lib/libdbus-1.so.3" "$builtins"
else
    $clang $link_flags --target="$target" -ffreestanding -fno-builtin -fno-pic \
        -fno-pie -fno-stack-protector -fno-asynchronous-unwind-tables $arch_flags \
        -nostdinc -isystem "$resource_dir/include" -isystem "$sysroot/lib/include" \
        -isystem "$sysroot/include" \
        -nostdlib -nostartfiles -nodefaultlibs -static -Wl,-no-pie -Wl,-e,_start \
        $base_flag -o "$out/bin/wpad" \
        "$crt0" $objects "$sysroot/lib/libastia_libc.a" "$builtins"
fi

echo "built wpad: $out/bin/wpad"
