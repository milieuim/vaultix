# The upstream Verus release is built against an exact rustc_driver ABI.
# Keep its private sysroot and bundled Z3 out of Vaultix's build and closure.
{
  fetchurl,
  runCommand,
  stdenv,
  patchelf,
  unzip,
  makeWrapper,
  zlib,
}:
let
  version = "0.2026.12.20.7c69201";
  release = fetchurl {
    url = "https://github.com/verus-lang/verus/releases/download/release/${version}/verus-${version}-x86-linux.zip";
    hash = "sha256-6trvF5I0Pnu4wiDWNBHSKNiYCF9aZrynnhV1TPRDs2U=";
  };
  component =
    name: hash:
    fetchurl {
      url = "https://static.rust-lang.org/dist/2026-11-27/${name}-1.100.1-x86_64-unknown-linux-gnu.tar.xz";
      inherit hash;
    };
  rustc = component "rustc" "sha256-6Ojwp52iOnUmrqNPLaWeluqPUeTvXlo4MfcfQeY6SV4=";
  std = component "rust-std" "sha256-J8b/jOfWqWjcmMdODCFKkqHnth18KwJxiQQLxkmkvcE=";
in
runCommand "verus-${version}"
  {
    nativeBuildInputs = [
      patchelf
      unzip
      makeWrapper
    ];
  }
  ''
    mkdir -p "$out/bin" "$out/sysroot"
    unzip -q ${release} -d "$out"
    tar -xf ${rustc} --strip-components=2 -C "$out/sysroot" --wildcards '*/rustc/lib/*'
    tar -xf ${std} --strip-components=2 -C "$out/sysroot" --wildcards '*/rust-std-*/lib/*'
    cd "$out/verus-x86-linux"
    for exe in rust_verify z3; do
      patchelf --set-interpreter ${stdenv.cc.bintools.dynamicLinker} "$exe"
    done
    makeWrapper "$PWD/rust_verify" "$out/bin/verus" \
      --prefix LD_LIBRARY_PATH : "$out/sysroot/lib:${stdenv.cc.cc.lib}/lib:${zlib}/lib" \
      --set VERUS_Z3_PATH "$PWD/z3" \
      --add-flags "--sysroot $out/sysroot"
  ''
