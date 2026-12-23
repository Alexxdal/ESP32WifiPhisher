import os
import re
import shutil
import subprocess
from pathlib import Path

Import("env")

SYMBOL = "ieee80211_raw_frame_sanity_check"


def _find_objcopy(name: str, chip: str) -> str | None:
    path_env = env["ENV"].get("PATH", os.environ.get("PATH", ""))
    if name:
        found = shutil.which(name, path=path_env)
        if found:
            return found

    platform = env.PioPlatform()
    is_riscv = chip.startswith(("esp32c", "esp32h", "esp32p"))
    pkg = "toolchain-riscv32-esp" if is_riscv else "toolchain-xtensa-esp-elf"
    pkg_dir = platform.get_package_dir(pkg)
    if not pkg_dir:
        return None

    bin_dir = Path(pkg_dir) / "bin"
    candidates = (
        ["riscv32-esp-elf-objcopy"]
        if is_riscv
        else [f"xtensa-{chip}-elf-objcopy", "xtensa-esp-elf-objcopy"]
    )
    for cand in candidates:
        found = shutil.which(cand, path=str(bin_dir))
        if found:
            return found
    return None


def _is_weakened(nm_bin: str | None, lib_path: Path, bak_path: Path) -> bool:
    if nm_bin:
        res = subprocess.run(
            [nm_bin, str(lib_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0:
            return bool(re.search(rf"\bW\s+{SYMBOL}\b", res.stdout))
    return bak_path.exists()


def _patch_libnet80211():
    platform = env.PioPlatform()
    idf_dir = platform.get_package_dir("framework-espidf")
    if not idf_dir:
        return

    chip = env.BoardConfig().get("build.mcu", "esp32").lower()
    lib_path = Path(idf_dir) / "components" / "esp_wifi" / "lib" / chip / "libnet80211.a"
    if not lib_path.exists():
        print(f"[patch_libnet80211] {lib_path} non trovata, skip.")
        return

    objcopy_bin = _find_objcopy(env.subst("$OBJCOPY"), chip)
    if not objcopy_bin:
        raise RuntimeError(f"[patch_libnet80211] objcopy non trovato per {chip}")

    nm_bin = shutil.which(
        Path(objcopy_bin).name.replace("objcopy", "nm"),
        path=str(Path(objcopy_bin).parent),
    )

    bak_path = lib_path.with_suffix(".a.old")
    if _is_weakened(nm_bin, lib_path, bak_path):
        print(f"[patch_libnet80211] {chip}: {SYMBOL} già weak, skip.")
        return

    if not bak_path.exists():
        shutil.copy2(lib_path, bak_path)

    tmp_path = lib_path.with_suffix(".a.tmp")
    cmd = [objcopy_bin, f"--weaken-symbol={SYMBOL}", str(lib_path), str(tmp_path)]
    print(f"[patch_libnet80211] Patching {chip}: {' '.join(cmd)}")
    subprocess.check_call(cmd)
    os.replace(tmp_path, lib_path)
    print(f"[patch_libnet80211] OK ({lib_path})")


_patch_libnet80211()
